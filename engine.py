import ast
import io
import re
import zipfile
from typing import Any, Dict, List, Tuple

RULE_PENALTIES = {
    "SEC-01": 20, "SEC-02": 20, "SEC-03": 15, "SEC-04": 15,
    "CMP-01": 8,  "CMP-02": 7,  "CMP-03": 4,
    "REL-01": 6,  "REL-02": 5,  "REL-03": 2,
}

SECRET_KEY_PATTERN = re.compile(
    r"(api[_-]?key|secret|password|passwd|pwd|token|auth[_-]?key|access[_-]?key)",
    re.IGNORECASE,
)
SAFE_PLACEHOLDER_PATTERN = re.compile(
    r"^(|changeme|placeholder|example|dummy|test|none|null|\*+|x+)$",
    re.IGNORECASE,
)
NESTING_NODES = (ast.If, ast.For, ast.AsyncFor, ast.While, ast.Try)
UNSAFE_SINKS = {"eval", "exec"}
IO_CALLS = {"open", "urlopen", "urlretrieve"}
REQUESTS_METHODS = {"get", "post", "put", "delete", "patch", "head", "request"}


def _get_call_name(node: ast.Call) -> str:
    if isinstance(node.func, ast.Name):
        return node.func.id
    if isinstance(node.func, ast.Attribute):
        parts = []
        curr = node.func
        while isinstance(curr, ast.Attribute):
            parts.append(curr.attr)
            curr = curr.value
        if isinstance(curr, ast.Name):
            parts.append(curr.id)
        return ".".join(reversed(parts))
    return ""


class AuditVisitor(ast.NodeVisitor):
    def __init__(self, filename: str, source_lines: List[str]):
        self.filename = filename
        self.source_lines = source_lines
        self.findings: List[Dict[str, Any]] = []
        self.nesting_depth = 0
        self.safe_context_depth = 0  # Tracks 'with' or 'try' ancestors
        self.imported_names: Dict[str, int] = {}
        self.used_names: set[str] = set()

    def _snippet(self, lineno: int) -> str:
        if 1 <= lineno <= len(self.source_lines):
            return self.source_lines[lineno - 1].strip()[:140]
        return ""

    def _add(self, rule_id: str, lineno: int, detail: str = ""):
        code = self._snippet(lineno)
        snippet = f"{code}  # [{detail}]" if detail else code
        self.findings.append({
            "rule_id": rule_id,
            "file_name": self.filename,
            "line_number": lineno,
            "snippet": snippet,
        })

    # --- REL-03: Track imports & used identifiers ---
    def visit_Import(self, node: ast.Import):
        for alias in node.names:
            bound = alias.asname or alias.name.split(".")[0]
            self.imported_names[bound] = node.lineno
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom):
        if node.module == "__future__":
            return
        for alias in node.names:
            if alias.name == "*":
                continue
            bound = alias.asname or alias.name
            self.imported_names[bound] = node.lineno
        self.generic_visit(node)

    def visit_Name(self, node: ast.Name):
        if isinstance(node.ctx, ast.Load):
            self.used_names.add(node.id)
        self.generic_visit(node)

    # --- SEC-01: Hardcoded secrets in assignments ---
    def visit_Assign(self, node: ast.Assign):
        if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            val = node.value.value.strip()
            if len(val) >= 4 and not SAFE_PLACEHOLDER_PATTERN.match(val):
                for target in node.targets:
                    target_name = ""
                    if isinstance(target, ast.Name):
                        target_name = target.id
                    elif isinstance(target, ast.Attribute):
                        target_name = target.attr
                    if target_name and SECRET_KEY_PATTERN.search(target_name):
                        self._add("SEC-01", node.lineno, f"Hardcoded secret in '{target_name}'")
        self.generic_visit(node)

    # --- SEC-02, SEC-03, SEC-04, REL-02: Function & Method Calls ---
    def visit_Call(self, node: ast.Call):
        call_name = _get_call_name(node)

        # SEC-02: Raw SQL string formatting/concatenation inside .execute() / .executemany()
        if call_name.endswith(".execute") or call_name.endswith(".executemany"):
            if node.args:
                first_arg = node.args[0]
                is_dynamic_sql = isinstance(first_arg, ast.JoinedStr)  # f-string
                if isinstance(first_arg, ast.BinOp) and isinstance(first_arg.op, (ast.Add, ast.Mod)):
                    is_dynamic_sql = True  # + concatenation or % formatting
                if (
                    isinstance(first_arg, ast.Call)
                    and isinstance(first_arg.func, ast.Attribute)
                    and first_arg.func.attr == "format"
                ):
                    is_dynamic_sql = True  # .format()
                if is_dynamic_sql:
                    self._add("SEC-02", node.lineno, "Dynamic SQL string interpolation")

        # SEC-03: Unsafe execution sinks
        if call_name in UNSAFE_SINKS or call_name in {"pickle.loads", "pickle.load"}:
            self._add("SEC-03", node.lineno, f"Unsafe sink '{call_name}()'")

        # SEC-04: subprocess with shell=True
        if call_name.startswith("subprocess."):
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    self._add("SEC-04", node.lineno, f"{call_name} with shell=True")

        # REL-02: File or network I/O outside 'with' or 'try'
        is_io = call_name in IO_CALLS or (
            call_name.startswith("requests.") and call_name.split(".")[-1] in REQUESTS_METHODS
        )
        if is_io and self.safe_context_depth == 0:
            self._add("REL-02", node.lineno, f"Unprotected I/O '{call_name}()' outside with/try")

        self.generic_visit(node)

    # --- CMP-02 & CMP-03: Function length & parameter count ---
    def visit_FunctionDef(self, node: ast.FunctionDef):
        end_line = getattr(node, "end_lineno", node.lineno)
        exec_lines = end_line - node.lineno + 1
        if exec_lines > 50:
            self._add("CMP-02", node.lineno, f"Function '{node.name}' is {exec_lines} lines (>50)")

        all_args = list(getattr(node.args, "posonlyargs", [])) + list(node.args.args)
        param_names = [a.arg for a in all_args if a.arg not in {"self", "cls"}]
        if len(param_names) > 5:
            self._add("CMP-03", node.lineno, f"Function '{node.name}' takes {len(param_names)} args (>5)")

        # Reset nesting depth per function scope
        prev_depth = self.nesting_depth
        self.nesting_depth = 0
        self.generic_visit(node)
        self.nesting_depth = prev_depth

    visit_AsyncFunctionDef = visit_FunctionDef

    # --- CMP-01 & REL-02: Nesting depth & safe context tracking ---
    def _visit_nesting_block(self, node: ast.AST, is_try: bool = False):
        self.nesting_depth += 1
        if self.nesting_depth >= 3:
            self._add("CMP-01", getattr(node, "lineno", 1), f"Nesting depth {self.nesting_depth} (>=3)")
        if is_try:
            self.safe_context_depth += 1
        self.generic_visit(node)
        if is_try:
            self.safe_context_depth -= 1
        self.nesting_depth -= 1

    def visit_If(self, node: ast.If):
        self._visit_nesting_block(node)

    def visit_For(self, node: ast.For):
        self._visit_nesting_block(node)

    def visit_AsyncFor(self, node: ast.AsyncFor):
        self._visit_nesting_block(node)

    def visit_While(self, node: ast.While):
        self._visit_nesting_block(node)

    def visit_Try(self, node: ast.Try):
        self._visit_nesting_block(node, is_try=True)

    def visit_With(self, node: ast.With):
        self.safe_context_depth += 1
        self.generic_visit(node)
        self.safe_context_depth -= 1

    def visit_AsyncWith(self, node: ast.AsyncWith):
        self.safe_context_depth += 1
        self.generic_visit(node)
        self.safe_context_depth -= 1

    # --- REL-01: Bare except: blocks ---
    def visit_ExceptHandler(self, node: ast.ExceptHandler):
        if node.type is None:
            self._add("REL-01", node.lineno, "Bare 'except:' catches all exceptions")
        self.generic_visit(node)

    def finalize_unused_imports(self):
        for name, lineno in self.imported_names.items():
            if name not in self.used_names:
                self._add("REL-03", lineno, f"Unused import '{name}'")


def extract_python_files(filename: str, raw_bytes: bytes) -> List[Tuple[str, str]]:
    files: List[Tuple[str, str]] = []
    if filename.lower().endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(raw_bytes)) as zf:
            for member in zf.infolist():
                if member.is_dir():
                    continue
                norm = member.filename.replace("\\", "/")
                if any(skip in norm for skip in ("__pycache__/", ".venv/", "venv/", ".git/")):
                    continue
                if norm.endswith(".py"):
                    text = zf.read(member).decode("utf-8", errors="replace")
                    files.append((norm, text))
    elif filename.lower().endswith(".py"):
        files.append((filename, raw_bytes.decode("utf-8", errors="replace")))
    else:
        raise ValueError("Only .py files or .zip archives are supported.")

    if not files:
        raise ValueError("No valid Python (.py) files found in upload.")
    return files


def analyze_sources(files: List[Tuple[str, str]]) -> Dict[str, Any]:
    all_findings: List[Dict[str, Any]] = []
    total_loc = 0
    parse_errors: List[str] = []

    for fname, source in files:
        lines = source.splitlines()
        total_loc += sum(1 for line in lines if line.strip() and not line.strip().startswith("#"))
        try:
            tree = ast.parse(source, filename=fname)
        except SyntaxError as exc:
            parse_errors.append(f"{fname} (line {exc.lineno}): {exc.msg}")
            continue

        visitor = AuditVisitor(fname, lines)
        visitor.visit(tree)
        visitor.finalize_unused_imports()
        all_findings.extend(visitor.findings)

    # Calculate category penalties & weighted Code Health Score
    sec_pen = sum(RULE_PENALTIES[f["rule_id"]] for f in all_findings if f["rule_id"].startswith("SEC"))
    cmp_pen = sum(RULE_PENALTIES[f["rule_id"]] for f in all_findings if f["rule_id"].startswith("CMP"))
    rel_pen = sum(RULE_PENALTIES[f["rule_id"]] for f in all_findings if f["rule_id"].startswith("REL"))

    total_penalty = sec_pen + cmp_pen + rel_pen
    total_score = max(0, 100 - total_penalty)

    # Pillar sub-scores (normalized 0-100 per pillar based on synopsis weights: 50 / 30 / 20)
    sec_score = max(0, round(((50 - min(50, sec_pen)) / 50) * 100))
    cmp_score = max(0, round(((30 - min(30, cmp_pen)) / 30) * 100))
    rel_score = max(0, round(((20 - min(20, rel_pen)) / 20) * 100))

    return {
        "total_score": total_score,
        "loc_count": total_loc,
        "files_scanned": len(files),
        "pillar_scores": {
            "Security": sec_score,
            "Complexity": cmp_score,
            "Reliability": rel_score,
        },
        "findings": all_findings,
        "parse_errors": parse_errors,
    }