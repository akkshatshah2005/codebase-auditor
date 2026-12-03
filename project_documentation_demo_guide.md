# Automated Codebase Vulnerability & Static Quality Auditor

**MCA Semester I Capstone Project** | **Domain:** Software Engineering & Application Security (AppSec)  
**Core Stack:** Python 3.11+ (`ast`, `re`, `zipfile`, `sqlite3`), FastAPI, Uvicorn, Vanilla HTML5/CSS3/JS

---

## 1. Project Overview & Engineering Distinction

This system is a **deterministic, non-executing Static Application Security Testing (SAST) and Code Health Evaluation engine** for Python codebases.

* **Zero Code Execution Safety:** Instead of running untrusted student or AI-generated Python files, the engine parses source code into a compiler-grade **Abstract Syntax Tree (`ast.parse()`)** and traverses syntax nodes (`ast.NodeVisitor`) safely in memory.
* **No External AI/API Wrappers:** All 10 security, complexity, and reliability checks are deterministic structural rules backed by a normalized **Third Normal Form (3NF) SQLite relational database**.
* **Longitudinal Quality Tracking:** Sequential scans under the same project name persist in SQLite, computing score deltas across revisions (e.g., showing exact point recovery after refactoring).

---

## 2. Directory Structure

```text
codebase-auditor/
├── db.py                   # 5-table 3NF SQLite schema initialization & 10-rule catalog seed
├── engine.py               # AST NodeVisitor rules, .py/.zip extractor & weighted scoring engine
├── app.py                  # FastAPI REST endpoints + embedded diagnostic web dashboard
├── audit.db                # Auto-generated SQLite relational database (created on startup)
├── samples/
│   ├── vulnerable_app.py   # Demo file triggering all 10 AST rules (Scores 0/100)
│   └── refactored_app.py   # Clean refactored version passing all 10 rules (Scores 100/100)
└── README.md               # Setup, demo workflow, architecture & viva guide
```

---

## 3. Environment Setup & Startup Commands

### First-Time Installation (Windows PowerShell)
Run these commands inside the `codebase-auditor` directory:

```powershell
# 1. Create and activate virtual environment
python -m venv venv
.\venv\Scripts\Activate.ps1

# (If PowerShell blocks script execution, run this first:)
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass

# 2. Install required backend dependencies
python -m pip install fastapi uvicorn python-multipart
```

### Daily Startup Commands (Run Before Demo / Viva)
```powershell
# 1. Navigate to project folder
cd $HOME\Desktop\codebase-auditor

# 2. Initialize / verify the 5-table 3NF SQLite database & seed the 10 rules
python db.py

# 3. Start the FastAPI server with live reload
python -m uvicorn app:app --reload
```

* **Web Dashboard URL:** `http://127.0.0.1:8000`
* **Interactive API Docs (Swagger UI):** `http://127.0.0.1:8000/docs` *(great to show examiners the REST endpoints)*

---

## 4. Live Demonstration Script (Step-by-Step for Evaluators)

Follow this exact sequence during your presentation to showcase every feature in under 3 minutes:

1. **Show the Database & Architecture (`db.py`):**
   * Point out that `audit.db` enforces `PRAGMA foreign_keys = ON;` across **5 normalized (3NF) tables**: `users`, `projects`, `scan_runs`, `rules_catalog`, and `audit_findings`.
2. **Scan #1 — Vulnerable Baseline (`samples/vulnerable_app.py`):**
   * Open `http://127.0.0.1:8000`.
   * Keep the project name set to `Student_Auth_Service`.
   * Select `samples/vulnerable_app.py` and click **Run Audit**.
   * **Expected Result:** Composite Code Health Score drops to **0/100** (`-102 pts` total penalties across all 10 rules), displaying Critical, High, Medium, and Low severity counts, pillar breakdown bars, exact vulnerable line numbers, and remediation guidance.
3. **Scan #2 — Refactored Fix & Longitudinal Delta (`samples/refactored_app.py`):**
   * Keep the **exact same** project name (`Student_Auth_Service`) so the database links both scans under one `project_id`.
   * Select `samples/refactored_app.py` and click **Run Audit**.
   * **Expected Result:** Composite Code Health Score jumps to **100/100**, the **Longitudinal Delta** card updates to **`+100 up`** compared to Scan #1, and the audit history bar displays both runs side by side.
4. **Multi-File Archive Support (`.zip`):**
   * Mention (or upload a zipped folder of `.py` files) that `extract_python_files()` unpacks `.zip` archives entirely in memory using `io.BytesIO` and `zipfile.ZipFile` while automatically skipping `__pycache__/`, `.venv/`, and `.git/`.

---

## 5. Static Analysis Rule Matrix (10 Deterministic Rules)

The engine starts every scan at a baseline of **100 points** (floored at `0`) and deducts weighted penalties across three evaluation pillars:

| Rule ID | Pillar (Weight) | AST Detection Logic | Severity | Penalty |
| :--- | :--- | :--- | :--- | :--- |
| **SEC-01** | Security (50%) | Regex match on `ast.Assign` target names (`api_key`, `password`, `secret`, `token`) assigned non-placeholder string literals. | Critical | `-20 pts` |
| **SEC-02** | Security (50%) | Dynamic string interpolation (`ast.JoinedStr` f-strings, `+`, `%`, or `.format()`) passed into `.execute()` / `.executemany()`. | Critical | `-20 pts` |
| **SEC-03** | Security (50%) | `ast.Call` invoking arbitrary code execution sinks: `eval()`, `exec()`, `pickle.loads()`, or `pickle.load()`. | High | `-15 pts` |
| **SEC-04** | Security (50%) | `subprocess.*` calls containing keyword argument `shell=True`. | High | `-15 pts` |
| **CMP-01** | Complexity (30%) | Recursive block depth tracker detecting $\ge 3$ nested control structures (`If`, `For`, `AsyncFor`, `While`, `Try`) within a function. | Medium | `-8 pts` |
| **CMP-02** | Complexity (30%) | `ast.FunctionDef` / `AsyncFunctionDef` spanning $> 50$ lines (`end_lineno - lineno + 1 > 50`). | Medium | `-7 pts` |
| **CMP-03** | Complexity (30%) | Functions accepting $> 5$ parameters (excluding `self` and `cls`). | Low | `-4 pts` |
| **REL-01** | Reliability (20%) | `ast.ExceptHandler` where `node.type is None` (bare `except:` catching `SystemExit` / `KeyboardInterrupt`). | Medium | `-6 pts` |
| **REL-02** | Reliability (20%) | File/network I/O calls (`open()`, `urlopen()`, `requests.*`) executed outside an `ast.With` or `ast.Try` ancestor block. | Medium | `-5 pts` |
| **REL-03** | Reliability (20%) | Module symbols bound via `ast.Import` / `ast.ImportFrom` that never appear in an `ast.Name(ctx=ast.Load())` node. | Low | `-2 pts` |

---

## 6. Relational Database Schema (3NF)

1. **`users`**: `user_id (PK)`, `username`, `email`, `created_at`
2. **`projects`**: `project_id (PK)`, `user_id (FK -> users)`, `project_name`
3. **`scan_runs`**: `scan_id (PK)`, `project_id (FK -> projects)`, `total_score`, `loc_count`, `scanned_at`
4. **`rules_catalog`**: `rule_id (PK)`, `category`, `severity`, `penalty_weight`, `remediation_tip`
5. **`audit_findings`**: `finding_id (PK)`, `scan_id (FK -> scan_runs)`, `rule_id (FK -> rules_catalog)`, `file_name`, `line_number`, `snippet`

---

## 7. Frontend UI Versions (`app.py`)

Both UI versions share the exact same FastAPI endpoints (`POST /api/scan`, `GET /api/scans/{scan_id}`, `GET /api/history`) and SQLite persistence layer:

* **Version 1 (Initial Prototype):** Slate-blue card layout featuring a circular score gauge, pill-shaped history tags, and a unified findings table.
* **Version 2 (Active Production Dashboard):** Industrial dark-mode telemetry layout (`#111111` matte canvas, `#1a1a1a` bento cards, `1px` borders, tabular monospace metrics) featuring:
  * **Hero Bento Grid:** Composite `0–100` score card paired with a `2×2` severity & longitudinal delta grid.
  * **Pillar Breakdown Bars:** Stacked horizontal bars showing exact `crit · high · med · low` distribution across Security, Complexity, and Reliability.
  * **Audit Verdict & Diagnostics:** Worst-first severity bars, automated deployment recommendation box, and line-level code snippets.

---

## 8. Key Viva & Examiner Talking Points

* **Why AST instead of Regular Expressions (Regex) for scanning?**
  Regex treats code as flat text and fails on multi-line statements, comments, or nested scopes (e.g., flagging the word `eval` inside a comment or string). Python's `ast` module builds a syntactic tree, allowing us to inspect exact node types (`ast.Call`, `ast.JoinedStr`, `ast.ExceptHandler`) and exact line numbers (`lineno`, `end_lineno`) with zero false positives from comments.
* **How does `SEC-02` avoid flagging safe SQL queries?**
  `SEC-02` specifically inspects the first argument of `.execute()` for dynamic string construction (`JoinedStr` f-strings, `BinOp` `+`/`%`, or `.format()`). Parameterized queries like `cursor.execute("SELECT * FROM users WHERE id = ?", (uid,))` pass an `ast.Constant` string and are correctly recognized as safe.
* **How does `REL-02` know if `open()` is inside a `with` block?**
  `AuditVisitor` maintains a `safe_context_depth` counter that increments on `visit_With` / `visit_Try` and decrements upon exiting those AST subtrees. Any `open()` or `requests.*` call visited while `safe_context_depth == 0` is flagged.
* **Why is the database normalized to 3NF?**
  Rule metadata (`severity`, `penalty_weight`, `remediation_tip`) is isolated in `rules_catalog` rather than duplicated on every row of `audit_findings`, eliminating update anomalies if a rule's penalty weight or fix recommendation is updated later.