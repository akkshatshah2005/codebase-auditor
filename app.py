from pathlib import Path
from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import HTMLResponse

from db import get_conn, init_db
from engine import analyze_sources, extract_python_files

init_db()
app = FastAPI(title="AST Codebase Vulnerability & Static Quality Auditor")


@app.post("/api/scan")
async def run_scan(
    project_name: str = Form("Student_Auth_Service"),
    file: UploadFile = File(...),
):
    raw = await file.read()
    try:
        py_files = extract_python_files(file.filename or "upload.py", raw)
    except ValueError as err:
        raise HTTPException(status_code=400, detail=str(err))

    result = analyze_sources(py_files)
    clean_project = project_name.strip() or Path(file.filename or "project").stem

    with get_conn() as conn:
        row = conn.execute(
            "SELECT project_id FROM projects WHERE user_id = 1 AND project_name = ?",
            (clean_project,),
        ).fetchone()
        if row:
            project_id = row["project_id"]
        else:
            cur = conn.execute(
                "INSERT INTO projects (user_id, project_name) VALUES (1, ?)",
                (clean_project,),
            )
            project_id = cur.lastrowid

        scan_cur = conn.execute(
            "INSERT INTO scan_runs (project_id, total_score, loc_count) VALUES (?, ?, ?)",
            (project_id, result["total_score"], result["loc_count"]),
        )
        scan_id = scan_cur.lastrowid

        conn.executemany(
            """INSERT INTO audit_findings (scan_id, rule_id, file_name, line_number, snippet)
               VALUES (?, ?, ?, ?, ?)""",
            [
                (scan_id, f["rule_id"], f["file_name"], f["line_number"], f["snippet"])
                for f in result["findings"]
            ],
        )

    return get_scan_detail(scan_id)


@app.get("/api/scans/{scan_id}")
def get_scan_detail(scan_id: int):
    with get_conn() as conn:
        scan = conn.execute(
            """SELECT s.scan_id, p.project_name, s.total_score, s.loc_count, s.scanned_at
               FROM scan_runs s
               JOIN projects p ON s.project_id = p.project_id
               WHERE s.scan_id = ?""",
            (scan_id,),
        ).fetchone()
        if not scan:
            raise HTTPException(status_code=404, detail="Scan not found")

        findings = conn.execute(
            """SELECT f.finding_id, f.rule_id, r.category, r.severity, r.penalty_weight,
                      r.remediation_tip, f.file_name, f.line_number, f.snippet
               FROM audit_findings f
               JOIN rules_catalog r ON f.rule_id = r.rule_id
               WHERE f.scan_id = ?
               ORDER BY r.penalty_weight DESC, f.line_number ASC""",
            (scan_id,),
        ).fetchall()

        history = conn.execute(
            """SELECT s.scan_id, s.total_score, s.loc_count, s.scanned_at
               FROM scan_runs s
               JOIN projects p ON s.project_id = p.project_id
               WHERE p.project_name = ?
               ORDER BY s.scan_id ASC""",
            (scan["project_name"],),
        ).fetchall()

    return {
        "scan": dict(scan),
        "findings": [dict(r) for r in findings],
        "project_history": [dict(h) for h in history],
    }


@app.get("/api/history")
def list_all_scans():
    with get_conn() as conn:
        rows = conn.execute(
            """SELECT s.scan_id, p.project_name, s.total_score, s.loc_count, s.scanned_at,
                      COUNT(f.finding_id) AS issue_count
               FROM scan_runs s
               JOIN projects p ON s.project_id = p.project_id
               LEFT JOIN audit_findings f ON s.scan_id = f.scan_id
               GROUP BY s.scan_id
               ORDER BY s.scan_id DESC LIMIT 16"""
        ).fetchall()
    return [dict(r) for r in rows]


DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Codebase Audit · AST Static Quality & Vulnerability Engine</title>
<style>
  :root {
    --bg: #111111;
    --surface: #1a1a1a;
    --surface-2: #222222;
    --border: #2c2c2c;
    --border-strong: #3d3d3d;
    --text: #f3f4f6;
    --text-dim: #9ca3af;
    --text-muted: #6b7280;
    --crit: #ef4444;
    --high: #f97316;
    --med: #eab308;
    --low: #3b82f6;
    --ok: #10b981;
    --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
    --sans: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", Roboto, sans-serif;
  }

  * { box-sizing: border-box; }
  body {
    margin: 0;
    background: var(--bg);
    color: var(--text);
    font-family: var(--sans);
    -webkit-font-smoothing: antialiased;
    padding: 36px 24px 64px;
  }

  .wrap { max-width: 1120px; margin: 0 auto; }

  /* Top Header Block (Ref 1) */
  .kicker {
    font-family: var(--mono);
    font-size: 11px;
    letter-spacing: 0.14em;
    text-transform: uppercase;
    color: var(--text-dim);
    margin-bottom: 8px;
  }
  .top-row {
    display: flex;
    justify-content: space-between;
    align-items: flex-end;
    gap: 24px;
    flex-wrap: wrap;
    margin-bottom: 28px;
  }
  h1 {
    margin: 0;
    font-size: 34px;
    font-weight: 700;
    letter-spacing: -0.025em;
    line-height: 1.1;
  }
  .meta-line {
    margin-top: 10px;
    font-size: 13px;
    color: var(--text-dim);
    font-variant-numeric: tabular-nums;
  }
  .meta-line strong { color: var(--text); font-weight: 600; }

  /* Compact Industrial Upload Strip */
  .scan-bar {
    display: flex;
    align-items: center;
    gap: 8px;
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 8px;
    flex-wrap: wrap;
  }
  .scan-bar input[type="text"] {
    background: var(--bg);
    border: 1px solid var(--border);
    color: var(--text);
    padding: 8px 10px;
    border-radius: 4px;
    font-size: 13px;
    font-family: var(--mono);
    width: 195px;
  }
  .scan-bar input[type="text"]:focus {
    outline: none;
    border-color: var(--text-dim);
  }
  .file-label {
    background: var(--bg);
    border: 1px solid var(--border);
    color: var(--text-dim);
    padding: 8px 12px;
    border-radius: 4px;
    font-size: 12px;
    font-family: var(--mono);
    cursor: pointer;
    max-width: 210px;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .file-label:hover { border-color: var(--border-strong); color: var(--text); }
  .scan-bar input[type="file"] { display: none; }
  .btn-run {
    background: #f3f4f6;
    color: #111111;
    border: 1px solid #f3f4f6;
    padding: 8px 14px;
    border-radius: 4px;
    font-size: 12px;
    font-weight: 700;
    font-family: var(--mono);
    text-transform: uppercase;
    letter-spacing: 0.05em;
    cursor: pointer;
  }
  .btn-run:hover { background: #ffffff; }

  /* Recent Runs Strip (Sharp Rectangular Tabs, No Pills) */
  .runs-strip {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
    margin-bottom: 24px;
    padding-bottom: 16px;
    border-bottom: 1px solid var(--border);
  }
  .runs-label {
    font-family: var(--mono);
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 0.1em;
    color: var(--text-muted);
    margin-right: 6px;
  }
  .run-tab {
    background: var(--surface);
    border: 1px solid var(--border);
    color: var(--text-dim);
    padding: 5px 10px;
    border-radius: 4px;
    font-family: var(--mono);
    font-size: 11.5px;
    cursor: pointer;
    font-variant-numeric: tabular-nums;
  }
  .run-tab:hover { border-color: var(--border-strong); color: var(--text); }
  .run-tab.active {
    background: var(--surface-2);
    border-color: var(--text-dim);
    color: var(--text);
  }

  /* Hero Bento Grid (Ref 1 Exact Structure) */
  .bento-grid {
    display: grid;
    grid-template-columns: 1.05fr 1.95fr;
    gap: 14px;
    margin-bottom: 34px;
  }
  @media (max-width: 820px) {
    .bento-grid { grid-template-columns: 1fr; }
  }
  .hero-card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 28px 26px;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
  }
  .hero-num {
    font-size: 72px;
    font-weight: 700;
    letter-spacing: -0.04em;
    line-height: 1;
    font-variant-numeric: tabular-nums;
    margin: 12px 0 14px;
  }
  .hero-num span {
    font-size: 24px;
    font-weight: 500;
    color: var(--text-muted);
    letter-spacing: 0;
  }
  .hero-desc {
    font-size: 14px;
    color: var(--text-dim);
    line-height: 1.45;
  }

  .sub-grid {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 14px;
  }
  .stat-card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 20px 22px;
  }
  .stat-head {
    display: flex;
    align-items: center;
    gap: 8px;
    font-size: 13px;
    color: var(--text-dim);
    margin-bottom: 10px;
  }
  .dot {
    width: 7px;
    height: 7px;
    border-radius: 50%;
    display: inline-block;
  }
  .stat-val {
    font-size: 32px;
    font-weight: 700;
    letter-spacing: -0.02em;
    font-variant-numeric: tabular-nums;
    line-height: 1.1;
  }
  .stat-val small {
    font-size: 16px;
    font-weight: 400;
    color: var(--text-dim);
    margin-left: 4px;
  }
  .stat-sub {
    margin-top: 8px;
    font-size: 12px;
    color: var(--text-muted);
  }

  /* Pillar Breakdown Section (Ref 1 Bottom Section) */
  .section-bar {
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-bottom: 14px;
    flex-wrap: wrap;
    gap: 12px;
  }
  .section-title {
    font-family: var(--mono);
    font-size: 11px;
    letter-spacing: 0.14em;
    text-transform: uppercase;
    color: var(--text-dim);
  }
  .legend {
    display: flex;
    align-items: center;
    gap: 16px;
    font-size: 12px;
    color: var(--text-dim);
  }
  .legend span { display: flex; align-items: center; gap: 6px; }

  .pillar-list {
    border-top: 1px solid var(--border);
    margin-bottom: 34px;
  }
  .pillar-row {
    display: grid;
    grid-template-columns: 185px 60px 1fr 220px;
    align-items: center;
    gap: 16px;
    padding: 16px 4px;
    border-bottom: 1px solid var(--border);
  }
  @media (max-width: 780px) {
    .pillar-row { grid-template-columns: 1fr; gap: 8px; }
  }
  .pillar-name { font-size: 15px; font-weight: 600; }
  .pillar-weight { font-size: 12px; color: var(--text-muted); font-family: var(--mono); }
  .pillar-count {
    font-size: 16px;
    font-weight: 700;
    font-variant-numeric: tabular-nums;
    text-align: right;
  }
  .bar-track {
    height: 14px;
    background: var(--surface);
    border-radius: 2px;
    overflow: hidden;
    display: flex;
    gap: 2px;
  }
  .seg-crit { background: var(--crit); height: 100%; }
  .seg-high { background: var(--high); height: 100%; }
  .seg-medlow { background: var(--low); height: 100%; }
  .seg-clean { background: #262626; height: 100%; width: 100%; }
  .pillar-breakdown {
    text-align: right;
    font-size: 12px;
    color: var(--text-muted);
    font-variant-numeric: tabular-nums;
  }
  .pillar-breakdown strong { color: var(--text-dim); font-weight: 600; }

  /* Lower Split: Recommendation Box (Ref 2) + Findings Table */
  .bottom-grid {
    display: grid;
    grid-template-columns: 300px 1fr;
    gap: 16px;
    align-items: start;
  }
  @media (max-width: 900px) {
    .bottom-grid { grid-template-columns: 1fr; }
  }

  .verdict-card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 22px;
  }
  .verdict-card h2 {
    margin: 0 0 4px 0;
    font-size: 20px;
    font-weight: 700;
  }
  .sev-bars { margin: 20px 0 22px; display: flex; flex-direction: column; gap: 12px; }
  .sev-line {
    display: grid;
    grid-template-columns: 82px 1fr 24px;
    align-items: center;
    gap: 10px;
  }
  /* Sharp Rectangular Tags (No Pill Radius) */
  .sev-tag {
    font-family: var(--mono);
    font-size: 10.5px;
    font-weight: 700;
    letter-spacing: 0.06em;
    text-align: center;
    padding: 5px 6px;
    border-radius: 3px;
    text-transform: uppercase;
  }
  .tag-Critical { background: rgba(239, 68, 68, 0.16); color: #fca5a5; border: 1px solid rgba(239, 68, 68, 0.45); }
  .tag-High     { background: rgba(249, 115, 22, 0.16); color: #fdba74; border: 1px solid rgba(249, 115, 22, 0.45); }
  .tag-Medium   { background: rgba(234, 179, 8, 0.16);  color: #fde047; border: 1px solid rgba(234, 179, 8, 0.45); }
  .tag-Low      { background: rgba(59, 130, 246, 0.16); color: #93c5fd; border: 1px solid rgba(59, 130, 246, 0.45); }

  .mini-track {
    height: 6px;
    background: var(--bg);
    border-radius: 2px;
    overflow: hidden;
  }
  .mini-fill { height: 100%; background: var(--text-dim); }
  .sev-num {
    font-family: var(--mono);
    font-size: 12px;
    color: var(--text-dim);
    text-align: right;
  }
  .rec-box {
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: 5px;
    padding: 12px 14px;
    margin-top: 8px;
    font-size: 13.5px;
    font-weight: 600;
    line-height: 1.4;
  }

  /* Line-Level Findings Table */
  .table-card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 8px;
    overflow: hidden;
  }
  .table-head {
    padding: 16px 20px;
    border-bottom: 1px solid var(--border);
    display: flex;
    justify-content: space-between;
    align-items: center;
  }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th {
    text-align: left;
    padding: 11px 16px;
    font-family: var(--mono);
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    color: var(--text-muted);
    border-bottom: 1px solid var(--border);
    background: #161616;
  }
  td {
    padding: 14px 16px;
    border-bottom: 1px solid var(--border);
    vertical-align: top;
  }
  tr:last-child td { border-bottom: none; }
  tr:hover td { background: rgba(255, 255, 255, 0.015); }
  .rule-code { font-family: var(--mono); font-weight: 700; font-size: 12.5px; }
  .pen-txt { font-family: var(--mono); font-size: 12px; color: var(--text-dim); }
  .loc-file { font-family: var(--mono); font-size: 12px; color: var(--text); }
  .loc-line { font-family: var(--mono); font-size: 11.5px; color: var(--text-muted); margin-top: 2px; }
  pre.snip {
    margin: 0 0 6px 0;
    padding: 7px 10px;
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: 4px;
    font-family: var(--mono);
    font-size: 12px;
    color: #e5e7eb;
    white-space: pre-wrap;
    word-break: break-word;
  }
  .fix-txt { font-size: 12.5px; color: var(--text-dim); line-height: 1.4; }
  .empty-state {
    padding: 40px 24px;
    text-align: center;
    color: var(--text-dim);
    font-size: 14px;
  }
</style>
</head>
<body>
<div class="wrap">
  <div class="kicker">CODEBASE AUDIT · AST STATIC ENGINE · READ-ONLY</div>

  <div class="top-row">
    <div>
      <h1 id="projectTitle">AST Quality &amp; Security Auditor</h1>
      <div class="meta-line" id="metaLine">
        Upload a <strong>.py</strong> source file or <strong>.zip</strong> archive to inspect syntax trees without code execution
      </div>
    </div>

    <form class="scan-bar" id="scanForm">
      <input type="text" id="projectName" value="Student_Auth_Service" placeholder="project_name" required>
      <label class="file-label" for="codeFile" id="fileLabel">Choose .py / .zip</label>
      <input type="file" id="codeFile" accept=".py,.zip" required>
      <button type="submit" class="btn-run">Run Audit</button>
    </form>
  </div>

  <div class="runs-strip">
    <span class="runs-label">Audit History:</span>
    <div id="recentScans" style="display:flex;gap:6px;flex-wrap:wrap;">
      <span class="run-tab">No persisted runs yet</span>
    </div>
  </div>

  <!-- Hero Bento Grid (Ref 1 Layout) -->
  <div class="bento-grid">
    <div class="hero-card">
      <div class="kicker" style="margin:0;">COMPOSITE CODE HEALTH SCORE</div>
      <div class="hero-num" id="heroScore">--<span>/100</span></div>
      <div class="hero-desc" id="heroDesc">
        Weighted baseline of 100 pts across Security (50%), Complexity (30%), and Reliability (20%) AST rules.
      </div>
    </div>

    <div class="sub-grid">
      <div class="stat-card">
        <div class="stat-head"><span class="dot" style="background:var(--crit)"></span> Critical</div>
        <div class="stat-val" id="statCrit">0</div>
        <div class="stat-sub" id="subCrit">-20 pts penalty per finding</div>
      </div>

      <div class="stat-card">
        <div class="stat-head"><span class="dot" style="background:var(--high)"></span> High</div>
        <div class="stat-val" id="statHigh">0</div>
        <div class="stat-sub" id="subHigh">-15 pts penalty per finding</div>
      </div>

      <div class="stat-card">
        <div class="stat-head"><span class="dot" style="background:var(--low)"></span> Medium &amp; Low</div>
        <div class="stat-val" id="statMedLow">0</div>
        <div class="stat-sub" id="subMedLow">complexity &amp; reliability warnings</div>
      </div>

      <div class="stat-card">
        <div class="stat-head">Longitudinal Delta</div>
        <div class="stat-val" id="statDelta">--</div>
        <div class="stat-sub" id="subDelta">compared to initial baseline run</div>
      </div>
    </div>
  </div>

  <!-- Pillar Breakdown Bars (Ref 1 Lower Section) -->
  <div class="section-bar">
    <div class="section-title">WHAT EACH EVALUATION PILLAR FOUND</div>
    <div class="legend">
      <span><i class="dot" style="background:var(--crit)"></i> Critical</span>
      <span><i class="dot" style="background:var(--high)"></i> High</span>
      <span><i class="dot" style="background:var(--low)"></i> Medium &amp; low</span>
    </div>
  </div>

  <div class="pillar-list" id="pillarList">
    <div class="pillar-row">
      <div><div class="pillar-name">Security</div><div class="pillar-weight">50% weight · SEC-01..04</div></div>
      <div class="pillar-count">0</div>
      <div class="bar-track"><div class="seg-clean"></div></div>
      <div class="pillar-breakdown">0 crit · 0 high · 0 med · 0 low</div>
    </div>
    <div class="pillar-row">
      <div><div class="pillar-name">Complexity</div><div class="pillar-weight">30% weight · CMP-01..03</div></div>
      <div class="pillar-count">0</div>
      <div class="bar-track"><div class="seg-clean"></div></div>
      <div class="pillar-breakdown">0 crit · 0 high · 0 med · 0 low</div>
    </div>
    <div class="pillar-row">
      <div><div class="pillar-name">Reliability</div><div class="pillar-weight">20% weight · REL-01..03</div></div>
      <div class="pillar-count">0</div>
      <div class="bar-track"><div class="seg-clean"></div></div>
      <div class="pillar-breakdown">0 crit · 0 high · 0 med · 0 low</div>
    </div>
  </div>

  <!-- Bottom Split: Audit Report Card (Ref 2) + Line-Level Findings -->
  <div class="bottom-grid">
    <div class="verdict-card">
      <h2>Audit report</h2>
      <div class="kicker" style="margin:0;">FINDINGS, WORST FIRST</div>

      <div class="sev-bars">
        <div class="sev-line">
          <span class="sev-tag tag-Critical">CRITICAL</span>
          <div class="mini-track"><div class="mini-fill" id="barCrit" style="width:0%;background:var(--crit)"></div></div>
          <span class="sev-num" id="numCrit">0</span>
        </div>
        <div class="sev-line">
          <span class="sev-tag tag-High">HIGH</span>
          <div class="mini-track"><div class="mini-fill" id="barHigh" style="width:0%;background:var(--high)"></div></div>
          <span class="sev-num" id="numHigh">0</span>
        </div>
        <div class="sev-line">
          <span class="sev-tag tag-Medium">MEDIUM</span>
          <div class="mini-track"><div class="mini-fill" id="barMed" style="width:0%;background:var(--med)"></div></div>
          <span class="sev-num" id="numMed">0</span>
        </div>
        <div class="sev-line">
          <span class="sev-tag tag-Low">LOW</span>
          <div class="mini-track"><div class="mini-fill" id="barLow" style="width:0%;background:var(--low)"></div></div>
          <span class="sev-num" id="numLow">0</span>
        </div>
      </div>

      <div class="kicker" style="margin:0;">RECOMMENDATION</div>
      <div class="rec-box" id="recVerdict">Awaiting AST scan execution</div>
    </div>

    <div class="table-card">
      <div class="table-head">
        <span class="section-title">LINE-LEVEL AST DIAGNOSTICS</span>
        <span class="pen-txt" id="totalPenaltyLabel">0 pts deducted</span>
      </div>
      <div id="tableWrap">
        <div class="empty-state">Select a Python file above and click <strong>Run Audit</strong> to inspect AST nodes.</div>
      </div>
    </div>
  </div>
</div>

<script>
let activeScanId = null;

document.getElementById('codeFile').addEventListener('change', (e) => {
  const f = e.target.files[0];
  document.getElementById('fileLabel').textContent = f ? f.name : 'Choose .py / .zip';
});

async function loadHistory() {
  const res = await fetch('/api/history');
  const data = await res.json();
  const box = document.getElementById('recentScans');
  if (!data.length) return;
  box.innerHTML = data.map(s =>
    `<button type="button" class="run-tab ${s.scan_id === activeScanId ? 'active' : ''}" onclick="loadScan(${s.scan_id})">#${s.scan_id} ${s.project_name} · ${s.total_score}/100</button>`
  ).join('');
  if (activeScanId === null) {
    loadScan(data[0].scan_id);
  }
}

async function loadScan(scanId) {
  activeScanId = scanId;
  const res = await fetch(`/api/scans/${scanId}`);
  if (!res.ok) return;
  const data = await res.json();
  renderReport(data);
  document.querySelectorAll('.run-tab').forEach(btn => {
    btn.classList.toggle('active', btn.textContent.startsWith(`#${scanId} `));
  });
}

function renderReport(data) {
  const { scan, findings, project_history } = data;
  const uniqueFiles = new Set(findings.map(f => f.file_name)).size || 1;

  document.getElementById('projectTitle').textContent = scan.project_name;
  document.getElementById('metaLine').innerHTML =
    `<strong>${scan.loc_count.toLocaleString()}</strong> lines of Python · ` +
    `<strong>${findings.length}</strong> findings survived AST verification · ` +
    `scan <strong>#${scan.scan_id}</strong> · ${scan.scanned_at}`;

  // Hero Score
  const scoreEl = document.getElementById('heroScore');
  scoreEl.innerHTML = `${scan.total_score}<span>/100</span>`;
  scoreEl.style.color = scan.total_score >= 80 ? 'var(--ok)' : scan.total_score >= 50 ? 'var(--text)' : 'var(--crit)';

  const totalPenalty = findings.reduce((acc, f) => acc + f.penalty_weight, 0);
  document.getElementById('heroDesc').textContent =
    findings.length === 0
      ? 'Zero anti-patterns detected across all 10 deterministic AST inspection rules.'
      : `${findings.length} deterministic violations deducted ${totalPenalty} pts from the 100-point baseline.`;

  // Severity Counts
  const counts = { Critical: 0, High: 0, Medium: 0, Low: 0 };
  findings.forEach(f => { if (counts[f.severity] !== undefined) counts[f.severity]++; });

  document.getElementById('statCrit').textContent = counts.Critical;
  document.getElementById('statHigh').textContent = counts.High;
  document.getElementById('statMedLow').textContent = counts.Medium + counts.Low;
  document.getElementById('subMedLow').textContent = `${counts.Medium} medium · ${counts.Low} low severity`;

  // Longitudinal Delta
  const deltaEl = document.getElementById('statDelta');
  const subDeltaEl = document.getElementById('subDelta');
  if (project_history.length > 1) {
    const first = project_history[0].total_score;
    const diff = scan.total_score - first;
    const arrow = diff > 0 ? 'up' : diff < 0 ? 'down' : 'flat';
    deltaEl.innerHTML = `${diff >= 0 ? '+' + diff : diff}<small>${arrow}</small>`;
    deltaEl.style.color = diff > 0 ? 'var(--ok)' : diff < 0 ? 'var(--crit)' : 'var(--text)';
    subDeltaEl.textContent = `across ${project_history.length} scans (baseline #${project_history[0].scan_id}: ${first}/100)`;
  } else {
    deltaEl.innerHTML = `0<small>baseline</small>`;
    deltaEl.style.color = 'var(--text)';
    subDeltaEl.textContent = 'first recorded run for this repository';
  }

  // Pillar Breakdown Bars
  const pillars = [
    { name: 'Security', meta: '50% weight · SEC-01..04' },
    { name: 'Complexity', meta: '30% weight · CMP-01..03' },
    { name: 'Reliability', meta: '20% weight · REL-01..03' }
  ];
  const maxTotal = Math.max(1, ...pillars.map(p => findings.filter(f => f.category === p.name).length));

  document.getElementById('pillarList').innerHTML = pillars.map(p => {
    const pf = findings.filter(f => f.category === p.name);
    const c = pf.filter(f => f.severity === 'Critical').length;
    const h = pf.filter(f => f.severity === 'High').length;
    const m = pf.filter(f => f.severity === 'Medium').length;
    const l = pf.filter(f => f.severity === 'Low').length;
    const ml = m + l;

    const wCrit = (c / maxTotal) * 100;
    const wHigh = (h / maxTotal) * 100;
    const wMedLow = (ml / maxTotal) * 100;

    const barHtml = pf.length === 0
      ? `<div class="seg-clean"></div>`
      : `${c ? `<div class="seg-crit" style="width:${wCrit}%"></div>` : ''}` +
        `${h ? `<div class="seg-high" style="width:${wHigh}%"></div>` : ''}` +
        `${ml ? `<div class="seg-medlow" style="width:${wMedLow}%"></div>` : ''}`;

    return `
      <div class="pillar-row">
        <div><div class="pillar-name">${p.name}</div><div class="pillar-weight">${p.meta}</div></div>
        <div class="pillar-count">${pf.length}</div>
        <div class="bar-track">${barHtml}</div>
        <div class="pillar-breakdown"><strong>${c}</strong> crit · <strong>${h}</strong> high · <strong>${m}</strong> med · <strong>${l}</strong> low</div>
      </div>
    `;
  }).join('');

  // Left Audit Report Bars & Verdict (Ref 2)
  const maxSev = Math.max(1, counts.Critical, counts.High, counts.Medium, counts.Low);
  document.getElementById('numCrit').textContent = counts.Critical;
  document.getElementById('numHigh').textContent = counts.High;
  document.getElementById('numMed').textContent = counts.Medium;
  document.getElementById('numLow').textContent = counts.Low;

  document.getElementById('barCrit').style.width = `${(counts.Critical / maxSev) * 100}%`;
  document.getElementById('barHigh').style.width = `${(counts.High / maxSev) * 100}%`;
  document.getElementById('barMed').style.width = `${(counts.Medium / maxSev) * 100}%`;
  document.getElementById('barLow').style.width = `${(counts.Low / maxSev) * 100}%`;

  const recEl = document.getElementById('recVerdict');
  if (counts.Critical > 0 || counts.High > 0) {
    recEl.textContent = 'Rebuild or patch critical/high sinks before deployment';
    recEl.style.borderColor = 'rgba(239, 68, 68, 0.45)';
  } else if (counts.Medium > 0 || counts.Low > 0) {
    recEl.textContent = 'Fix complexity & reliability warnings before merge';
    recEl.style.borderColor = 'rgba(234, 179, 8, 0.45)';
  } else {
    recEl.textContent = 'Keep it — clean AST pass across all 10 rules';
    recEl.style.borderColor = 'rgba(16, 185, 129, 0.45)';
  }

  // Findings Table
  document.getElementById('totalPenaltyLabel').textContent = `-${totalPenalty} pts total deduction`;
  const wrap = document.getElementById('tableWrap');
  if (!findings.length) {
    wrap.innerHTML = `<div class="empty-state" style="color:var(--ok);">No AST violations detected. Codebase passed Security, Complexity, and Reliability checks.</div>`;
    return;
  }

  wrap.innerHTML = `
    <table>
      <thead>
        <tr>
          <th style="width:92px;">Rule</th>
          <th style="width:96px;">Severity</th>
          <th style="width:155px;">Location</th>
          <th>AST Node &amp; Remediation</th>
        </tr>
      </thead>
      <tbody>
        ${findings.map(f => `
          <tr>
            <td>
              <div class="rule-code">${f.rule_id}</div>
              <div class="pen-txt">-${f.penalty_weight} pts</div>
            </td>
            <td><span class="sev-tag tag-${f.severity}">${f.severity}</span></td>
            <td>
              <div class="loc-file">${f.file_name}</div>
              <div class="loc-line">Line ${f.line_number}</div>
            </td>
            <td>
              <pre class="snip">${f.snippet.replace(/</g, '&lt;')}</pre>
              <div class="fix-txt">${f.remediation_tip}</div>
            </td>
          </tr>
        `).join('')}
      </tbody>
    </table>
  `;
}

document.getElementById('scanForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const fd = new FormData();
  fd.append('project_name', document.getElementById('projectName').value);
  fd.append('file', document.getElementById('codeFile').files[0]);

  const res = await fetch('/api/scan', { method: 'POST', body: fd });
  const data = await res.json();
  if (!res.ok) {
    alert(data.detail || 'Scan failed');
    return;
  }
  activeScanId = data.scan.scan_id;
  renderReport(data);
  loadHistory();
});

loadHistory();
</script>
</body>
</html>
"""


@app.get("/", response_class=HTMLResponse)
def index():
    return DASHBOARD_HTML