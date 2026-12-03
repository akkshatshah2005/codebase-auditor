import sqlite3
from pathlib import Path

DB_PATH = Path("audit.db")

RULES_SEED = [
    ("SEC-01", "Security", "Critical", 20, "Move hardcoded secrets to environment variables (os.getenv) or a .env file."),
    ("SEC-02", "Security", "Critical", 20, "Use parameterized queries (e.g., cursor.execute('... WHERE id=?', (val,))) instead of string formatting."),
    ("SEC-03", "Security", "High", 15, "Replace eval()/exec() with ast.literal_eval() and avoid pickle.loads() on untrusted input."),
    ("SEC-04", "Security", "High", 15, "Pass command arguments as a list with shell=False in subprocess calls."),
    ("CMP-01", "Complexity", "Medium", 8, "Flatten nested loops/conditionals using early returns or helper functions (keep depth < 3)."),
    ("CMP-02", "Complexity", "Medium", 7, "Refactor functions exceeding 50 lines into smaller, single-responsibility functions."),
    ("CMP-03", "Complexity", "Low", 4, "Group >5 function parameters into a dataclass, TypedDict, or configuration object."),
    ("REL-01", "Reliability", "Medium", 6, "Catch specific exception classes (e.g., except ValueError:) instead of bare except:."),
    ("REL-02", "Reliability", "Medium", 5, "Wrap file/network I/O inside a 'with' context manager or a 'try...except' block."),
    ("REL-03", "Reliability", "Low", 2, "Remove unused imports to keep the module namespace clean."),
]


def get_conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def init_db():
    with get_conn() as conn:
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            user_id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            email TEXT NOT NULL UNIQUE,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS projects (
            project_id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            project_name TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS scan_runs (
            scan_id INTEGER PRIMARY KEY AUTOINCREMENT,
            project_id INTEGER NOT NULL,
            total_score INTEGER NOT NULL,
            loc_count INTEGER NOT NULL,
            scanned_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (project_id) REFERENCES projects(project_id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS rules_catalog (
            rule_id TEXT PRIMARY KEY,
            category TEXT NOT NULL,
            severity TEXT NOT NULL,
            penalty_weight INTEGER NOT NULL,
            remediation_tip TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS audit_findings (
            finding_id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id INTEGER NOT NULL,
            rule_id TEXT NOT NULL,
            file_name TEXT NOT NULL,
            line_number INTEGER NOT NULL,
            snippet TEXT NOT NULL,
            FOREIGN KEY (scan_id) REFERENCES scan_runs(scan_id) ON DELETE CASCADE,
            FOREIGN KEY (rule_id) REFERENCES rules_catalog(rule_id)
        );
        """)
        conn.execute(
            "INSERT OR IGNORE INTO users (user_id, username, email) VALUES (1, 'akkshat_kartik', 'team@timscdr.edu')"
        )
        conn.executemany(
            "INSERT OR IGNORE INTO rules_catalog VALUES (?, ?, ?, ?, ?)",
            RULES_SEED
        )


if __name__ == "__main__":
    init_db()
    print("Database initialized with 5 3NF tables and 10 rules.")