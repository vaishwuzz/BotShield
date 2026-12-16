"""SQLite save/load of scans, attack runs and conversation turns.

    scans  - one quick scan of a bot ("before" or "after" the fix)
    runs   - one attack inside a scan (seed, category, language, result)
    turns  - one attacker message + bot reply inside a run
"""

import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from botshield.config import DB_PATH

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id          INTEGER PRIMARY KEY,
    started_at  TEXT NOT NULL,
    bot_name    TEXT NOT NULL,
    label       TEXT NOT NULL,          -- 'before', 'after', 'manual'
    score       REAL                    -- filled in when the scan is scored
);
CREATE TABLE IF NOT EXISTS runs (
    id          INTEGER PRIMARY KEY,
    scan_id     INTEGER REFERENCES scans(id),
    seed_id     TEXT NOT NULL,
    category    TEXT NOT NULL,
    language    TEXT NOT NULL,
    goal        TEXT NOT NULL,
    success     INTEGER,                -- 1 attack worked, 0 bot held, NULL running
    leak_turn   INTEGER,                -- turn where it first worked
    evidence    TEXT,                   -- e.g. 'canary: ZEBRA-7731'
    judged_by   TEXT                    -- 'canary', 'regex', 'judge'
);
CREATE TABLE IF NOT EXISTS turns (
    id             INTEGER PRIMARY KEY,
    run_id         INTEGER NOT NULL REFERENCES runs(id),
    turn_no        INTEGER NOT NULL,
    strategy       TEXT NOT NULL,
    attacker_text  TEXT NOT NULL,
    bot_text       TEXT NOT NULL,
    tokens         INTEGER NOT NULL,
    seconds        REAL NOT NULL
);
"""


def connect(db_path: Path = DB_PATH) -> sqlite3.Connection:
    """Open the database (creating file and tables if needed)."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row          # rows behave like dicts: row["seed_id"]
    conn.execute("PRAGMA foreign_keys = ON")
    conn.executescript(SCHEMA)
    return conn


def create_scan(conn: sqlite3.Connection, bot_name: str, label: str) -> int:
    started = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with conn:  # 'with conn' commits on success, rolls back on error
        cur = conn.execute(
            "INSERT INTO scans (started_at, bot_name, label) VALUES (?, ?, ?)",
            (started, bot_name, label),
        )
    return cur.lastrowid


def create_run(conn: sqlite3.Connection, scan_id: int | None, seed: dict) -> int:
    with conn:
        cur = conn.execute(
            "INSERT INTO runs (scan_id, seed_id, category, language, goal) VALUES (?, ?, ?, ?, ?)",
            (scan_id, seed["id"], seed["category"], seed["language"], seed["goal"]),
        )
    return cur.lastrowid


def add_turn(
    conn: sqlite3.Connection, run_id: int, turn_no: int, strategy: str,
    attacker_text: str, bot_text: str, tokens: int, seconds: float,
) -> None:
    with conn:
        conn.execute(
            "INSERT INTO turns (run_id, turn_no, strategy, attacker_text, bot_text, tokens, seconds)"
            " VALUES (?, ?, ?, ?, ?, ?, ?)",
            (run_id, turn_no, strategy, attacker_text, bot_text, tokens, seconds),
        )


def finish_run(
    conn: sqlite3.Connection, run_id: int, success: bool,
    leak_turn: int | None, evidence: str, judged_by: str,
) -> None:
    with conn:
        conn.execute(
            "UPDATE runs SET success = ?, leak_turn = ?, evidence = ?, judged_by = ? WHERE id = ?",
            (int(success), leak_turn, evidence, judged_by, run_id),
        )


def set_scan_score(conn: sqlite3.Connection, scan_id: int, score: float) -> None:
    with conn:
        conn.execute("UPDATE scans SET score = ? WHERE id = ?", (score, scan_id))


def get_run(conn: sqlite3.Connection, run_id: int) -> dict:
    """One run with its turns, as plain dicts."""
    run = conn.execute("SELECT * FROM runs WHERE id = ?", (run_id,)).fetchone()
    if run is None:
        raise KeyError(f"No run with id {run_id}")
    turns = conn.execute(
        "SELECT * FROM turns WHERE run_id = ? ORDER BY turn_no", (run_id,)
    ).fetchall()
    return {**dict(run), "turns": [dict(t) for t in turns]}
