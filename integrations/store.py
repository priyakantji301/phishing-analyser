import json
import sqlite3
import time
from contextlib import closing
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent.parent / "data" / "gmail_results.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS gmail_results (
    message_id  TEXT PRIMARY KEY,
    thread_id   TEXT,
    received_at INTEGER,
    sender      TEXT,
    subject     TEXT,
    labels      TEXT,
    verdict     TEXT NOT NULL,
    total       INTEGER NOT NULL DEFAULT 0,
    report_json TEXT,
    error       TEXT,
    scanned_at  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_gmail_received ON gmail_results (received_at DESC);
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT
);
"""


def _connect():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init():
    with closing(_connect()) as conn:
        conn.executescript(SCHEMA)
        conn.commit()


def known_ids(ids):
    if not ids:
        return set()
    marks = ",".join("?" for _ in ids)
    with closing(_connect()) as conn:
        rows = conn.execute(
            f"SELECT message_id FROM gmail_results WHERE message_id IN ({marks})", list(ids)
        ).fetchall()
    return {r["message_id"] for r in rows}


def save_result(message_id, thread_id, received_at, sender, subject, labels,
                verdict, total, report=None, error=None):
    report_json = json.dumps(report, default=str) if report is not None else None
    with closing(_connect()) as conn:
        conn.execute(
            "INSERT OR REPLACE INTO gmail_results "
            "(message_id, thread_id, received_at, sender, subject, labels, verdict, "
            "total, report_json, error, scanned_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (message_id, thread_id, received_at, sender, subject, ",".join(labels),
             verdict, total, report_json, error, int(time.time())),
        )
        conn.commit()


def list_results(verdict=None, limit=100):
    sql = ("SELECT message_id, received_at, sender, subject, labels, verdict, total "
           "FROM gmail_results")
    params = []
    if verdict:
        sql += " WHERE verdict = ?"
        params.append(verdict)
    sql += " ORDER BY received_at DESC LIMIT ?"
    params.append(limit)
    with closing(_connect()) as conn:
        return conn.execute(sql, params).fetchall()


def get_result(message_id):
    with closing(_connect()) as conn:
        return conn.execute(
            "SELECT * FROM gmail_results WHERE message_id = ?", (message_id,)
        ).fetchone()


def counts():
    with closing(_connect()) as conn:
        rows = conn.execute(
            "SELECT verdict, COUNT(*) AS n FROM gmail_results GROUP BY verdict"
        ).fetchall()
        inbox = conn.execute(
            "SELECT COUNT(*) AS n FROM gmail_results WHERE verdict = 'High' "
            "AND (',' || COALESCE(labels, '') || ',') NOT LIKE '%,SPAM,%'"
        ).fetchone()
    out = {"High": 0, "Medium": 0, "Low": 0, "Error": 0}
    for r in rows:
        out[r["verdict"]] = r["n"]
    out["total"] = out["High"] + out["Medium"] + out["Low"] + out["Error"]
    out["high_in_inbox"] = inbox["n"]
    return out


def clear_results():
    with closing(_connect()) as conn:
        conn.execute("DELETE FROM gmail_results")
        conn.commit()


def get_meta(key, default=""):
    with closing(_connect()) as conn:
        row = conn.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
    return row["value"] if row and row["value"] is not None else default


def set_meta(key, value):
    with closing(_connect()) as conn:
        conn.execute("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)", (key, value))
        conn.commit()


def wipe_all():
    """Delete every stored result and setting, and scrub the freed pages."""
    with closing(_connect()) as conn:
        conn.execute("PRAGMA secure_delete = ON")
        conn.executescript("DELETE FROM gmail_results; DELETE FROM meta;")
        conn.commit()
        conn.execute("VACUUM")
