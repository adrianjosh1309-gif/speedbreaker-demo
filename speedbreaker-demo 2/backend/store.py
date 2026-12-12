"""
Off-chain audit log (SQLite). Detailed private records stay here;
only hashes/statuses/events are anchored on-chain (see chain.py events).
"""
import json
import os
import sqlite3
import time

DB_PATH = os.environ.get("SPEEDBREAKER_DB", "speedbreaker.db")


def _connect():
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        """CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts INTEGER NOT NULL,
            tx_id TEXT,
            step TEXT NOT NULL,
            outcome TEXT NOT NULL,
            reason TEXT,
            details TEXT
        )"""
    )
    return conn


def init_db():
    _connect().close()


def log_event(tx_id, step, outcome, reason="", details=None):
    conn = _connect()
    try:
        conn.execute(
            "INSERT INTO audit_log (ts, tx_id, step, outcome, reason, details) VALUES (?,?,?,?,?,?)",
            (int(time.time()), tx_id, step, outcome, reason,
             json.dumps(details) if details is not None else None),
        )
        conn.commit()
    finally:
        conn.close()


def get_audit(limit=200):
    conn = _connect()
    try:
        rows = conn.execute(
            "SELECT id, ts, tx_id, step, outcome, reason, details FROM audit_log ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [
            {"id": r[0], "ts": r[1], "txId": r[2], "step": r[3],
             "outcome": r[4], "reason": r[5],
             "details": json.loads(r[6]) if r[6] else None}
            for r in rows
        ]
    finally:
        conn.close()


def clear_audit():
    conn = _connect()
    try:
        conn.execute("DELETE FROM audit_log")
        conn.commit()
    finally:
        conn.close()
