"""SQLite persistence: endpoints, their flows, decisions and cached reputation."""

import json
import sqlite3
import threading
import time
from collections.abc import Iterable
from pathlib import Path

from tid.collector import Flow

SCHEMA = """
CREATE TABLE IF NOT EXISTS flows (
    ip TEXT NOT NULL, port INTEGER NOT NULL, proto TEXT NOT NULL, direction TEXT NOT NULL,
    process TEXT NOT NULL, exe TEXT NOT NULL, user TEXT NOT NULL,
    first_seen REAL NOT NULL, last_seen REAL NOT NULL, scans INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (ip, port, proto, direction, process, exe, user)
);
CREATE INDEX IF NOT EXISTS flows_last_seen ON flows (last_seen);
CREATE TABLE IF NOT EXISTS decisions (
    ip TEXT PRIMARY KEY, state TEXT NOT NULL, note TEXT NOT NULL,
    verdict TEXT NOT NULL, decided REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS reputation (
    ip TEXT PRIMARY KEY, checked REAL NOT NULL, data TEXT NOT NULL
);
"""


class Store:
    def __init__(self, path: Path | str):
        self._lock = threading.RLock()
        self._db = sqlite3.connect(path, check_same_thread=False, timeout=10)
        self._db.row_factory = sqlite3.Row
        with self._lock, self._db:
            if path != ":memory:":
                self._db.execute("PRAGMA journal_mode=WAL")
            self._db.executescript(SCHEMA)

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def record(self, flows: Iterable[Flow], now: float | None = None) -> None:
        now = now or time.time()
        # Inbound peers use a new source port each time; storing it would grow without limit.
        rows = {
            (f.ip, f.port if f.direction == "out" else f.local_port,
             f.proto, f.direction, f.process, f.exe, f.user)
            for f in flows
        }
        with self._lock, self._db:
            self._db.executemany(
                """INSERT INTO flows (ip, port, proto, direction, process, exe, user,
                                      first_seen, last_seen)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT DO UPDATE SET last_seen = excluded.last_seen, scans = scans + 1""",
                [(*row, now, now) for row in rows])

    def flows(self) -> dict[str, list[dict]]:
        with self._lock:
            rows = self._db.execute("SELECT * FROM flows ORDER BY last_seen DESC").fetchall()
        grouped: dict[str, list[dict]] = {}
        for row in rows:
            grouped.setdefault(row["ip"], []).append(dict(row))
        return grouped

    def prune(self, older_than: float) -> None:
        with self._lock, self._db:
            self._db.execute(
                "DELETE FROM flows WHERE last_seen < ? AND ip NOT IN (SELECT ip FROM decisions)",
                (older_than,))
            self._db.execute("DELETE FROM reputation WHERE checked < ?", (older_than,))

    def decisions(self) -> dict[str, dict]:
        with self._lock:
            return {row["ip"]: dict(row) for row in self._db.execute("SELECT * FROM decisions")}

    def decide(self, ip: str, state: str, note: str, verdict: str) -> None:
        with self._lock, self._db:
            self._db.execute("INSERT OR REPLACE INTO decisions VALUES (?, ?, ?, ?, ?)",
                             (ip, state, note, verdict, time.time()))

    def undecide(self, ip: str) -> None:
        with self._lock, self._db:
            self._db.execute("DELETE FROM decisions WHERE ip = ?", (ip,))

    def get_reputation(self, ip: str) -> dict | None:
        with self._lock:
            row = self._db.execute("SELECT * FROM reputation WHERE ip = ?", (ip,)).fetchone()
        return {**json.loads(row["data"]), "checked": row["checked"]} if row else None

    def set_reputation(self, ip: str, data: dict) -> None:
        with self._lock, self._db:
            self._db.execute("INSERT OR REPLACE INTO reputation VALUES (?, ?, ?)",
                             (ip, time.time(), json.dumps(data)))
