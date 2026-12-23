"""SQLite persistence: endpoints, their flows, decisions and cached reputation."""

import json
import sqlite3
import threading
import time
from collections.abc import Iterable
from pathlib import Path

from tid.beacons import Rhythm
from tid.collector import Flow

CONTACTS_KEPT = 100  # for each address and port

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
CREATE TABLE IF NOT EXISTS findings (
    ip TEXT NOT NULL, exe TEXT NOT NULL, text TEXT NOT NULL, last_seen REAL NOT NULL,
    PRIMARY KEY (ip, exe, text)
);
CREATE TABLE IF NOT EXISTS contacts (
    ip TEXT NOT NULL, port INTEGER NOT NULL, seen REAL NOT NULL, PRIMARY KEY (ip, port, seen)
);
CREATE TABLE IF NOT EXISTS rhythms (
    ip TEXT NOT NULL, port INTEGER NOT NULL, period REAL NOT NULL, spread REAL NOT NULL,
    contacts INTEGER NOT NULL, since REAL NOT NULL, until REAL NOT NULL, PRIMARY KEY (ip, port)
);
CREATE TABLE IF NOT EXISTS executables (
    path TEXT PRIMARY KEY, checked REAL NOT NULL, data TEXT NOT NULL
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

    def record(self, flows: list[Flow], now: float | None = None) -> None:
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
        self.add_findings(((f.ip, f.exe, text) for f in flows for text in f.findings), now)

    def add_findings(self, rows: Iterable[tuple[str, str, str]], now: float | None = None) -> None:
        """Keep what was wrong with a process, so it still counts after the process ends."""
        with self._lock, self._db:
            self._db.executemany("INSERT OR REPLACE INTO findings VALUES (?, ?, ?, ?)",
                                 [(*row, now or time.time()) for row in rows])

    def findings(self) -> dict[str, list[str]]:
        with self._lock:
            rows = self._db.execute(
                "SELECT DISTINCT ip, text FROM findings ORDER BY text").fetchall()
        grouped: dict[str, list[str]] = {}
        for row in rows:
            grouped.setdefault(row["ip"], []).append(row["text"])
        return grouped

    def add_contacts(self, targets: Iterable[tuple[str, int]], now: float) -> None:
        targets = list(targets)
        with self._lock, self._db:
            self._db.executemany("INSERT OR IGNORE INTO contacts VALUES (?, ?, ?)",
                                 [(ip, port, now) for ip, port in targets])
            self._db.executemany(
                """DELETE FROM contacts WHERE ip = ?1 AND port = ?2 AND seen NOT IN (
                       SELECT seen FROM contacts WHERE ip = ?1 AND port = ?2
                       ORDER BY seen DESC LIMIT ?3)""",
                [(ip, port, CONTACTS_KEPT) for ip, port in targets])

    def contacts(self, ip: str, port: int) -> list[float]:
        with self._lock:
            return [row["seen"] for row in self._db.execute(
                "SELECT seen FROM contacts WHERE ip = ? AND port = ? ORDER BY seen", (ip, port))]

    def set_rhythm(self, ip: str, port: int, rhythm: Rhythm) -> None:
        with self._lock, self._db:
            self._db.execute("INSERT OR REPLACE INTO rhythms VALUES (?, ?, ?, ?, ?, ?, ?)",
                             (ip, port, rhythm.period, rhythm.spread, rhythm.contacts,
                              rhythm.since, rhythm.until))

    def rhythms(self) -> dict[str, list[dict]]:
        with self._lock:
            rows = self._db.execute("SELECT * FROM rhythms ORDER BY port").fetchall()
        grouped: dict[str, list[dict]] = {}
        for row in rows:
            grouped.setdefault(row["ip"], []).append(dict(row))
        return grouped

    def executables(self) -> dict[str, dict]:
        with self._lock:
            rows = self._db.execute("SELECT path, data FROM executables").fetchall()
        return {row["path"]: json.loads(row["data"]) for row in rows}

    def set_executable(self, path: str, data: dict) -> None:
        with self._lock, self._db:
            self._db.execute("INSERT OR REPLACE INTO executables VALUES (?, ?, ?)",
                             (path, data["checked"], json.dumps(data)))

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
            self._db.execute("DELETE FROM findings WHERE ip NOT IN (SELECT ip FROM flows)")
            self._db.execute("DELETE FROM contacts WHERE seen < ?", (older_than,))
            self._db.execute("DELETE FROM rhythms WHERE ip NOT IN (SELECT ip FROM flows)")
            self._db.execute("DELETE FROM executables WHERE path NOT IN (SELECT exe FROM flows)")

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
