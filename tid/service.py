"""The application itself, independent of the web page and the command line."""

import logging
import os
import socket
import sys
import threading
import time
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
from pathlib import Path

from tid.abuseipdb import CACHE_FOR, AbuseIPDB
from tid.addresses import IPAddress, extract, is_public, parse
from tid.assess import HOSTILE, RANK, SUSPECT, assess
from tid.collector import Snapshot, collect
from tid.feeds import FeedSet
from tid.geo import GeoDatabase
from tid.process import fingerprint, inspect
from tid.store import Store

log = logging.getLogger(__name__)

RECENT = 24 * 3600
KEEP = 90 * 86400
FEED_MAX_AGE = 12 * 3600
FEED_RETRY = 3600
LOOKUPS_PER_SCAN = 20
CHECK_LIMIT = 500
CHECK_LOOKUPS = 25
NOTE_LIMIT = 2000

EXPECTED, INVESTIGATE = "expected", "investigate"
DECISIONS = (EXPECTED, INVESTIGATE, HOSTILE)


def data_directory() -> Path:
    path = Path(os.environ.get("TID_DATA") or Path.home() / ".tid").expanduser()
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    return path


def block_command(ip: str, platform: str = sys.platform) -> str:
    """A command that blocks outbound traffic. Shown to the user, never executed."""
    if platform == "win32":
        return (f'netsh advfirewall firewall add rule name="Block {ip}" '
                f"dir=out action=block remoteip={ip}")
    v6 = ":" in ip
    if platform == "darwin":
        family, gateway = ("-inet6", "::1") if v6 else ("-inet", "127.0.0.1")
        return f"sudo route -n add {family} -host {ip} {gateway} -blackhole"
    return f"sudo {'ip6tables' if v6 else 'iptables'} -I OUTPUT -d {ip} -j DROP"


class Service:
    demo = False

    def __init__(self, directory: Path, abuse_key: str | None = None,
                 collector: Callable[[], Snapshot] = collect):
        self.store = Store(directory / "tid.sqlite3")
        self.feeds = FeedSet(directory / "feeds")
        self.geo = GeoDatabase(directory / "geo")
        self.abuse = AbuseIPDB(self.store, abuse_key)
        self.host = socket.gethostname()
        self.interval = 30
        self._collect = collector
        self._scan_lock = threading.Lock()
        self._live: dict[str, list] = {}
        self._scan = {"at": None, "connections": 0, "limitation": "", "error": ""}
        self._updating: set[str] = set()
        self._updating_lock = threading.Lock()
        self._wake = threading.Event()

    # Scanning

    def scan(self) -> None:
        with self._scan_lock:
            try:
                snapshot = self._collect()
                self.store.record(snapshot.flows)
            except Exception as error:
                log.exception("Scan failed")
                self._live = {}
                self._scan["error"] = f"The last scan failed: {type(error).__name__}."
                return
            live: dict[str, list] = {}
            for flow in snapshot.flows:
                live.setdefault(flow.ip, []).append(flow)
            self._live = live
            self._scan = {"at": time.time(), "connections": len(snapshot.flows),
                          "limitation": snapshot.limitation, "error": ""}

    def inspect_executables(self) -> None:
        """Hash the programs behind live connections and look up where they come from."""
        users: dict[str, set[tuple[str, str]]] = {}
        for ip, flows in self._live.items():
            for flow in flows:
                if flow.exe and not flow.deleted:
                    users.setdefault(flow.exe, set()).add((ip, flow.process))
        known = self.store.executables()
        for path, seen in users.items():
            entry = known.get(path)
            try:
                current = fingerprint(path)
            except OSError:
                continue
            if entry is None or entry["fingerprint"] != current:
                entry = inspect(path)
                if entry is None:
                    continue
                self.store.set_executable(path, entry)
            if entry["origin"]["state"] == "invalid":
                self.store.add_findings(
                    (ip, path, f"{name} was changed after it was signed") for ip, name in seen)

    def enrich(self) -> None:
        """Slower lookups about live connections, after a scan."""
        self.inspect_executables()
        self._ask_abuseipdb()

    def _ask_abuseipdb(self) -> None:
        if not self.abuse.enabled:
            return
        due = [ip for ip in self._live
               if (known := self.store.get_reputation(ip)) is None
               or time.time() - known["checked"] > CACHE_FOR]
        for ip in due[:LOOKUPS_PER_SCAN]:
            if not self.abuse.refresh(ip):
                break

    def monitor(self) -> None:
        """Scan forever. Runs in a daemon thread."""
        last_feed_attempt, last_prune = 0.0, 0.0
        while True:
            try:
                self.scan()
                self.enrich()
                now = time.time()
                if self.feeds.due(FEED_MAX_AGE) and now - last_feed_attempt > FEED_RETRY:
                    last_feed_attempt = now
                    self.start_update("feeds")
                if now - last_prune > 86400:
                    last_prune = now
                    self.store.prune(now - KEEP)
            except Exception:
                log.exception("Monitoring step failed")
            self._wake.wait(self.interval)
            self._wake.clear()

    def scan_now(self) -> None:
        self.scan()
        self._wake.set()

    def start_update(self, what: str) -> bool:
        """Update "feeds" or "geo" in the background. False if already running."""
        with self._updating_lock:
            if what in self._updating:
                return False
            self._updating.add(what)

        def work():
            try:
                (self.feeds if what == "feeds" else self.geo).update()
            finally:
                with self._updating_lock:
                    self._updating.discard(what)

        threading.Thread(target=work, daemon=True, name=f"update-{what}").start()
        return True

    # Reading

    def accepts(self, address: IPAddress) -> bool:
        return is_public(address)

    def evaluate(self, address: IPAddress, findings: Iterable[str] = ()) -> dict:
        ip = str(address)
        reputation = self.abuse.cached(ip)
        verdict, reasons = assess(self.feeds.match(address), reputation,
                                  bool(self.feeds.ready), findings)
        return {"ip": ip, "verdict": verdict, "reasons": [asdict(r) for r in reasons],
                "reputation": reputation, **self.geo.lookup(address)}

    def endpoints(self) -> list[dict]:
        now, live, decisions, rows = time.time(), self._live, self.store.decisions(), []
        findings, executables = self.store.findings(), self.store.executables()
        for ip, flows in self.store.flows().items():
            row = self.evaluate(parse(ip), findings.get(ip, ()))
            decision = decisions.get(ip)
            last_seen = flows[0]["last_seen"]
            bay = self._bay(row["verdict"], decision)
            if bay == "quiet" and ip not in live and now - last_seen > RECENT:
                continue
            row.update({
                "bay": bay, "live": ip in live,
                "first_seen": min(flow["first_seen"] for flow in flows), "last_seen": last_seen,
                "decision": decision, "flows": flows,
                "sockets": [asdict(flow) for flow in live.get(ip, [])],
                "executables": {flow["exe"]: executables[flow["exe"]] for flow in flows
                                if flow["exe"] in executables},
                "block": block_command(ip),
            })
            rows.append(row)
        rows.sort(key=lambda r: (-RANK[r["verdict"]], not r["live"], -r["first_seen"], r["ip"]))
        return rows

    @staticmethod
    def _bay(verdict: str, decision: dict | None) -> str:
        flagged = verdict in (SUSPECT, HOSTILE)
        if decision is None:
            return "decide" if flagged else "quiet"
        if decision["state"] != EXPECTED:
            return "working"
        worse = RANK[verdict] > RANK[decision["verdict"]]
        return "decide" if flagged and worse else "quiet"

    def state(self) -> dict:
        return {
            "host": self.host, "demo": self.demo, "now": time.time(), "interval": self.interval,
            "scan": self._scan, "endpoints": self.endpoints(),
            "sources": {"feeds": self.feeds.status(), "geo": self.geo.status(),
                        "abuse": self.abuse.status(), "updating": sorted(self._updating)},
        }

    # Acting

    def decide(self, ip: str, state: str | None, note: str = "") -> bool:
        """Record a decision, or clear it when state is None. False for unknown input."""
        address = parse(ip)
        if address is None or str(address) not in self.store.flows():
            return False
        if state is None:
            self.store.undecide(str(address))
            return True
        if state not in DECISIONS:
            return False
        verdict = self.evaluate(address, self.store.findings().get(str(address), ()))["verdict"]
        self.store.decide(str(address), state, note.strip()[:NOTE_LIMIT], verdict)
        return True

    def check(self, text: str) -> dict:
        """Assess every public address found in free text."""
        found = extract(text)
        public = [address for address in found if self.accepts(address)]
        chosen = public[:CHECK_LIMIT]
        if self.abuse.enabled and chosen:
            with ThreadPoolExecutor(5) as pool:
                list(pool.map(self.abuse.refresh, map(str, chosen[:CHECK_LOOKUPS])))
        seen = self.store.flows()
        results = [{**self.evaluate(address), "seen": str(address) in seen} for address in chosen]
        results.sort(key=lambda row: -RANK[row["verdict"]])
        return {"results": results, "ignored": len(found) - len(public),
                "truncated": len(public) - len(chosen)}
