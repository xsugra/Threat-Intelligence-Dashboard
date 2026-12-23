"""Invented data for screenshots and for trying the interface.

Addresses come from the ranges reserved for documentation, and the organisations do not exist.
"""

import hashlib
import tempfile
import time
from pathlib import Path

from tid.addresses import IPAddress
from tid.beacons import find_rhythm
from tid.collector import Flow, Snapshot
from tid.feeds import FEEDS, Index
from tid.service import EXPECTED, INVESTIGATE, Service

# ip: (lat, lon, city, country, asn, org)
PLACES = {
    "203.0.113.66": (64.15, -21.94, "Reykjavík", "IS", 64496, "Hraunbær Hosting"),
    "198.51.100.23": (1.35, 103.82, "Singapore", "SG", 64497, "Straits Virtual Servers"),
    "192.0.2.144": (52.37, 4.90, "Amsterdam", "NL", 64498, "Polder Relay Foundation"),
    "203.0.113.9": (-23.55, -46.63, "São Paulo", "BR", 64499, "Paulista Banda Larga"),
    "198.51.100.80": (50.11, 8.68, "Frankfurt am Main", "DE", 64500, "Mainufer Cloud"),
    "192.0.2.10": (37.42, -122.08, "Mountain View", "US", 64501, "Orchard Search"),
    "192.0.2.53": (48.15, 17.11, "Bratislava", "SK", 64502, "Dunajnet"),
    "2001:db8:40::1c": (59.33, 18.07, "Stockholm", "SE", 64503, "Mälaren Edge Network"),
    "198.51.100.200": (39.04, -77.49, "Ashburn", "US", 64504, "Tidewater Compute"),
    "203.0.113.120": (35.68, 139.69, "Tokyo", "JP", 64505, "Kanda Package Mirror"),
}
HITS = {
    "203.0.113.66": {"c2intel": "Cobaltstrike", "ipsum": "6"},
    "198.51.100.23": {"ipsum": "4"},
    "192.0.2.144": {"tor": "", "ipsum": "3"},
    "203.0.113.9": {"ipsum": "5"},
}
ENTRIES = {"feodo": 12, "c2intel": 197, "drop4": 1488, "drop6": 81, "tor": 1290, "ipsum": 17204}


def _flows() -> list[Flow]:
    started = time.time() - 5400

    def out(ip, port, process, exe, pid, local, proto="tcp", status="ESTABLISHED", command=None,
            parents=("systemd",), findings=()):
        return Flow(ip, port, proto, "out", process, exe, "analyst", pid, local, status,
                    command or exe, parents, started, findings)

    firefox = "/usr/lib/firefox/firefox"
    return [
        out("203.0.113.66", 8443, "update-helper", "/tmp/.cache/update-helper", 4417, 51022,
            command="/tmp/.cache/update-helper --id 7 --token [hidden]",
            parents=("sh", "cron", "systemd"),
            findings=("update-helper runs from a temporary folder",)),
        out("198.51.100.23", 4444, "python3", "/usr/bin/python3.12", 3980, 49810,
            status="SYN_SENT", command="python3 /home/analyst/lab/listener_test.py",
            parents=("bash", "gnome-terminal-", "systemd")),
        Flow("203.0.113.9", 60112, "tcp", "in", "sshd", "/usr/sbin/sshd", "root", 812, 22,
             "ESTABLISHED", "sshd: root [priv]", ("sshd", "systemd"), started),
        out("198.51.100.80", 443, "firefox", firefox, 2210, 50114),
        out("192.0.2.10", 443, "firefox", firefox, 2210, 50120),
        out("192.0.2.10", 443, "firefox", firefox, 2210, 50121),
        out("192.0.2.53", 853, "systemd-resolved", "/usr/lib/systemd/systemd-resolved", 540, 41002),
        out("2001:db8:40::1c", 443, "code", "/usr/share/code/code", 2904, 50188),
        out("198.51.100.200", 443, "slack", "/usr/lib/slack/slack", 2551, 50201),
        out("203.0.113.120", 443, "apt", "/usr/bin/apt", 5120, 50310),
    ]


class DemoService(Service):
    demo = True

    def __init__(self):
        self._directory = tempfile.TemporaryDirectory(prefix="tid-demo-",
                                                      ignore_cleanup_errors=True)
        super().__init__(Path(self._directory.name), None, lambda: Snapshot(_flows()))
        self.host = "lab-workstation"
        now = time.time()
        for feed in FEEDS:
            index = Index((ip, hits[feed.id]) for ip, hits in HITS.items() if feed.id in hits)
            index.count = ENTRIES[feed.id]
            self.feeds._indexes[feed.id] = index
            self.feeds._updated[feed.id] = now - 2400
        self.geo.lookup = self._place
        self.geo.status = lambda: {"state": "ready", "updated": now - 5 * 86400, "error": ""}

        flows = _flows()
        self.store.record([f for f in flows if f.process in ("firefox", "systemd-resolved",
                                                             "slack", "code")], now - 6 * 86400)
        self.store.record([Flow("192.0.2.144", 9001, "tcp", "out", "firefox",
                                "/usr/lib/firefox/firefox", "analyst")], now - 5 * 3600)
        self.store.record([f for f in flows if f.process == "sshd"], now - 7200)
        self.store.record([f for f in flows if f.process == "update-helper"], now - 1800)
        for path in {flow.exe for flow in flows}:
            packaged = not path.startswith("/tmp/")
            self.store.set_executable(path, {
                "sha256": hashlib.sha256(f"demo {path}".encode()).hexdigest(),
                "origin": {"state": "packaged" if packaged else "unpackaged",
                           "by": path.rsplit("/", 1)[-1] if packaged else ""},
                "fingerprint": "demo", "checked": now})
        # Invented rhythms: a beacon with some jitter, and a chat client keeping in touch.
        for ip, port, period, jitter in (("203.0.113.66", 8443, 60, .2),
                                         ("198.51.100.200", 443, 300, .02)):
            times = [now - 20 - period * (30 - i) + period * jitter * ((i * 7) % 5 / 5)
                     for i in range(31)]
            for moment in times:
                self.store.add_contacts([(ip, port)], moment)
            self.store.set_rhythm(ip, port, find_rhythm(times, self.interval))
        self.scan()
        self.decide("203.0.113.9", INVESTIGATE,
                    "Asked the network team whether this is the São Paulo office.")
        self.decide("198.51.100.200", EXPECTED, "Company chat.")

    def inspect_executables(self) -> None:
        """The demo's programs do not exist on this machine."""

    @staticmethod
    def _place(address: IPAddress) -> dict:
        place = PLACES.get(str(address), (None, None, "", "", None, ""))
        return dict(zip(("lat", "lon", "city", "country", "asn", "org"), place, strict=True))

    def accepts(self, address: IPAddress) -> bool:
        return str(address) in PLACES or super().accepts(address)

    def start_update(self, what: str) -> bool:
        return False
