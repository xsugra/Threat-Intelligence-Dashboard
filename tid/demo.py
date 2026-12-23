"""Invented data for screenshots and for trying the interface.

Addresses come from the ranges reserved for documentation, and the organisations do not exist.
"""

import tempfile
import time
from pathlib import Path

from tid.addresses import IPAddress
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
    def out(ip, port, process, exe, pid, local, proto="tcp", status="ESTABLISHED"):
        return Flow(ip, port, proto, "out", process, exe, "analyst", pid, local, status)

    firefox = "/usr/lib/firefox/firefox"
    return [
        out("203.0.113.66", 8443, "update-helper", "/tmp/.cache/update-helper", 4417, 51022),
        out("198.51.100.23", 4444, "python3", "/usr/bin/python3.12", 3980, 49810,
            status="SYN_SENT"),
        Flow("203.0.113.9", 60112, "tcp", "in", "sshd", "/usr/sbin/sshd", "root", 812, 22,
             "ESTABLISHED"),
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
        self.scan()
        self.decide("203.0.113.9", INVESTIGATE,
                    "Asked the network team whether this is the São Paulo office.")
        self.decide("198.51.100.200", EXPECTED, "Company chat.")

    @staticmethod
    def _place(address: IPAddress) -> dict:
        place = PLACES.get(str(address), (None, None, "", "", None, ""))
        return dict(zip(("lat", "lon", "city", "country", "asn", "org"), place, strict=True))

    def accepts(self, address: IPAddress) -> bool:
        return str(address) in PLACES or super().accepts(address)

    def start_update(self, what: str) -> bool:
        return False
