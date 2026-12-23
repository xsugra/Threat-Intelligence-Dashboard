"""Offline location and network ownership.

DB-IP City Lite (CC BY 4.0) and RouteViews/DB-IP ASN data, as packaged by
https://github.com/sapics/ip-location-db and published on the npm registry.
"""

import base64
import hashlib
import io
import logging
import tarfile
import threading
from pathlib import Path

import maxminddb
import requests

from tid.addresses import IPAddress
from tid.feeds import USER_AGENT, download, explain

log = logging.getLogger(__name__)

REGISTRY = "https://registry.npmjs.org"
PACKAGES = {
    "@ip-location-db/asn-mmdb": ("asn.mmdb",),
    "@ip-location-db/dbip-city-mmdb": ("dbip-city-ipv4.mmdb", "dbip-city-ipv6.mmdb"),
}
MAX_ARCHIVE = 200 * 1024 * 1024


class GeoDatabase:
    def __init__(self, directory: Path):
        self.directory = directory
        self.error = ""
        self._readers: dict[str, maxminddb.Reader] = {}
        self._lock = threading.Lock()
        directory.mkdir(parents=True, exist_ok=True)
        self._open()

    def _open(self) -> None:
        readers = {}
        for name in (name for names in PACKAGES.values() for name in names):
            path = self.directory / name
            if path.exists():
                try:
                    # In-memory, so an update can replace the file on Windows too.
                    readers[name] = maxminddb.open_database(path, maxminddb.MODE_MEMORY)
                except (maxminddb.InvalidDatabaseError, OSError) as error:
                    log.warning("Cannot read %s: %s", path, error)
                    self.error = "The location data is damaged. Download it again."
        self._readers = readers

    def update(self) -> None:
        with self._lock:
            try:
                for package, names in PACKAGES.items():
                    self._fetch(package, names)
                self.error = ""
                self._open()
            except Exception as error:
                log.warning("Updating location data failed: %s", error)
                self.error = explain(error)

    def _fetch(self, package: str, names: tuple[str, ...]) -> None:
        response = requests.get(f"{REGISTRY}/{package}/latest", timeout=30,
                                headers={"User-Agent": USER_AGENT})
        response.raise_for_status()
        dist = response.json()["dist"]
        archive = download(dist["tarball"], limit=MAX_ARCHIVE, timeout=120)
        algorithm, _, expected = dist["integrity"].partition("-")
        if algorithm != "sha512" or \
                base64.b64encode(hashlib.sha512(archive).digest()).decode() != expected:
            raise ValueError("checksum mismatch")
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
            for name in names:
                member = tar.extractfile(f"package/{name}")
                if member is None:
                    raise ValueError(f"{name} is missing")
                temporary = self.directory / f"{name}.part"
                temporary.write_bytes(member.read())
                temporary.replace(self.directory / name)

    def lookup(self, address: IPAddress) -> dict:
        city = self._get(f"dbip-city-ipv{address.version}.mmdb", address)
        network = self._get("asn.mmdb", address)
        return {
            "lat": city.get("latitude"), "lon": city.get("longitude"),
            "city": city.get("city", ""), "country": city.get("country_code", ""),
            "asn": network.get("autonomous_system_number"),
            "org": network.get("autonomous_system_organization", ""),
        }

    def _get(self, name: str, address: IPAddress) -> dict:
        reader = self._readers.get(name)
        return (reader.get(str(address)) if reader else None) or {}

    def status(self) -> dict:
        built = [reader.metadata().build_epoch for reader in self._readers.values()]
        complete = len(built) == sum(len(names) for names in PACKAGES.values())
        return {"state": "ready" if complete else "missing",
                "updated": min(built) if built else None, "error": self.error}
