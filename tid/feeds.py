"""Public blocklists: downloaded whole, matched locally."""

import csv
import ipaddress
import json
import logging
import threading
import time
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path

import requests

from tid import __version__
from tid.addresses import IPAddress

log = logging.getLogger(__name__)

USER_AGENT = f"threat-intelligence-dashboard/{__version__}"
MAX_BYTES = 32 * 1024 * 1024
STALE_AFTER = 3 * 86400
IPSUM_THRESHOLD = 3

Entry = tuple[str, str]  # (address or network, detail)


def _lines(text: str) -> Iterator[str]:
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            yield line


def parse_feodo(text: str) -> Iterator[Entry]:
    for row in json.loads(text):
        yield row["ip_address"], row.get("malware") or "botnet"


def parse_c2intel(text: str) -> Iterator[Entry]:
    for row in csv.reader(_lines(text)):
        if len(row) >= 2:
            yield row[0], row[1].removeprefix("Possible ").removesuffix(" C2 IP")


def parse_drop(text: str) -> Iterator[Entry]:
    for line in _lines(text):
        row = json.loads(line)
        if "cidr" in row:
            yield row["cidr"], row.get("sblid", "")


def parse_plain(text: str) -> Iterator[Entry]:
    for line in _lines(text):
        yield line, ""


def parse_ipsum(text: str) -> Iterator[Entry]:
    for line in _lines(text):
        address, count = line.split()
        yield address, str(int(count))


@dataclass(frozen=True)
class Feed:
    id: str
    name: str
    url: str
    homepage: str
    about: str
    parser: Callable[[str], Iterable[Entry]]
    may_be_empty: bool = False


FEEDS = (
    Feed("feodo", "Feodo Tracker",
         "https://feodotracker.abuse.ch/downloads/ipblocklist.json",
         "https://feodotracker.abuse.ch/",
         "Botnet command and control servers", parse_feodo, may_be_empty=True),
    Feed("c2intel", "C2IntelFeeds",
         "https://raw.githubusercontent.com/drb-ra/C2IntelFeeds/master/feeds/IPC2s-30day.csv",
         "https://github.com/drb-ra/C2IntelFeeds",
         "Command and control servers seen in the last 30 days", parse_c2intel),
    Feed("drop4", "Spamhaus DROP (IPv4)",
         "https://www.spamhaus.org/drop/drop_v4.json",
         "https://www.spamhaus.org/blocklists/do-not-route-or-peer/",
         "Networks run by criminal operators", parse_drop),
    Feed("drop6", "Spamhaus DROP (IPv6)",
         "https://www.spamhaus.org/drop/drop_v6.json",
         "https://www.spamhaus.org/blocklists/do-not-route-or-peer/",
         "Networks run by criminal operators", parse_drop),
    Feed("tor", "Tor exit nodes",
         "https://check.torproject.org/torbulkexitlist",
         "https://check.torproject.org/",
         "Addresses where Tor traffic leaves the network", parse_plain),
    Feed("ipsum", "IPsum",
         "https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt",
         "https://github.com/stamparm/ipsum",
         "How many public blocklists carry an address", parse_ipsum),
)


class Index:
    """Address lookup over single hosts and networks, one dict probe per prefix length."""

    def __init__(self, entries: Iterable[Entry] = ()):
        self._tables: dict[tuple[int, int], dict[int, str]] = {}
        self.count = 0
        for value, detail in entries:
            network = ipaddress.ip_network(value.strip(), strict=False)
            table = self._tables.setdefault((network.version, network.prefixlen), {})
            table[int(network.network_address)] = detail
            self.count += 1

    def get(self, address: IPAddress) -> str | None:
        number, best, best_length = int(address), None, -1
        for (version, length), table in self._tables.items():
            if version != address.version or length <= best_length:
                continue
            shift = address.max_prefixlen - length
            detail = table.get(number >> shift << shift)
            if detail is not None:
                best, best_length = detail, length
        return best


def download(url: str, limit: int = MAX_BYTES, timeout: int = 30) -> bytes:
    headers = {"User-Agent": USER_AGENT}
    with requests.get(url, headers=headers, timeout=timeout, stream=True) as response:
        response.raise_for_status()
        body = bytearray()
        for chunk in response.iter_content(65536):
            body += chunk
            if len(body) > limit:
                raise ValueError(f"larger than the {limit // 1048576} MB limit")
        return bytes(body)


def explain(error: Exception) -> str:
    """One short line for the interface; the full error goes to the log."""
    if isinstance(error, requests.HTTPError) and error.response is not None:
        return f"The server answered with HTTP {error.response.status_code}."
    if isinstance(error, requests.Timeout):
        return "The server did not answer in time."
    if isinstance(error, requests.ConnectionError):
        return "Could not connect. Check the network or proxy."
    if isinstance(error, (ValueError, KeyError, TypeError, AttributeError)):
        return "The download was not in the expected format."
    return "The update failed. See the log for details."


class FeedSet:
    def __init__(self, directory: Path, feeds: tuple[Feed, ...] = FEEDS):
        self.directory = directory
        self.feeds = feeds
        self._indexes: dict[str, Index] = {}
        self._updated: dict[str, float] = {}
        self._errors: dict[str, str] = {}
        self._update_lock = threading.Lock()
        directory.mkdir(parents=True, exist_ok=True)
        for feed in feeds:
            path = self._path(feed)
            if path.exists():
                try:
                    self._indexes[feed.id] = self._parse(feed, path.read_bytes())
                    self._updated[feed.id] = path.stat().st_mtime
                except Exception as error:
                    log.warning("Stored feed %s is unreadable: %s", feed.id, error)
                    self._errors[feed.id] = "The stored copy is damaged. Update the feeds."

    def _path(self, feed: Feed) -> Path:
        return self.directory / f"{feed.id}.feed"

    @staticmethod
    def _parse(feed: Feed, body: bytes) -> Index:
        index = Index(feed.parser(body.decode("utf-8")))
        if not index.count and not feed.may_be_empty:
            raise ValueError("no entries")
        return index

    def update(self) -> None:
        """Refresh every feed. A failure keeps the previous copy and is reported."""
        with self._update_lock:
            for feed in self.feeds:
                try:
                    body = download(feed.url)
                    index = self._parse(feed, body)
                    temporary = self._path(feed).with_suffix(".part")
                    temporary.write_bytes(body)
                    temporary.replace(self._path(feed))
                except Exception as error:
                    log.warning("Updating %s failed: %s", feed.name, error)
                    self._errors[feed.id] = explain(error)
                else:
                    self._indexes[feed.id] = index
                    self._updated[feed.id] = time.time()
                    self._errors.pop(feed.id, None)

    def due(self, max_age: float) -> bool:
        oldest = min((self._updated.get(feed.id, 0) for feed in self.feeds), default=0)
        return time.time() - oldest > max_age

    @property
    def ready(self) -> list[str]:
        return [feed.id for feed in self.feeds if feed.id in self._indexes]

    def match(self, address: IPAddress) -> dict[str, str]:
        hits = {}
        for feed_id, index in list(self._indexes.items()):
            detail = index.get(address)
            if detail is not None:
                hits[feed_id] = detail
        return hits

    def status(self) -> list[dict]:
        now, rows = time.time(), []
        for feed in self.feeds:
            updated, error = self._updated.get(feed.id), self._errors.get(feed.id, "")
            if feed.id not in self._indexes:
                state = "missing"
            elif now - (updated or 0) > STALE_AFTER:
                state = "stale"
            else:
                state = "ready"
            rows.append({
                "id": feed.id, "name": feed.name, "about": feed.about,
                "homepage": feed.homepage, "state": state, "updated": updated, "error": error,
                "entries": self._indexes[feed.id].count if feed.id in self._indexes else 0,
            })
        return rows
