"""Finding endpoints that are contacted at regular intervals.

A scan sees which connections exist, so a contact is timed to within one scan. Short ones are
usually still caught: the side that closes a connection keeps it in TIME_WAIT for 30 seconds or
more. The thresholds come from the simulation described in docs/design.md.
"""

import statistics
from collections.abc import Iterable
from dataclasses import dataclass

from tid.collector import Flow

MIN_CONTACTS = 12
WINDOW = 24            # most recent contacts that are compared
MIN_PERIOD = 30.0      # seconds; faster repeats cannot be told from one burst
MAX_SPREAD = 0.2       # median deviation from the period, as a share of it
MIN_REGULAR = 0.8      # share of intervals that must be within half a period

Target = tuple[str, int]  # (address, remote port)


@dataclass(frozen=True)
class Rhythm:
    period: float
    spread: float
    contacts: int
    since: float
    until: float


class ContactTracker:
    """Reports outgoing connections that were not there at the previous scan."""

    def __init__(self):
        self._known: set[tuple] = set()
        self._at: float | None = None

    def observe(self, flows: Iterable[Flow], now: float, interval: float) -> set[Target]:
        current = {(f.ip, f.port, f.proto, f.local_port) for f in flows if f.direction == "out"}
        # After a start, a pause or sleep nobody knows when these connections were opened.
        blind = self._at is None or not 0 <= now - self._at <= 3 * interval
        new = set() if blind else {(ip, port) for ip, port, *_ in current - self._known}
        self._known, self._at = current, now
        return new


def find_rhythm(times: list[float], interval: float) -> Rhythm | None:
    """The rhythm of the latest contacts, or None. `times` must be in ascending order."""
    contacts, previous = [], None
    for time in times:
        # Connections opened together, or split over two scans, are one contact.
        if previous is None or time - previous > 1.5 * interval:
            contacts.append(time)
        previous = time
    contacts = contacts[-WINDOW:]
    if len(contacts) < MIN_CONTACTS:
        return None
    gaps = [later - earlier for earlier, later in zip(contacts, contacts[1:], strict=False)]
    period = statistics.median(gaps)
    if period < max(MIN_PERIOD, 3 * interval):
        return None
    deviations = [abs(gap - period) / period for gap in gaps]
    spread = statistics.median(deviations)
    regular = sum(deviation <= 0.5 for deviation in deviations) / len(deviations)
    if spread > MAX_SPREAD or regular < MIN_REGULAR:
        return None
    return Rhythm(period, spread, len(contacts), contacts[0], contacts[-1])


def period_text(seconds: float) -> str:
    if seconds < 100:
        return f"{seconds:.0f} seconds"
    if seconds < 5400:
        return f"{seconds / 60:.0f} minutes"
    return f"{seconds / 3600:.1f} hours".replace(".0 ", " ")
