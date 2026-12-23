"""Turning evidence into a verdict. The table in docs/design.md mirrors this file."""

from collections.abc import Iterable
from dataclasses import dataclass

from tid.feeds import IPSUM_THRESHOLD

UNCHECKED, CLEAR, SUSPECT, HOSTILE = "unchecked", "clear", "suspect", "hostile"
RANK = {UNCHECKED: 0, CLEAR: 1, SUSPECT: 2, HOSTILE: 3}

ABUSE_HOSTILE = 75
ABUSE_SUSPECT = 25


@dataclass(frozen=True)
class Reason:
    source: str
    text: str
    level: str  # the verdict this reason supports on its own


def assess(hits: dict[str, str], reputation: dict | None,
           any_feed_ready: bool, findings: Iterable[str] = ()) -> tuple[str, list[Reason]]:
    reasons = []
    if "feodo" in hits:
        reasons.append(Reason("Feodo Tracker", f"{hits['feodo']} command and control server",
                              HOSTILE))
    if "c2intel" in hits:
        reasons.append(Reason("C2IntelFeeds", f"Probable {hits['c2intel']} server", HOSTILE))
    for feed_id in ("drop4", "drop6"):
        if feed_id in hits:
            record = f", record {hits[feed_id]}" if hits[feed_id] else ""
            reasons.append(Reason("Spamhaus DROP", f"In a criminally operated network{record}",
                                  HOSTILE))
    if reputation:
        score, reports = reputation["score"], reputation["reports"]
        level = HOSTILE if score >= ABUSE_HOSTILE else SUSPECT if score >= ABUSE_SUSPECT else CLEAR
        noun = "report" if reports == 1 else "reports"
        reasons.append(Reason("AbuseIPDB", f"{score}% confidence from {reports} {noun}", level))
    if "ipsum" in hits:
        count = int(hits["ipsum"])
        noun = "blocklist" if count == 1 else "blocklists"
        reasons.append(Reason("IPsum", f"On {count} public {noun}",
                              SUSPECT if count >= IPSUM_THRESHOLD else CLEAR))
    if "tor" in hits:
        reasons.append(Reason("Tor Project", "Tor exit node", SUSPECT))

    reasons += [Reason("Process", text, SUSPECT) for text in findings]

    reasons.sort(key=lambda reason: -RANK[reason.level])
    if reasons:
        return reasons[0].level, reasons
    return (CLEAR if any_feed_ready else UNCHECKED), reasons
