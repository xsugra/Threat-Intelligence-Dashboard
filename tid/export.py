"""Export formats: CSV for people, JSON for scripts, STIX 2.1 for threat platforms."""

import csv
import io
import json
import uuid
from datetime import UTC, datetime

from tid.assess import HOSTILE, SUSPECT

# Fixed namespace, so exporting twice yields the same STIX identifiers.
NAMESPACE = uuid.UUID("6f0c2b0e-6a53-4b0c-9a42-2f6d5f3b7d11")
CONTENT_TYPES = {"csv": "text/csv", "json": "application/json",
                 "stix": "application/stix+json;version=2.1"}


def _time(seconds: float) -> str:
    return datetime.fromtimestamp(seconds, UTC).isoformat(timespec="milliseconds") \
        .replace("+00:00", "Z")


def _cell(value) -> str:
    """Neutralise spreadsheet formulas: process names are chosen by other people."""
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def to_csv(endpoints: list[dict]) -> str:
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(["ip", "verdict", "evidence", "decision", "note", "processes", "sha256",
                     "ports", "asn", "organisation", "country", "city", "first_seen", "last_seen"])
    for row in endpoints:
        decision = row["decision"] or {}
        writer.writerow(map(_cell, [
            row["ip"], row["verdict"],
            "; ".join(f"{r['source']}: {r['text']}" for r in row["reasons"]),
            decision.get("state"), decision.get("note"),
            "; ".join(sorted({f["process"] or "unknown" for f in row["flows"]})),
            "; ".join(sorted({e["sha256"] for e in row["executables"].values() if e["sha256"]})),
            "; ".join(sorted({f"{f['direction']} {f['proto']}/{f['port']}"
                              for f in row["flows"]})),
            row["asn"], row["org"], row["country"], row["city"],
            _time(row["first_seen"]), _time(row["last_seen"]),
        ]))
    return out.getvalue()


def to_json(endpoints: list[dict]) -> str:
    """Everything except command lines, which can contain passwords."""
    endpoints = [{**row, "sockets": [{k: v for k, v in socket.items() if k != "command"}
                                     for socket in row["sockets"]]} for row in endpoints]
    return json.dumps(endpoints, indent=2, ensure_ascii=False)


def to_stix(endpoints: list[dict]) -> str:
    """Indicators for addresses judged bad, by evidence or by the analyst."""
    objects = []
    for row in endpoints:
        state = (row["decision"] or {}).get("state")
        confirmed = state == HOSTILE
        if state == "expected" or not (confirmed or row["verdict"] in (SUSPECT, HOSTILE)):
            continue
        kind = "ipv6-addr" if ":" in row["ip"] else "ipv4-addr"
        evidence = [f"{r['source']}: {r['text']}" for r in row["reasons"]]
        if confirmed:
            evidence.append("Confirmed hostile by the analyst")
        modified = max(row["last_seen"], (row["decision"] or {}).get("decided", 0))
        malicious = confirmed or row["verdict"] == HOSTILE
        objects.append({
            "type": "indicator", "spec_version": "2.1",
            "id": f"indicator--{uuid.uuid5(NAMESPACE, row['ip'])}",
            "created": _time(row["first_seen"]), "modified": _time(modified),
            "name": row["ip"], "description": ". ".join(evidence),
            "indicator_types": ["malicious-activity" if malicious else "anomalous-activity"],
            "pattern": f"[{kind}:value = '{row['ip']}']", "pattern_type": "stix",
            "valid_from": _time(row["first_seen"]),
        })
    bundle = {"type": "bundle", "id": f"bundle--{uuid.uuid4()}"}
    if objects:
        bundle["objects"] = objects
    return json.dumps(bundle, indent=2, ensure_ascii=False)


EXPORTERS = {"csv": to_csv, "json": to_json, "stix": to_stix}
