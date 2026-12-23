# Threat Intelligence Dashboard

Local triage of one machine's network connections: which process talks to whom, and does
someone need to act. Python 3.11+, Flask, SQLite, plain JavaScript without a build step.

## Commands

```bash
python -m pip install -e '.[dev]'
pytest -q && ruff check .
tid serve --demo --no-open     # invented data, touches nothing
TID_DATA=/tmp/tid tid scan     # keep experiments out of ~/.tid
```

## Where things are

| Path | Holds |
| --- | --- |
| `tid/collector.py` | Reading connections with psutil |
| `tid/process.py` | The program behind a connection: hash, origin, parents, findings |
| `tid/beacons.py` | Timing new connections and finding regular contact |
| `tid/addresses.py` | What counts as public; finding addresses in text |
| `tid/feeds.py`, `tid/geo.py`, `tid/abuseipdb.py` | Sources |
| `tid/assess.py` | Evidence to verdict |
| `tid/service.py` | Everything above combined; the web and command line both use it |
| `tid/web.py`, `tid/static/` | Local page |
| `docs/design.md` | Rules, verdict table, visual language. Read before changing either |
| `docs/roadmap.md` | Ideas, ranked. Move an item out when it ships |
| `.claude/skills/` | Repeatable procedures: `add-feed`, `verify-ui` |

## Rules

- A failed or missing lookup is never shown as safe or stored as a score.
- Observed addresses leave the machine only through AbuseIPDB, and only with a key.
- Command lines are never stored, exported or logged; they can hold passwords.
- The server binds to 127.0.0.1. Do not add an option to change that without authentication.
- The page loads nothing from other hosts. Set text through `textContent`, never `innerHTML`.
- Every POST needs the `X-TID` header; it is the cross-site request protection.
- Red and amber mean a verdict. Use them for nothing else.
- Tests never use the network; `tests/conftest.py` enforces it.
