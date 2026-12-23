---
name: add-feed
description: Add or replace a blocklist in this project. Use when asked to add a threat feed, blocklist or IP reputation source, or when an existing feed changes its format.
---

# Add a feed

1. Check the licence, the update interval, and that the whole list can be downloaded without
   sending addresses anywhere. If each address must be queried, it is not a feed: follow
   `tid/abuseipdb.py` and make it opt-in.
2. Look at a real download before writing the parser.
3. In `tid/feeds.py`, add a parser yielding `(address or network, detail)` and a `Feed` entry.
   Set `may_be_empty` only if an empty list is a normal answer from this source.
4. In `tid/assess.py`, decide what a match means. `hostile` needs a list that is specific to
   malicious infrastructure. Shared hosting, Tor and scanners are `suspect` at most.
5. Update the table in `docs/design.md`, the source list in `README.md`, and `ENTRIES` in
   `tid/demo.py`.
6. Add the format to `BODIES` in `tests/test_feeds.py` and the verdict to `test_verdicts`.
7. Run `tid update` for real and compare the entry count with the download.
