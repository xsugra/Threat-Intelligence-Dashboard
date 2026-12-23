# Design

## What it is for

One question, answered on one machine: **which process is talking to whom, and does
someone need to act on it?** The user is an analyst, a student in a lab, or an
administrator doing triage on a host. It is not a SIEM, an EDR, or a packet sniffer.

## Rules the code must keep

1. **Never show "safe" when the answer is "not checked".** A failed lookup, a missing
   key and an empty feed are all visible states. Verdicts are `hostile`, `suspect`,
   `clear` (checked, nothing found) and `unchecked`.
2. **Every verdict carries its evidence.** No invented composite score.
3. **Observed addresses stay on the machine** unless the user sets an AbuseIPDB key.
   Feeds and location data are downloaded whole and matched locally.
4. **The tool never changes the host.** It prints a block command; a person runs it.
5. **Loopback only.** The page has no CDN, remote font, tile server or tracker.

## Approaches considered

| Approach | Trade-off | Outcome |
| --- | --- | --- |
| Restyle the Folium map | Cheap, but a static picture with no process, history or decisions | Rejected |
| React and FastAPI | Familiar, but a second toolchain to keep patched for one screen | Rejected |
| Flask, SQLite and plain JavaScript | Less scaffolding, few dependencies, no build step | **Chosen** |

## Verdicts

| Evidence | Verdict |
| --- | --- |
| Feodo Tracker, C2IntelFeeds or Spamhaus DROP match | hostile |
| AbuseIPDB confidence 75 or more | hostile |
| AbuseIPDB confidence 25 to 74 | suspect |
| IPsum: on 3 or more blocklists | suspect |
| Tor exit node | suspect |
| At least one source answered, none of the above | clear |
| Program or script runs from a temporary folder, or from memory only | suspect |
| Regular contact by a program nobody vouches for (see below) | suspect |
| Program was changed after it was signed | suspect |
| No source answered | unchecked |

A decision of "expected" is remembered with the verdict it was made against. If the
verdict later gets worse, the endpoint returns to "Needs a decision".

Process findings are kept with the address, so they still count after the process has ended.
These are shown but do not flag anything, because ordinary software does them all the time: no
signature, no system package, and a file deleted since the process started. Command lines can hold
passwords. They are shown with obvious secrets hidden, only while the process runs, and are never
stored or exported.

### Regular contact

The time of each new outgoing connection is kept per address and port. Twelve or more contacts
count as regular when the median deviation from the period is at most 20% and four in five
intervals are within half a period of it. In simulations of 200 contacts each, random traffic
(Poisson and log-normal) never reached this in 300 runs. Beacons with up to 37% jitter were found
in every run, with 50% jitter in about two of three at a 60 second period.

Regularity alone is not suspicious: mail, chat and update checks do the same. It flags an address
only if the program is not signed or packaged, is an interpreter, or was never seen. Otherwise it
is shown without changing the verdict.

It cannot see periods under 30 seconds, one connection that stays open, or a server that closes
first within a single scan. A daily beacon needs twelve days.

## Interface

The reference is the **air traffic control strip board**: each flight is a paper strip
with fixed boxes, and controllers move strips between bays as responsibility changes.
Triage works the same way. A strip is one remote endpoint, and its bay says who owes it
a decision.

- **Type:** B612, drawn for Airbus cockpit displays. Its digits stay
  distinct at small sizes. The system monospace face is used for paths and commands only.
- **Colour:** console green-grey `#aebbb2`, strip `#f3f5ec`, ink `#17231f`, printed rule
  `#8fa49a`, signal red `#b3261e`, amber `#e0a100`, selection blue `#1d4f91`. Red and
  amber mean a verdict and are used for nothing else. Verdicts are always also written.
- **Layout:** bays on the left, the selected strip's detail and chart on the right.
- **Avoided on purpose:** dark neon "hacker" styling, stat cards, gauges, gradients,
  animated attack arcs. None of them help anyone decide.
