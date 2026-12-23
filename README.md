# Threat Intelligence Dashboard

See which process on your machine is talking to whom, whether the other side is on a threat
list, and record what you decided about it.

![The board in demo mode](assets/board.png)

Each strip is one remote address. Flagged ones wait under "Needs a decision" until you mark them
expected, start investigating or confirm them as hostile. If the evidence about an address you
accepted gets worse, it comes back.

## Start

Requires Python 3.11 or newer. Runs on Linux, macOS and Windows.

```bash
python3 -m venv .venv && source .venv/bin/activate
python -m pip install .
tid update --geo
tid serve
```

On Windows, activate with `.venv\Scripts\activate`. `tid update --geo` downloads the blocklists and
about 76 MB of location data; leave out `--geo` to skip the latter.

To look around with invented data first, run `tid serve --demo`.

The operating system hides other users' processes. To see the whole host, run
`sudo TID_DATA="$HOME/.tid" .venv/bin/tid serve`, or use an administrator prompt on Windows.

## Command line

```bash
tid scan                          # scan once and print
tid check 203.0.113.7 1[.]2[.]3[.]4
tid check < /var/log/auth.log     # check every address in a log
tid export --format stix -o indicators.json
```

`scan` and `check` exit with 2 if anything hostile is found, so they work in cron jobs and scripts.
Both accept `--json`.

## The process behind a connection

Next to the address you see the program, its command line and parent processes, its SHA-256, and
who vouches for the file: the code signature on macOS and Windows, the system package on Linux.
Programs and scripts that run from a temporary folder are flagged even if no list knows the address.

It also times each new connection. When a program keeps contacting the same address at regular
intervals, like malware reporting to its server, you see the period and a timeline. Regular contact
flags an address only if nobody vouches for the program, since mail and chat do the same.

## Sources

| Source | Tells you |
| --- | --- |
| [Feodo Tracker](https://feodotracker.abuse.ch/) | Botnet command and control servers |
| [C2IntelFeeds](https://github.com/drb-ra/C2IntelFeeds) | Command and control servers, last 30 days |
| [Spamhaus DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/) | Networks run by criminal operators |
| [Tor exit nodes](https://check.torproject.org/) | Traffic leaving Tor |
| [IPsum](https://github.com/stamparm/ipsum) | How many public blocklists carry an address |
| [AbuseIPDB](https://www.abuseipdb.com/) (optional) | Abuse reports and a confidence score |

How evidence becomes a verdict is a short table in [docs/design.md](docs/design.md). "Clear" means
that no loaded list contains the address. It does not prove that the address is safe.

## Privacy and security

- Lists and location data are downloaded whole and compared locally. The addresses you connect to
  are not sent anywhere, unless you set `ABUSEIPDB_API_KEY` (see `.env.example`).
- The page is served on 127.0.0.1 only and loads nothing from other hosts. It has no login, so
  other users logged in to the same machine can open it while it runs.
- The tool never changes your firewall. It shows a command, and you decide whether to run it.
- Command lines can contain passwords. They are shown only while the process runs, with obvious
  secrets hidden, and are never stored or exported.
- History is kept for 90 days in `~/.tid`. Addresses with a decision are kept until you clear it.

## Limits

It takes a snapshot every 5 seconds, so some short connections are missed. Regular contact needs
at least 12 contacts, 30 seconds or more apart, while the dashboard runs. It sees addresses, not
content or host names. Use it for triage next to an EDR or network sensor, not in place of one.

## Development

```bash
python -m pip install -e '.[dev]'
pytest -q && ruff check .
```

[docs/design.md](docs/design.md) explains the decisions, [docs/roadmap.md](docs/roadmap.md) what
could come next, and `CLAUDE.md` with `.claude/skills/` guides work with Claude Code.

## Licence and credits

MIT, see [LICENSE](LICENSE). Built by Samuel Šugra.

Location data by [DB-IP](https://db-ip.com), CC BY 4.0, and RouteViews, packaged by
[ip-location-db](https://github.com/sapics/ip-location-db). Map from Natural Earth. Typeface
[B612](https://b612-font.com/), SIL Open Font License.
