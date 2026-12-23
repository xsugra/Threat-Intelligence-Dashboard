"""Command line. `scan` and `check` exit with 2 when something hostile is found."""

import argparse
import contextlib
import json
import logging
import os
import sys
import threading
import webbrowser
from pathlib import Path

from dotenv import find_dotenv, load_dotenv

from tid import __version__
from tid.assess import HOSTILE
from tid.export import EXPORTERS
from tid.service import Service, data_directory


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tid", description="Triage of this machine's network connections.")
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("-v", "--verbose", action="store_true", help="log details to stderr")
    commands = parser.add_subparsers(dest="command", required=True)

    serve = commands.add_parser("serve", help="open the dashboard")
    serve.add_argument("--port", type=int, default=8787)
    serve.add_argument("--interval", type=int, default=5,
                       help="seconds between scans (at least 2, default 5)")
    serve.add_argument("--no-open", action="store_true", help="do not open a browser")
    serve.add_argument("--demo", action="store_true", help="use invented data, touch nothing")

    scan = commands.add_parser("scan", help="scan once and print the result")
    scan.add_argument("--json", action="store_true")

    check = commands.add_parser("check", help="look up addresses, or a log on standard input")
    check.add_argument("text", nargs="*", help="addresses; reads standard input if omitted")
    check.add_argument("--json", action="store_true")

    update = commands.add_parser("update", help="download blocklists")
    update.add_argument("--geo", action="store_true", help="also location data (about 76 MB)")

    export = commands.add_parser("export", help="write what has been recorded")
    export.add_argument("--format", choices=EXPORTERS, default="csv")
    export.add_argument("-o", "--output", type=Path)
    return parser


def _printable(text: str) -> str:
    """Process names are untrusted; keep control sequences out of the terminal."""
    return "".join(c if c.isprintable() else "?" for c in text)


def _print_rows(rows: list[dict]) -> None:
    for row in rows:
        names = sorted({f["process"] or "unknown process" for f in row.get("flows", [])})
        owner = row["org"] or "unknown network"
        evidence = "; ".join(f"{r['source']}: {r['text']}" for r in row["reasons"])
        line = f"{row['verdict']:<10}{row['ip']:<40}{owner[:28]:<30}{', '.join(names)}"
        print(_printable(line).rstrip())
        if evidence:
            print(f"{'':<10}{_printable(evidence)}")


def _serve(args) -> int:
    from waitress import create_server

    from tid.web import create_app

    if args.demo:
        from tid.demo import DemoService
        service = DemoService()
    else:
        service = Service(data_directory(), os.getenv("ABUSEIPDB_API_KEY"))
    service.interval = max(2, args.interval)
    try:
        server = create_server(create_app(service), host="127.0.0.1", port=args.port, threads=8)
    except OSError as error:
        print(f"Cannot listen on port {args.port}: {error.strerror}. Try --port.", file=sys.stderr)
        return 1
    threading.Thread(target=service.monitor, daemon=True, name="monitor").start()
    url = f"http://127.0.0.1:{args.port}/"
    print(f"Dashboard: {url}  (Ctrl+C stops it)", flush=True)
    if not args.no_open:
        webbrowser.open(url)
    with contextlib.suppress(KeyboardInterrupt):
        server.run()
    return 0


def _warn_about_coverage(service: Service) -> None:
    ready, total = len(service.feeds.ready), len(service.feeds.feeds)
    if not ready:
        print("No blocklists yet, so nothing can be checked. Run: tid update", file=sys.stderr)
    elif ready < total:
        print(f"Only {ready} of {total} blocklists are loaded. Run: tid update", file=sys.stderr)


def main(argv: list[str] | None = None) -> int:
    load_dotenv(find_dotenv(usecwd=True))
    args = _parser().parse_args(argv)
    logging.basicConfig(level=logging.INFO if args.verbose else logging.ERROR,
                        format="%(levelname)s %(name)s: %(message)s")
    if args.command == "serve":
        return _serve(args)

    service = Service(data_directory(), os.getenv("ABUSEIPDB_API_KEY"))

    if args.command == "update":
        service.feeds.update()
        if args.geo:
            print("Downloading location data, about 76 MB.")
            service.geo.update()
        rows = service.feeds.status()
        for row in rows:
            print(f"{row['name']:<24}{row['entries']:>8} entries  {row['error'] or 'up to date'}")
        if args.geo:
            print(f"{'Location data':<24}{'':>17}  {service.geo.error or 'up to date'}")
        failed = any(row["error"] for row in rows) or (args.geo and service.geo.error)
        return 1 if failed else 0

    if args.command == "export":
        content = EXPORTERS[args.format](service.endpoints())
        if args.output:
            args.output.write_text(content, encoding="utf-8", newline="")
        else:
            sys.stdout.write(content)
        return 0

    _warn_about_coverage(service)
    if args.command == "scan":
        service.scan()
        service.enrich()
        state = service.state()
        rows = [row for row in state["endpoints"] if row["live"]]
        for message in (state["scan"]["error"], state["scan"]["limitation"]):
            if message:
                print(message, file=sys.stderr)
        if args.json:
            print(EXPORTERS["json"](rows))
        elif rows:
            _print_rows(rows)
        else:
            print("No connections to public addresses.")
        if state["scan"]["error"]:
            return 1
    else:
        text = "\n".join(args.text) if args.text else sys.stdin.read()
        result = service.check(text)
        rows = result["results"]
        if args.json:
            print(json.dumps(result, indent=2))
        elif rows:
            _print_rows(rows)
        else:
            print("No public addresses found.")
        if result["truncated"]:
            print(f"{result['truncated']} further addresses were not checked.", file=sys.stderr)
    return 2 if any(row["verdict"] == HOSTILE for row in rows) else 0
