"""CrossInjector command-line interface (v2 engine).

Examples:
  crossinjector -u 'https://TARGET/search?q=1' --scope-host TARGET
  cat urls.txt | crossinjector --stdin --allow-subdomains -o findings.json
  crossinjector -u 'http://127.0.0.1:8000/?q=1' --allow-private   # local lab
"""
from __future__ import annotations

import argparse
import sys
from urllib.parse import urlparse

from . import __author__, __version__
from .findings import Finding, to_json, to_jsonl
from .http_client import HttpClient
from .pipeline import Scanner
from .scope import Scope, ScopeError

try:
    from termcolor import colored
except Exception:  # pragma: no cover - termcolor is a declared dep
    def colored(s, *a, **k):  # type: ignore
        return s

_CONF_COLOR = {"reflected": "yellow", "probable": "magenta",
               "verified": "red", "stored": "red", "oast": "red"}


def _read_targets(args: argparse.Namespace) -> list[str]:
    urls: list[str] = []
    if args.url:
        urls.append(args.url)
    if args.list:
        with open(args.list, encoding="utf-8") as fh:
            urls.extend(line.strip() for line in fh if line.strip())
    if args.stdin:
        urls.extend(line.strip() for line in sys.stdin if line.strip())
    return urls


def _build_scope(args: argparse.Namespace, urls: list[str]) -> Scope:
    scope = Scope(allow_subdomains=args.allow_subdomains,
                  block_private=not args.allow_private)
    if args.scope_host:
        scope.hosts.update(args.scope_host)
    else:
        for u in urls:
            h = urlparse(u).hostname
            if h:
                scope.hosts.add(h)
    return scope


def _print_pretty(findings: list[Finding], show_matrix: bool) -> None:
    if not findings:
        print(colored("No reflections found.", "green"))
        return
    for f in findings:
        color = _CONF_COLOR.get(f.confidence.label, "white")
        head = colored(f"[{f.confidence.label.upper()}]", color)
        where = f"{f.parameter}@{f.vector}" if f.parameter else f.vector
        print(f"{head} {f.context.value:<20} {where:<18} {f.url}")
        if f.payload:
            print(f"        candidate: {f.payload}")
        if f.note:
            print(colored(f"        {f.note}", "dark_grey") if color else f.note)
        if show_matrix and f.char_matrix:
            surv = "".join(c for c, s in f.char_matrix.status.items() if s == "literal")
            print(f"        survived: {surv or '(none)'}")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="crossinjector",
        description="CrossInjector - evidence-based XSS detection engine.")
    p.add_argument("--version", action="version",
                   version=f"CrossInjector {__version__} by {__author__}")
    src = p.add_argument_group("targets")
    src.add_argument("-u", "--url", help="single target URL")
    src.add_argument("-l", "--list", help="file of URLs (one per line)")
    src.add_argument("--stdin", action="store_true", help="read URLs from stdin")

    sc = p.add_argument_group("scope / safety")
    sc.add_argument("--scope-host", action="append", default=[],
                    help="allowed host (repeatable); default = hosts of the seeds")
    sc.add_argument("--allow-subdomains", action="store_true",
                    help="also allow subdomains of scope hosts")
    sc.add_argument("--allow-private", action="store_true",
                    help="permit private/loopback targets (local labs only)")

    dt = p.add_argument_group("detection")
    dt.add_argument("--dom", action="store_true",
                    help="static DOM source->sink analysis (+ fragment verification with --browser)")

    br = p.add_argument_group("browser verification")
    br.add_argument("--browser", action="store_true",
                    help="verify PROBABLE findings by executing them in a headless browser")
    br.add_argument("--browser-engine", choices=["chromium", "firefox", "webkit"],
                    default="chromium")
    br.add_argument("--browser-timeout", type=int, default=4000,
                    help="per-PoC navigation timeout in ms")
    br.add_argument("--browser-headful", action="store_true",
                    help="show the browser window (debugging)")

    ht = p.add_argument_group("http")
    ht.add_argument("--timeout", type=float, default=10.0)
    ht.add_argument("-H", "--header", action="append", default=[],
                    help="extra header 'Name: value' (repeatable)")
    ht.add_argument("--proxy", help="proxy URL, e.g. http://127.0.0.1:8080")
    ht.add_argument("--insecure", action="store_true", help="skip TLS verification")

    out = p.add_argument_group("output")
    out.add_argument("--format", choices=["pretty", "json", "jsonl"], default="pretty")
    out.add_argument("-o", "--output", help="write findings to a file")
    out.add_argument("--show-matrix", action="store_true",
                     help="(pretty) show surviving characters per finding")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    urls = _read_targets(args)
    if not urls:
        print("no targets: pass -u, -l or --stdin", file=sys.stderr)
        return 2

    scope = _build_scope(args, urls)
    extra_headers = {}
    for h in args.header:
        if ":" in h:
            k, v = h.split(":", 1)
            extra_headers[k.strip()] = v.strip()
    client = HttpClient(
        scope=scope, timeout=args.timeout, headers=extra_headers,
        proxies={"http": args.proxy, "https": args.proxy} if args.proxy else None,
        verify_tls=not args.insecure,
    )
    def run(scanner: Scanner) -> list[Finding]:
        out: list[Finding] = []
        for url in urls:
            try:
                out.extend(scanner.scan_url(url))
            except ScopeError as e:
                print(colored(f"[SKIP] {e}", "yellow"), file=sys.stderr)
            except Exception as e:  # keep scanning other targets
                print(colored(f"[ERROR] {url}: {e}", "yellow"), file=sys.stderr)
        return out

    verifier = None
    if args.browser:
        from .browser import BrowserVerifier
        if not BrowserVerifier.is_available():
            print(colored("[!] --browser needs Playwright: pip install -e '.[browser]' "
                          "&& playwright install chromium", "yellow"), file=sys.stderr)
        else:
            verifier = BrowserVerifier(engine=args.browser_engine,
                                       timeout_ms=args.browser_timeout,
                                       headless=not args.browser_headful)

    scan_kwargs = dict(client=client, scan_dom=args.dom)

    findings: list[Finding] = []
    try:
        if verifier is not None:
            with verifier as v:
                findings = run(Scanner(verifier=v, **scan_kwargs))
        else:
            findings = run(Scanner(**scan_kwargs))
    finally:
        client.close()

    if args.format == "json":
        rendered = to_json(findings)
    elif args.format == "jsonl":
        rendered = to_jsonl(findings)
    else:
        rendered = None

    if rendered is not None:
        if args.output:
            with open(args.output, "w", encoding="utf-8") as fh:
                fh.write(rendered)
        else:
            print(rendered)
    else:
        _print_pretty(findings, args.show_matrix)
        if args.output:
            with open(args.output, "w", encoding="utf-8") as fh:
                fh.write(to_json(findings))

    confirmed = [f for f in findings if f.confidence.confirmed]
    return 1 if confirmed else 0


if __name__ == "__main__":
    raise SystemExit(main())
