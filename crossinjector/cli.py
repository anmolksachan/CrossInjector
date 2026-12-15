"""CrossInjector command-line interface (v2 engine).

Examples:
  crossinjector -u 'https://TARGET/search?q=1' --scope-host TARGET
  cat urls.txt | crossinjector --stdin --allow-subdomains -o findings.json
  crossinjector -u 'http://127.0.0.1:8000/?q=1' --allow-private   # local lab
"""
from __future__ import annotations

import argparse
import sys
from urllib.parse import urlencode, urlparse

from . import __author__, __version__
from .findings import Finding, to_json, to_jsonl
from .http_client import HttpClient
from .pipeline import Scanner
from .points import DEFAULT_HEADERS
from .report import to_html, to_markdown, to_sarif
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

    dt = p.add_argument_group("detection / vectors")
    dt.add_argument("--dom", action="store_true",
                    help="static DOM source->sink analysis (+ fragment verification with --browser)")
    dt.add_argument("--no-get", action="store_true", help="do not test GET query parameters")
    dt.add_argument("--headers", action="store_true", help="test common reflected headers")
    dt.add_argument("--header-name", action="append", default=[],
                    help="header to test (repeatable; implies --headers)")
    dt.add_argument("--cookies", action="store_true", help="test cookie reflection")
    dt.add_argument("--cookie-name", action="append", default=[],
                    help="cookie name to test (repeatable; implies --cookies)")
    dt.add_argument("--path", action="store_true", help="test a trailing path segment")
    dt.add_argument("--post", action="store_true",
                    help="test POST body params (names from --post-param or the query)")
    dt.add_argument("--post-param", action="append", default=[],
                    help="POST field to test (repeatable; implies --post)")
    dt.add_argument("--crawl", type=int, metavar="DEPTH", default=0,
                    help="crawl same-scope links/forms to DEPTH before scanning")
    dt.add_argument("--max-pages", type=int, default=50, help="crawl page budget")
    dt.add_argument("--waf", action="store_true",
                    help="fingerprint any WAF/filter on the target before scanning")

    st = p.add_argument_group("stored / out-of-band")
    st.add_argument("--stored-read", metavar="URL",
                    help="read endpoint where a submitted value surfaces (stored-XSS mode)")
    st.add_argument("--stored-field", default="q",
                    help="field submitted for stored XSS (default: q)")
    st.add_argument("--stored-get", action="store_true",
                    help="submit the stored payload via a GET param instead of POST")
    st.add_argument("--oast-url", metavar="BASE",
                    help="operator-run collector base URL; plant blind-XSS beacons on GET params")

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
    out.add_argument("--format",
                     choices=["pretty", "json", "jsonl", "sarif", "md", "html"],
                     default="pretty")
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
    def run_scanner(scanner: Scanner, target_urls: list[str]) -> list[Finding]:
        out: list[Finding] = []
        for url in target_urls:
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

    # vector selection
    want_headers = args.headers or bool(args.header_name)
    want_cookies = args.cookies or bool(args.cookie_name)
    want_post = args.post or bool(args.post_param)
    base_opts = dict(
        scan_get=not args.no_get, scan_headers=want_headers,
        scan_cookies=want_cookies, scan_path=args.path, scan_post=want_post,
        scan_dom=args.dom,
        header_names=tuple(args.header_name) or DEFAULT_HEADERS,
        cookie_names=tuple(args.cookie_name) or ("xss",),
        post_params=tuple(args.post_param),
    )

    # optional crawl: expand seeds with discovered URLs + forms
    targets = list(urls)
    forms = []
    if args.crawl > 0:
        from .crawl import Crawler
        cr = Crawler(client=client, depth=args.crawl, max_pages=args.max_pages).crawl(urls)
        for u in cr.get_urls:
            if u not in targets:
                targets.append(u)
        forms = cr.forms
        print(colored(f"[crawl] {len(cr.visited)} pages, {len(cr.get_urls)} param URLs, "
                      f"{len(forms)} forms", "cyan"), file=sys.stderr)

    def do_all(v) -> list[Finding]:
        results = run_scanner(Scanner(client=client, verifier=v, **base_opts), targets)
        for form in forms:
            if form.method == "post":
                sc = Scanner(client=client, verifier=v, scan_get=False,
                             scan_post=True, post_params=form.fields)
                results += run_scanner(sc, [form.action])
            else:
                sep = "&" if "?" in form.action else "?"
                gurl = form.action + sep + urlencode({f: "cinjform" for f in form.fields})
                sc = Scanner(client=client, verifier=v, scan_get=True)
                results += run_scanner(sc, [gurl])
        # stored XSS: submit on each seed, detect on the read endpoint
        if args.stored_read:
            from .points import GetParam, PostParam
            from .stored import StoredScanner
            ss = StoredScanner(client=client, verifier=v)
            for url in urls:
                submit = (GetParam(url, args.stored_field) if args.stored_get
                          else PostParam(url, args.stored_field))
                try:
                    f = ss.scan(submit, args.stored_read)
                except Exception as e:
                    print(colored(f"[ERROR] stored {url}: {e}", "yellow"), file=sys.stderr)
                    continue
                if f:
                    results.append(f)
        # blind XSS: plant beacons; the operator confirms hits on their collector
        if args.oast_url:
            from .oast import OastProvider, new_interaction_id
            from .urlutils import iter_query_params, set_query_param
            provider = OastProvider(callback_base=args.oast_url)
            for url in targets:
                for param in iter_query_params(url):
                    iid = new_interaction_id()
                    try:
                        client.get(set_query_param(url, param, provider.payloads(iid)[0]))
                    except Exception:
                        pass
                    print(colored(f"[oast] planted {iid} at {param}@{url} "
                                  f"-> watch {args.oast_url} for this id", "cyan"),
                          file=sys.stderr)
        return results

    findings: list[Finding] = []
    try:
        if args.waf:
            from . import waf as wafmod
            for url in urls:
                r = wafmod.probe(client, url)
                desc = ", ".join(r.names) if r.names else "none detected"
                block = (f"; blocking (HTTP {r.block_status})" if r.blocking else "")
                print(colored(f"[waf] {url}: {desc}{block}", "cyan"), file=sys.stderr)
        if verifier is not None:
            with verifier as v:
                findings = do_all(v)
        else:
            findings = do_all(None)
    finally:
        client.close()

    renderers = {"json": to_json, "jsonl": to_jsonl, "sarif": to_sarif,
                 "md": to_markdown, "html": to_html}
    rendered = renderers[args.format](findings) if args.format in renderers else None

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
