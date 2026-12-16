"""CrossInjector command-line interface (v2 engine).

Examples:
  crossinjector -u 'https://TARGET/search?q=1' --scope-host TARGET
  cat urls.txt | crossinjector --stdin --allow-subdomains -o findings.json
  crossinjector -u 'http://127.0.0.1:8000/?q=1' --allow-private   # local lab
"""
from __future__ import annotations

import argparse
import sys
from urllib.parse import parse_qsl, urlencode, urlparse

from . import __author__, __version__
from .findings import Finding, to_json, to_jsonl
from .http_client import HttpClient
from .pipeline import Scanner
from . import dedupe, importers, parammine, ui
from .points import DEFAULT_HEADERS
from .report import to_html, to_markdown, to_sarif
from .scope import Scope, ScopeError
from .urlutils import iter_query_params, set_query_param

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
    src.add_argument("--request", action="append", default=[], metavar="FILE",
                     help="import a captured request: raw HTTP (Burp/Caido), HAR, or "
                          "OpenAPI/Swagger (auto-detected; repeatable). Carries method, "
                          "headers, cookies and form/JSON body")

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
    dt.add_argument("--mine", action="store_true",
                    help="discover hidden/undeclared reflecting parameters (param mining)")
    dt.add_argument("--no-dedupe", action="store_true",
                    help="do not collapse targets that are the same test "
                         "(same path + same param names, differing only in values)")
    dt.add_argument("--no-csp", action="store_true",
                    help="skip Content-Security-Policy analysis of findings")
    dt.add_argument("--mine-wordlist", metavar="FILE",
                    help="parameter names to try for --mine (one per line; default: built-in list)")
    dt.add_argument("--waf", action="store_true",
                    help="fingerprint any WAF/filter on the target before scanning")
    dt.add_argument("-a", "--all", dest="all_vectors", action="store_true",
                    help="deep point-and-shoot: every vector (GET/POST/header/cookie/path) "
                         "+ DOM + browser rendering + crawl + hidden-param mining")

    st = p.add_argument_group("stored / out-of-band")
    st.add_argument("--stored-read", metavar="URL",
                    help="read endpoint where a submitted value surfaces (stored-XSS mode)")
    st.add_argument("--stored-field", default="q",
                    help="field submitted for stored XSS (default: q)")
    st.add_argument("--stored-browser", action="store_true",
                    help="browser-driven stored XSS: fill & submit the page's form, "
                         "reload/visit the read page, confirm execution (needs --browser; "
                         "read page = --stored-read or the submit page)")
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
    br.add_argument("--screenshot", nargs="?", const="crossinjector-evidence",
                    metavar="DIR", default=None,
                    help="on a VERIFIED finding, save a full-page screenshot as proof "
                         "(default dir: crossinjector-evidence)")

    ht = p.add_argument_group("http")
    ht.add_argument("--threads", type=int, default=1, metavar="N",
                    help="scan up to N targets concurrently (HTTP pass only; "
                         "browser verification stays serial)")
    ht.add_argument("--timeout", type=float, default=10.0)
    ht.add_argument("-H", "--header", action="append", default=[],
                    help="extra header on every request, 'Name: value' (repeatable); "
                         "use for auth, e.g. -H 'Authorization: Bearer <token>'")
    ht.add_argument("-b", "--cookie", action="append", default=[], metavar="NAME=VALUE",
                    help="session cookie on every request (repeatable); or pass a whole "
                         "jar with -H 'Cookie: a=1; b=2'")
    ht.add_argument("--proxy", help="proxy URL, e.g. http://127.0.0.1:8080")
    ht.add_argument("--insecure", action="store_true", help="skip TLS verification")

    out = p.add_argument_group("output")
    out.add_argument("--format",
                     choices=["pretty", "json", "jsonl", "sarif", "md", "html"],
                     default="pretty")
    out.add_argument("-o", "--output", help="write findings to a file")
    out.add_argument("--show-matrix", action="store_true",
                     help="(pretty) also show encoded/stripped characters per finding")
    out.add_argument("-q", "--quiet", action="store_true",
                     help="suppress the banner and progress log lines")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    urls = _read_targets(args)

    # imported requests (raw/HAR/OpenAPI): GET specs become scan URLs; POST/JSON
    # specs are driven directly; their headers/cookies become request defaults.
    import_specs = []
    import_cookies: dict[str, str] = {}
    import_headers: dict[str, str] = {}
    for f in args.request:
        try:
            import_specs.extend(importers.load(f))
        except Exception as e:
            print(f"could not import {f}: {e}", file=sys.stderr)
            return 2
    for s in import_specs:
        for k, v in s.headers.items():
            if k.lower() not in ("host", "content-length", "content-type",
                                 "cookie", "accept-encoding"):
                import_headers.setdefault(k, v)
        import_cookies.update(s.cookies)
        if s.method == "GET" and not s.body and s.url not in urls:
            urls.append(s.url)

    if not urls and not import_specs:
        print("no targets: pass -u, -l, --stdin or --request", file=sys.stderr)
        return 2

    # --all: point-and-shoot. Turn on every vector, plus discovery and the
    # browser, so a single URL exercises the whole attack surface.
    if args.all_vectors:
        args.headers = args.cookies = args.path = args.post = True
        args.dom = args.browser = args.mine = args.stored_browser = True
        if args.crawl <= 0:
            args.crawl = 2
        # dedupe stays on under --all (it is the point of point-and-shoot);
        # --no-dedupe still wins if the user passed it explicitly

    # scope covers the seed URLs and every imported request's host
    scope = _build_scope(args, urls + [s.url for s in import_specs])
    extra_headers = {**import_headers}
    for h in args.header:
        if ":" in h:
            k, v = h.split(":", 1)
            extra_headers[k.strip()] = v.strip()
    # session cookies: imported jar, then explicit --cookie (explicit wins)
    cookie_jar = {**import_cookies}
    for c in args.cookie:
        if "=" in c:
            k, v = c.split("=", 1)
            cookie_jar[k.strip()] = v.strip()
    client = HttpClient(
        scope=scope, timeout=args.timeout, headers=extra_headers,
        cookies=cookie_jar,
        proxies={"http": args.proxy, "https": args.proxy} if args.proxy else None,
        verify_tls=not args.insecure,
    )
    chatter = not args.quiet
    if chatter:
        ui.banner(__version__, __author__)
        for u in urls:
            ui.scanning(u)
    def _scan_one(scanner: Scanner, url: str) -> list[Finding]:
        if chatter:
            ui.spin_set(f"testing {url}")
        try:
            return scanner.scan_url(url)
        except ScopeError as e:
            ui.warn("scope", f"skipped (out of scope): {e}")
        except Exception as e:  # keep scanning other targets
            ui.warn("error", f"{url}: {e}")
        return []

    def run_scanner(scanner: Scanner, target_urls: list[str]) -> list[Finding]:
        # concurrency is safe only for the pure-HTTP pass: Playwright's sync API
        # is single-threaded, so anything with a verifier stays serial.
        parallel = (args.threads > 1 and scanner.verifier is None
                    and len(target_urls) > 1)
        if not parallel:
            out: list[Finding] = []
            for url in target_urls:
                out.extend(_scan_one(scanner, url))
            return out
        import dataclasses
        from concurrent.futures import ThreadPoolExecutor

        def work(url: str) -> list[Finding]:
            sc = dataclasses.replace(scanner, client=client.clone())
            try:
                return _scan_one(sc, url)
            finally:
                sc.client.close()
        out = []
        with ThreadPoolExecutor(max_workers=args.threads) as ex:
            for res in ex.map(work, target_urls):
                out.extend(res)
        return out

    verifier = None
    if args.browser:
        from .browser import BrowserVerifier
        if not BrowserVerifier.is_available():
            ui.warn("browser", "--browser needs Playwright: pip install -e '.[browser]' "
                               "&& playwright install chromium (continuing without it)")
        else:
            verifier = BrowserVerifier(engine=args.browser_engine,
                                       timeout_ms=args.browser_timeout,
                                       headless=not args.browser_headful,
                                       screenshot_dir=args.screenshot)

    # vector selection
    want_headers = args.headers or bool(args.header_name)
    want_cookies = args.cookies or bool(args.cookie_name)
    want_post = args.post or bool(args.post_param)

    # data-writing disclaimer: unlike GET probing, these vectors submit data and
    # may create real records on the target (comments, posts, orders). Warn once.
    writes_data = (want_post or args.stored_browser or args.stored_read or
                   args.oast_url or args.crawl > 0 or
                   any(s.method != "GET" or s.body for s in import_specs))
    if chatter and writes_data:
        ui.warn("notice", "data-writing vectors are enabled (POST/JSON/form submit/"
                          "stored): this sends data to the target and may create "
                          "records. Only run against targets you are authorized to test.")
    base_opts = dict(
        scan_get=not args.no_get, scan_headers=want_headers,
        scan_cookies=want_cookies, scan_path=args.path, scan_post=want_post,
        scan_dom=args.dom,
        header_names=tuple(args.header_name) or DEFAULT_HEADERS,
        cookie_names=tuple(args.cookie_name) or ("xss",),
        post_params=tuple(args.post_param),
    )

    # mining wordlist (loaded once if requested)
    mine_names = parammine.COMMON_PARAMS
    if args.mine and args.mine_wordlist:
        try:
            with open(args.mine_wordlist, encoding="utf-8") as fh:
                mine_names = tuple(w.strip() for w in fh if w.strip())
        except OSError as e:
            ui.warn("mine", f"wordlist unreadable ({e}); using built-in list")

    targets = list(urls)
    forms: list = []

    def _expand(v) -> None:
        """Widen the attack surface before scanning: crawl for links/forms, then
        mine for undeclared parameters. Runs inside the browser scope so client-
        side-only params are discoverable via the rendered DOM."""
        render = (lambda u: v.render_dom(u)) if getattr(v, "render_dom", None) else None
        if args.crawl > 0:
            if chatter:
                ui.spin_set("crawling for links and forms")
            from .crawl import Crawler
            cr = Crawler(client=client, depth=args.crawl,
                         max_pages=args.max_pages).crawl(urls)
            for u in cr.get_urls:
                if u not in targets:
                    targets.append(u)
            forms.extend(cr.forms)
            if chatter:
                ui.info("crawl", f"{len(cr.visited)} pages, {len(cr.get_urls)} "
                                 f"param URLs, {len(cr.forms)} forms")
        if args.mine:
            if chatter:
                ui.spin_set("mining for hidden parameters")
            seeds = list(dict.fromkeys(targets))
            for seed in seeds:
                try:
                    # names the app's own JS reads (high signal) + the wordlist
                    from_src = parammine.discover_from_source(client, seed)
                    candidates = list(dict.fromkeys(list(from_src) + list(mine_names)))
                    names = parammine.discover(client, seed, candidates, render=render)
                except Exception as e:
                    ui.warn("mine", f"{seed}: {e}")
                    continue
                for n in names:
                    mined = set_query_param(seed, n, "1")
                    if mined not in targets:
                        targets.append(mined)
                    if chatter:
                        ui.info("mined", f"{n!r} reflects -> {mined}")

    def do_all(v) -> list[Finding]:
        _expand(v)
        # smartness: collapse targets that are the same test (same path + same
        # param names), so a crawl of ?id=1..N injects into `id` once, not N times
        if not args.no_dedupe:
            before = len(targets)
            deduped = dedupe.dedupe_urls(targets)
            dropped = before - len(deduped)
            targets[:] = deduped
            if chatter and dropped:
                ui.info("dedupe", f"skipped {dropped} duplicate target(s); "
                                  f"{len(deduped)} unique to test")
            # fold duplicate forms (same action + method + field-name set) too
            seen_forms: set[str] = set()
            unique_forms = []
            for fm in forms:
                sig = dedupe.form_signature(fm.action, fm.method, fm.fields)
                if sig not in seen_forms:
                    seen_forms.add(sig)
                    unique_forms.append(fm)
            forms[:] = unique_forms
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
        # imported POST/JSON requests: inject into each body field / JSON leaf
        import json as _json
        for s in import_specs:
            if s.method == "GET" and not s.body:
                continue  # already a scan URL
            if s.is_json and s.body:
                try:
                    body = _json.loads(s.body)
                except ValueError:
                    continue
                sc = Scanner(client=client, verifier=v, scan_get=False,
                             scan_json=True, json_body=body)
                results += run_scanner(sc, [s.url])
            elif s.is_form:
                fields = dict(parse_qsl(s.body or "", keep_blank_values=True))
                sc = Scanner(client=client, verifier=v, scan_get=False,
                             scan_post=True, post_params=tuple(fields),
                             post_fields=fields)
                results += run_scanner(sc, [s.url])
        # browser-driven stored XSS (client-side storage): fill the form, submit
        # via the page's own handler, read back, confirm execution
        if args.stored_browser and getattr(v, "submit_and_watch", None):
            from .storedbrowser import StoredBrowserScanner
            sbs = StoredBrowserScanner(v)
            for url in urls:
                if chatter:
                    ui.spin_set(f"stored (browser) {url}")
                try:
                    f = sbs.scan(url, args.stored_read)
                except Exception as e:
                    ui.warn("stored", f"{url}: {e}")
                    continue
                if f:
                    results.append(f)
        elif args.stored_browser and chatter:
            ui.warn("stored", "--stored-browser needs --browser (Playwright)")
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
                    ui.warn("stored", f"{url}: {e}")
                    continue
                if f:
                    results.append(f)
        # blind XSS: plant beacons; the operator confirms hits on their collector
        if args.oast_url:
            from .oast import OastProvider, new_interaction_id
            provider = OastProvider(callback_base=args.oast_url)
            for url in targets:
                for param in iter_query_params(url):
                    iid = new_interaction_id()
                    try:
                        client.get(set_query_param(url, param, provider.payloads(iid)[0]))
                    except Exception:
                        pass
                    ui.info("oast", f"beacon {iid} planted at {param}@{url} "
                                    f"- watch {args.oast_url} for this id")
        return results

    findings: list[Finding] = []
    spin = ui.Spinner()
    try:
        if chatter:
            spin.start("working")
        if args.waf:
            from . import waf as wafmod
            for url in urls:
                r = wafmod.probe(client, url)
                desc = ", ".join(r.names) if r.names else "none detected"
                block = (f"; blocking (HTTP {r.block_status})" if r.blocking else "")
                ui.info("waf", f"{desc}{block} on {url}")
        if verifier is not None:
            with verifier as v:
                findings = do_all(v)
        else:
            findings = do_all(None)
        if findings and not args.no_csp:
            _annotate_csp(client, findings, chatter)
    except KeyboardInterrupt:
        # graceful Ctrl-C: tidy up (the finally closes the browser/client) and
        # report whatever was already found, rather than dumping a traceback
        spin.stop()
        if chatter:
            ui.warn("abort", "cancelled - reporting partial results")
    finally:
        spin.stop()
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
        if findings:
            for f in sorted(findings, key=lambda x: int(x.confidence), reverse=True):
                ui.print_finding(f, show_matrix=args.show_matrix)
        if args.output:
            with open(args.output, "w", encoding="utf-8") as fh:
                fh.write(to_json(findings))

    confirmed = [f for f in findings if f.confidence.confirmed]
    if chatter:
        n_conf = len(confirmed)
        n_lead = len(findings) - n_conf
        if confirmed:
            ui.warn("result", f"{n_conf} confirmed XSS, {n_lead} lead(s)")
        elif findings:
            tried_browser = any(f.evidence.get("verify_attempted") for f in findings)
            if tried_browser:
                ui.info("result", f"no confirmed XSS; {n_lead} lead(s) - the browser "
                                  "could not auto-execute them (a filter likely blocks "
                                  "the standard payloads); verify by hand")
            else:
                ui.info("result", f"no confirmed XSS; {n_lead} lead(s) - "
                                  "add --browser to try to execute them")
        else:
            ui.info("result", "nothing proven on this target")
            _no_surface_hint(urls, args)
    return 1 if confirmed else 0


def _annotate_csp(client: HttpClient, findings: list[Finding], chatter: bool) -> None:
    """Fetch each distinct finding URL once, read its CSP header, and record -
    per finding context - whether the policy would block the payload and which
    weaknesses could be leveraged. One GET per unique URL, findings-only."""
    from . import csp as cspmod
    header_cache: dict[str, str | None] = {}
    for f in findings:
        url = f.url
        if url not in header_cache:
            try:
                resp = client.get(url)
                header_cache[url] = resp.headers.get("Content-Security-Policy")
            except Exception:
                header_cache[url] = None
        verdict = cspmod.evaluate(header_cache[url], f.context)
        f.evidence["csp"] = verdict.to_dict()
    if chatter:
        blocked = sum(1 for f in findings if f.evidence.get("csp", {}).get("blocks"))
        if blocked:
            ui.info("csp", f"{blocked} finding(s) would be blocked by a CSP "
                           "(see each finding's csp step for bypass leads)")


def _no_surface_hint(urls: list[str], args: argparse.Namespace) -> None:
    """When a scan finds nothing, explain what was (and was not) tested and point
    at the flags that open more surface - so an empty result is never misread as
    'safe'. If the run wasn't already a deep one, the headline advice is --all."""
    any_params = any(iter_query_params(u) for u in urls)
    deep = args.all_vectors
    if not any_params and not (args.headers or args.cookies or args.path or
                               args.post or args.mine or args.crawl):
        ui.note("the target URL had no parameters and only GET was enabled - "
                "there was nothing to inject into", bullet=False)
    if not deep:
        ui.note("point-and-shoot: re-run with -a/--all to try every vector, "
                "render client-side pages, crawl, and mine hidden params")
        if not args.mine:
            ui.note("undeclared param (like ?query=)? add --mine to discover it")
        if not args.browser:
            ui.note("SPA / client-rendered target? add --browser so the DOM is "
                    "rendered before looking for reflections")
        if not args.crawl:
            ui.note("hidden pages/forms? add --crawl 2 to discover them")
    ui.note("stored XSS surfaces on a second page: "
            "--stored-read <url> --stored-field <name>")
    ui.note("an empty result means nothing was proven here, not that the target "
            "is safe", bullet=False)


if __name__ == "__main__":
    raise SystemExit(main())
