"""Benchmark harness.

Measures detection quality against *ground-truth* local fixtures - intentionally
vulnerable and intentionally safe endpoints whose expected verdict is known - so
the numbers mean something and false positives are counted, not hidden. Never
point it at third-party targets.

The CrossInjector measurement is fully implemented and tested. An optional
competitor runner (Dalfox) is provided for side-by-side runs when that tool is
installed on PATH; it is best-effort and not exercised by the test suite, so its
output is clearly labelled as such.
"""
from __future__ import annotations

import html
import json
import shutil
import subprocess
import threading
import time
from dataclasses import dataclass, field
from urllib.parse import parse_qs
from wsgiref.simple_server import WSGIRequestHandler, make_server

from .findings import Confidence
from .http_client import HttpClient
from .pipeline import Scanner
from .scope import Scope


# ---------------------------------------------------------------- fixtures
@dataclass(frozen=True)
class Case:
    path: str            # e.g. "/reflect_html?q=1"
    vulnerable: bool     # ground truth
    kind: str            # description


GROUND_TRUTH: tuple[Case, ...] = (
    Case("/reflect_html?q=1", True, "raw reflection in HTML text"),
    Case("/reflect_attr?q=1", True, "raw reflection in double-quoted attribute"),
    Case("/reflect_js?q=1", True, "raw reflection in a JS string"),
    Case("/escaped?q=1", False, "HTML-escaped reflection (safe)"),
    Case("/attr_escaped?q=1", False, "attribute with quotes escaped (safe)"),
    Case("/not_reflected?q=1", False, "input not reflected (safe)"),
)


def _vuln_app(environ, start_response):
    q = parse_qs(environ.get("QUERY_STRING", "")).get("q", [""])[0]
    path = environ.get("PATH_INFO", "/")
    if path == "/reflect_html":
        body = f"<html><body><div>{q}</div></body></html>"
    elif path == "/reflect_attr":
        body = f'<html><body><input value="{q}"></body></html>'
    elif path == "/reflect_js":
        body = f'<html><body><script>var u="{q}";</script></body></html>'
    elif path == "/escaped":
        body = f"<html><body><div>{html.escape(q)}</div></body></html>"
    elif path == "/attr_escaped":
        body = f'<html><body><input value="{html.escape(q, quote=True)}"></body></html>'
    else:  # /not_reflected
        body = "<html><body><div>static</div></body></html>"
    start_response("200 OK", [("Content-Type", "text/html; charset=utf-8")])
    return [body.encode("utf-8")]


class _Quiet(WSGIRequestHandler):
    def log_message(self, *a):
        pass


# ---------------------------------------------------------------- metrics
@dataclass
class Metrics:
    tool: str
    tp: int = 0
    fp: int = 0
    fn: int = 0
    tn: int = 0
    requests: int = 0
    seconds: float = 0.0
    detail: list = field(default_factory=list)

    @property
    def precision(self) -> float:
        d = self.tp + self.fp
        return self.tp / d if d else 1.0

    @property
    def recall(self) -> float:
        d = self.tp + self.fn
        return self.tp / d if d else 1.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return 2 * p * r / (p + r) if (p + r) else 0.0

    def row(self) -> str:
        return (f"{self.tool:<16} TP={self.tp} FP={self.fp} FN={self.fn} TN={self.tn}  "
                f"P={self.precision:.2f} R={self.recall:.2f} F1={self.f1:.2f}  "
                f"reqs={self.requests} time={self.seconds:.2f}s")


def _score(tool, verdicts: dict[str, bool], extra_reqs=0, seconds=0.0) -> Metrics:
    m = Metrics(tool=tool, requests=extra_reqs, seconds=seconds)
    for case in GROUND_TRUTH:
        detected = verdicts.get(case.path, False)
        if case.vulnerable and detected:
            m.tp += 1
        elif case.vulnerable and not detected:
            m.fn += 1
        elif not case.vulnerable and detected:
            m.fp += 1
        else:
            m.tn += 1
        m.detail.append((case.path, case.vulnerable, detected))
    return m


# ---------------------------------------------------------------- runners
class Fixtures:
    """Context manager that serves the vulnerable+safe fixture app locally."""

    def __enter__(self):
        self._srv = make_server("127.0.0.1", 0, _vuln_app, handler_class=_Quiet)
        threading.Thread(target=self._srv.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self._srv.server_address[1]}"
        return self

    def __exit__(self, *a):
        self._srv.shutdown()


def run_crossinjector(base: str, threshold: Confidence = Confidence.PROBABLE,
                      verifier=None) -> Metrics:
    client = HttpClient(scope=Scope(hosts={"127.0.0.1"}, block_private=False), timeout=5)
    scanner = Scanner(client=client, verifier=verifier)
    verdicts: dict[str, bool] = {}
    start = time.time()
    try:
        for case in GROUND_TRUTH:
            findings = scanner.scan_url(base + case.path)
            verdicts[case.path] = any(f.confidence >= threshold for f in findings)
    finally:
        client.close()
    label = "crossinjector" + ("+browser" if verifier else "")
    return _score(label, verdicts, seconds=time.time() - start)


def run_dalfox(base: str) -> Metrics | None:
    """Best-effort Dalfox comparison (requires `dalfox` on PATH). Not validated by
    the test suite; parses Dalfox JSON output."""
    if not shutil.which("dalfox"):
        return None
    verdicts: dict[str, bool] = {}
    start = time.time()
    for case in GROUND_TRUTH:
        try:
            out = subprocess.run(
                ["dalfox", "url", base + case.path, "--format", "json", "--silence"],
                capture_output=True, text=True, timeout=60)
            data = json.loads(out.stdout or "[]")
            verdicts[case.path] = bool(data)
        except Exception:
            verdicts[case.path] = False
    return _score("dalfox", verdicts, seconds=time.time() - start)


def main(argv=None) -> int:
    import argparse
    ap = argparse.ArgumentParser(prog="crossinjector-bench",
                                 description="Benchmark against local ground-truth fixtures.")
    ap.add_argument("--browser", action="store_true", help="verify with a headless browser")
    ap.add_argument("--dalfox", action="store_true", help="also run Dalfox if installed")
    args = ap.parse_args(argv)

    with Fixtures() as fx:
        results = []
        verifier = None
        if args.browser:
            from .browser import BrowserVerifier
            if BrowserVerifier.is_available():
                verifier = BrowserVerifier()
        if verifier is not None:
            with verifier as v:
                results.append(run_crossinjector(fx.base, Confidence.VERIFIED, v))
        else:
            results.append(run_crossinjector(fx.base))
        if args.dalfox:
            d = run_dalfox(fx.base)
            results.append(d) if d else print("dalfox not found on PATH; skipped")

    print(f"\nGround truth: {sum(c.vulnerable for c in GROUND_TRUTH)} vulnerable, "
          f"{sum(not c.vulnerable for c in GROUND_TRUTH)} safe endpoints\n")
    for m in results:
        print(m.row())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
