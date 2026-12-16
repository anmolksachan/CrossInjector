"""Human-facing terminal UI: the evidence ladder.

CrossInjector's thesis is that a reflection is not a vulnerability. The output
reflects that: instead of a one-line tag soup, every finding is printed as a
short *proof chain* - reflected -> context -> which characters survived the
filter -> executed - so you can see exactly how far the evidence goes and why a
lead did or did not become a confirmed bug. The surviving-characters step is the
differentiator and is always shown.

Chatter (banner, scan progress) goes to stderr; findings print to stdout, so
machine formats piped from stdout stay clean. Colour is optional (termcolor);
everything degrades to plain text without it.
"""
from __future__ import annotations

import sys
import threading

from .contexts import Context
from .findings import Confidence, Finding

try:
    from termcolor import colored
except Exception:  # pragma: no cover
    def colored(s, *a, **k):  # type: ignore
        return s

BANNER = r"""
  ___ ___ ___  ___ ___
 / __| _ \ _ \/ __/ __|   CrossInjector {ver}
| (__|   /   /\__ \__ \   evidence-based XSS - a reflection is not a vulnerability
 \___|_|_\_|_\|___/___/   {author}
       injector
"""

# Confidence -> (verdict word colour). Confirmed bugs are red; leads are softer.
_VERDICT_COLOR = {
    "verified": "red", "stored": "red", "oast": "red",
    "probable": "yellow", "reflected": "dark_grey",
}

_CTX_HUMAN = {
    Context.HTML_TEXT: "HTML text  <div>HERE</div>",
    Context.HTML_COMMENT: "HTML comment  <!-- HERE -->",
    Context.TAG_NAME: "tag name  <HERE>",
    Context.ATTR_NAME: "attribute name  <div HERE=x>",
    Context.ATTR_DOUBLE: 'double-quoted attribute  <div a="HERE">',
    Context.ATTR_SINGLE: "single-quoted attribute  <div a='HERE'>",
    Context.ATTR_UNQUOTED: "unquoted attribute  <div a=HERE>",
    Context.SCRIPT_BLOCK: "inline script  <script>HERE</script>",
    Context.SCRIPT_STRING_DOUBLE: 'JS double-quoted string  "HERE"',
    Context.SCRIPT_STRING_SINGLE: "JS single-quoted string  'HERE'",
    Context.SCRIPT_TEMPLATE: "JS template literal  `HERE`",
    Context.STYLE_BLOCK: "inline style  <style>HERE</style>",
    Context.DOM: "client-side DOM sink",
}

_SOURCE_HUMAN = {
    "http": "echoed in the HTTP response",
    "dom-rendered": "echoed in the rendered DOM (client-side, not in the raw response)",
}

# glyphs; plain-ASCII fallbacks keep logs readable when piped to a file
_PASS, _FAIL, _WAIT, _INFO = "+", "x", "~", "-"


class Spinner:
    """A tiny in-progress indicator on stderr.

    Active only on a real terminal, so piped output, files and tests stay clean
    (``isatty()`` is false there). Progress lines cooperate through a lock: they
    erase the spinner line before printing so output never garbles.
    """
    FRAMES = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"

    def __init__(self) -> None:
        self.enabled = bool(getattr(sys.stderr, "isatty", lambda: False)())
        self.label = ""
        self.lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self, label: str = "working") -> "Spinner":
        self.label = label
        if not self.enabled:
            return self
        global _SPIN
        _SPIN = self
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()
        return self

    def set(self, label: str) -> None:
        self.label = label

    def _run(self) -> None:
        i = 0
        while not self._stop.is_set():
            with self.lock:
                frame = self.FRAMES[i % len(self.FRAMES)]
                sys.stderr.write(f"\r  {colored(frame, 'cyan')} {self.label}\x1b[K")
                sys.stderr.flush()
            i += 1
            self._stop.wait(0.08)

    def stop(self) -> None:
        global _SPIN
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=0.3)
            self._thread = None
        if self.enabled:
            with self.lock:
                sys.stderr.write("\r\x1b[K")
                sys.stderr.flush()
        _SPIN = None

    def __enter__(self) -> "Spinner":
        return self

    def __exit__(self, *exc) -> None:
        self.stop()


_SPIN: Spinner | None = None


def spin_set(label: str) -> None:
    """Update the active spinner's label, if one is running."""
    if _SPIN is not None:
        _SPIN.set(label)


def _print_err(text: str) -> None:
    # erase the spinner line (if any) under its lock, then print cleanly
    if _SPIN is not None and _SPIN.enabled:
        with _SPIN.lock:
            sys.stderr.write("\r\x1b[K" + text + "\n")
            sys.stderr.flush()
    else:
        print(text, file=sys.stderr)


def banner(version: str, author: str) -> None:
    _print_err(colored(BANNER.format(ver=version, author=author, author2=""), "cyan"))


def _emit(verb: str, msg: str, color: str = "cyan") -> None:
    # distinct grammar from timestamped scanners: a quiet indented verb column
    _print_err(f"  {colored(verb.rjust(8), color)}  {msg}")


def scanning(url: str) -> None:
    _emit("scanning", url)


def info(verb: str, msg: str) -> None:
    _emit(verb, msg)


def warn(verb: str, msg: str) -> None:
    _emit(verb, msg, color="yellow")


def note(msg: str, bullet: bool = True) -> None:
    lead = colored("   -", "dark_grey") if bullet else "    "
    _print_err(f"{lead} {msg}")


def _detail(msg: str) -> None:
    # a dim continuation line that belongs to a finding -> stdout, not stderr
    print(colored(f"      {msg}", "dark_grey"))


def _step(glyph: str, color: str, label: str, detail: str,
          verdict: str = "") -> None:
    g = colored(glyph, color)
    lab = colored(label.ljust(9), "white")
    tail = f"   {colored(verdict, color)}" if verdict else ""
    print(f"    {g} {lab} {detail}{tail}")


def _ctx_human(ctx: Context) -> str:
    return _CTX_HUMAN.get(ctx, ctx.value)


def print_finding(f: Finding, show_matrix: bool = False) -> None:
    """Print one finding as an evidence ladder on stdout."""
    label = f.confidence.label
    color = _VERDICT_COLOR.get(label, "white")
    where = f"{f.parameter} ({f.vector})" if f.parameter else f.vector
    poc = f.evidence.get("poc_url") or f.evidence.get("poc_read_url") or f.url

    print()
    print(f"  {colored(label.upper(), color)}  {colored(where, 'white')}")
    print(f"  {colored(poc, 'dark_grey')}")

    # 1) reflected
    src = f.evidence.get("source", "http")
    if f.context is Context.DOM and "source" not in f.evidence:
        src_txt = f"client-side flow: {f.parameter} -> {f.evidence.get('sink', 'sink')}"
    else:
        src_txt = _SOURCE_HUMAN.get(src, "input is reflected")
    _step(_PASS, "green", "reflected", src_txt)

    # 2) context
    _step(_PASS, "green", "context", _ctx_human(f.context))

    # 3) surviving characters - the differentiator. The verdict follows the
    # confidence: a PROBABLE/VERIFIED finding means the context's *breakout*
    # chars survived; a REFLECTED one means they were neutralised, even if some
    # incidental characters came through unencoded.
    if f.char_matrix is not None:
        st = f.char_matrix.status
        surv = "".join(c for c, s in st.items() if s == "literal")
        if f.confidence >= Confidence.PROBABLE:
            _step(_PASS, "green", "survived",
                  f"context breakout chars survived unencoded:  {surv}")
        else:
            _step(_FAIL, "dark_grey", "survived",
                  "the characters needed to break out were encoded or stripped",
                  verdict="not exploitable here")
        if show_matrix:
            enc = "".join(c for c, s in st.items() if s == "encoded") or "(none)"
            strp = "".join(c for c, s in st.items() if s == "stripped") or "(none)"
            lit = surv or "(none)"
            _detail(f"literal: {lit}   encoded: {enc}   stripped: {strp}")
    elif f.context is Context.DOM:
        sink = f.evidence.get("sink", "")
        line = f.evidence.get("line")
        loc = f" (line {line})" if line else ""
        _step(_INFO, "cyan", "sink", f"{sink}{loc}" if sink else "DOM sink")

    # 4) executed
    if f.confidence.confirmed:
        sink = (f.evidence.get("sink") or f.evidence.get("verify_sink")
                or "browser")
        _step(_PASS, "red", "executed",
              f"payload ran in the browser via {sink}", verdict="CONFIRMED")
    elif f.confidence is Confidence.PROBABLE:
        if f.evidence.get("verify_attempted"):
            tried = f.evidence.get("verify_tried", 0)
            _step(_WAIT, "yellow", "executed",
                  f"browser tried {tried} payload(s); no execution observed",
                  verdict="a filter likely blocks these - verify by hand")
        else:
            _step(_WAIT, "yellow", "executed",
                  "breakout is possible; not yet proven",
                  verdict="run with --browser to confirm")

    shot = f.evidence.get("screenshot")
    if shot:
        _step(_PASS, "green", "proof", f"screenshot saved: {shot}")

    # CSP analysis (if performed)
    csp = f.evidence.get("csp")
    if csp and csp.get("present"):
        if csp.get("blocks"):
            _step(_FAIL, "yellow", "csp", csp.get("reason", "policy blocks this"),
                  verdict="CSP would block")
            for w in csp.get("weaknesses", [])[:2]:
                _detail(f"bypass lead: {w}")
        else:
            _step(_PASS, "green", "csp", csp.get("reason", "policy does not block"))
    elif csp is not None and not csp.get("present"):
        _step(_INFO, "dark_grey", "csp", "no Content-Security-Policy set")

    # payload + closing verdict
    if f.payload:
        print(f"    {colored('payload', 'white').ljust(9)}"
              f"   {colored(f.payload, color)}")
    snippet = f.evidence.get("snippet")
    if snippet and f.context is Context.DOM:
        _detail(snippet)
    if f.note and not f.confidence.confirmed and f.char_matrix is None:
        _detail(f.note)
    sys.stdout.flush()  # keep ladders ordered with stderr progress when piped
