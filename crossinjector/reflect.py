"""Reflection + context intelligence.

Pure functions (no network) so they are exhaustively unit-testable:

  * find_reflections(html, marker)      -> byte offsets where the marker appears
  * classify_context(html, index)       -> Context at that offset
  * analyze_char_survival(region, ...)   -> CharMatrix (literal/encoded/stripped)

The pipeline wires these to real responses; the logic lives here so correctness
can be proven against crafted fixtures without hitting any target.
"""
from __future__ import annotations

import re

from .contexts import Context
from .findings import CharMatrix

# Characters that matter for breaking out of contexts / forming payloads.
SPECIALS = ["<", ">", '"', "'", "`", "(", ")", "/", ";", "=", "{", "}"]

# Known encodings per char (checked case-insensitively against the raw region).
ENCODINGS: dict[str, list[str]] = {
    "<": ["&lt;", "&#60;", "&#x3c;", "%3c"],
    ">": ["&gt;", "&#62;", "&#x3e;", "%3e"],
    '"': ["&quot;", "&#34;", "&#x22;", "%22"],
    "'": ["&#39;", "&#x27;", "&apos;", "%27"],
    "`": ["&#96;", "&#x60;", "%60"],
    "(": ["&#40;", "&#x28;", "%28"],
    ")": ["&#41;", "&#x29;", "%29"],
    "/": ["&#47;", "&#x2f;", "%2f"],
    ";": ["&#59;", "&#x3b;", "%3b"],
    "=": ["&#61;", "&#x3d;", "%3d"],
    "{": ["&#123;", "%7b"],
    "}": ["&#125;", "%7d"],
}


def find_reflections(html: str, marker: str) -> list[int]:
    """All start offsets where the marker is reflected verbatim."""
    if not marker:
        return []
    out = []
    start = 0
    while True:
        i = html.find(marker, start)
        if i < 0:
            break
        out.append(i)
        start = i + len(marker)
    return out


def _js_string_state(fragment: str) -> str | None:
    """Return the currently-open JS string quote (", ', `) or None, honouring
    backslash escapes. Deliberately simple: good enough for reflected-context
    classification, not a full JS tokenizer."""
    quote = None
    esc = False
    for ch in fragment:
        if esc:
            esc = False
            continue
        if ch == "\\":
            esc = True
            continue
        if quote:
            if ch == quote:
                quote = None
        elif ch in "\"'`":
            quote = ch
    return quote


def _html_attr_quote_state(tag_fragment: str) -> str | None:
    """Return the currently-open HTML attribute quote (" or ') or None. HTML
    attribute values have no backslash escaping."""
    quote = None
    for ch in tag_fragment:
        if quote:
            if ch == quote:
                quote = None
        elif ch in "\"'":
            quote = ch
    return quote


def _attr_context(tag_fragment: str) -> Context:
    """Classify a position known to be inside an open tag (starts at '<')."""
    q = _html_attr_quote_state(tag_fragment)
    if q == '"':
        return Context.ATTR_DOUBLE
    if q == "'":
        return Context.ATTR_SINGLE
    last_eq = tag_fragment.rfind("=")
    last_sp = max(tag_fragment.rfind(" "), tag_fragment.rfind("\t"), tag_fragment.rfind("\n"))
    if last_eq != -1 and last_eq > last_sp:
        return Context.ATTR_UNQUOTED
    has_space = any(c.isspace() for c in tag_fragment[1:])
    return Context.ATTR_NAME if has_space else Context.TAG_NAME


def _in_open_element(before: str, open_tag: str, close_tag: str) -> bool:
    """True if the last open_tag (e.g. '<script') in `before` has no matching
    close_tag after it -> position is inside that element."""
    lo = before.lower()
    o = lo.rfind(open_tag)
    if o < 0:
        return False
    c = lo.rfind(close_tag)
    return o > c


def classify_context(html: str, index: int) -> Context:
    """Classify the reflection context at `index` in `html`."""
    before = html[:index]

    # <script> ... HERE ... </script>
    if _in_open_element(before, "<script", "</script"):
        o = before.lower().rfind("<script")
        gt = before.find(">", o)
        content_start = gt + 1 if gt != -1 else o
        q = _js_string_state(html[content_start:index])
        if q == '"':
            return Context.SCRIPT_STRING_DOUBLE
        if q == "'":
            return Context.SCRIPT_STRING_SINGLE
        if q == "`":
            return Context.SCRIPT_TEMPLATE
        return Context.SCRIPT_BLOCK

    # <style> ... HERE ... </style>
    if _in_open_element(before, "<style", "</style"):
        return Context.STYLE_BLOCK

    # <!-- HERE -->
    if before.rfind("<!--") > before.rfind("-->"):
        return Context.HTML_COMMENT

    # inside an open tag: <div attr="HERE"...
    last_lt = before.rfind("<")
    last_gt = before.rfind(">")
    if last_lt > last_gt:
        return _attr_context(html[last_lt:index])

    return Context.HTML_TEXT


def extract_region(html: str, open_marker: str, close_marker: str,
                   window: int = 0) -> str | None:
    """Return the raw text reflected between two probe markers.

    If the close marker is missing, a special char likely truncated the value
    (e.g. a ';' ends a cookie value). With window > 0, fall back to a bounded
    slice after the open marker so the characters that *did* survive before the
    break are still measurable, while keeping the window tight enough that page
    markup cannot masquerade as surviving input. Returns None when even the open
    marker is absent, or when truncated and no window is allowed."""
    i = html.find(open_marker)
    if i < 0:
        return None
    start = i + len(open_marker)
    j = html.find(close_marker, start)
    if j >= 0:
        return html[start:j]
    if window > 0:
        return html[start:start + window]
    return None


def analyze_char_survival(region: str, specials: list[str] | None = None) -> CharMatrix:
    """Given the raw reflected region of a probe, decide for each special char
    whether it survived literally, was encoded, or was stripped."""
    specials = specials or SPECIALS
    low = region.lower()
    status: dict[str, str] = {}
    for c in specials:
        if c in region:
            status[c] = "literal"
            continue
        encs = ENCODINGS.get(c, [])
        if any(e in low for e in encs):
            status[c] = "encoded"
        else:
            status[c] = "stripped"
    return CharMatrix(status=status)


# characters needed to actually exploit each context (break out + inject)
BREAKOUT_CHARS: dict[Context, list[str]] = {
    Context.HTML_TEXT: ["<", ">"],
    Context.HTML_COMMENT: ["<", ">"],
    Context.ATTR_DOUBLE: ['"', "<", ">"],
    Context.ATTR_SINGLE: ["'", "<", ">"],
    Context.ATTR_UNQUOTED: [">"],
    Context.TAG_NAME: ["<", ">"],
    Context.ATTR_NAME: [">"],
    Context.SCRIPT_BLOCK: ["<", "/"],           # </script> break-out or raw JS
    Context.SCRIPT_STRING_DOUBLE: ['"'],
    Context.SCRIPT_STRING_SINGLE: ["'"],
    Context.SCRIPT_TEMPLATE: ["`"],
    Context.STYLE_BLOCK: ["<", "/"],
}


def breakout_possible(context: Context, matrix: CharMatrix) -> bool:
    """True if the characters required to escape `context` all survived literally."""
    needed = BREAKOUT_CHARS.get(context)
    if not needed:
        return False
    return matrix.survived(*needed)
