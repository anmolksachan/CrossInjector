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
SPECIALS = ["<", ">", '"', "'", "`", "(", ")", "/", ";", "=", "{", "}", "\\"]

# JS string contexts where a backslash before the delimiter neutralises it
# (HTML attributes do NOT use backslash escaping, so they are excluded).
# Maps the context to its string delimiter.
_JS_STRING_DELIM = {
    Context.SCRIPT_STRING_DOUBLE: '"',
    Context.SCRIPT_STRING_SINGLE: "'",
    Context.SCRIPT_TEMPLATE: "`",
    Context.EVENT_STRING_SINGLE: "'",
    Context.EVENT_STRING_DOUBLE: '"',
}

_EVENT_CONTEXTS = {
    Context.EVENT_BLOCK,
    Context.EVENT_STRING_SINGLE,
    Context.EVENT_STRING_DOUBLE,
}


def _only_escaped(region: str, c: str) -> bool:
    """True if `c` occurs in `region` but every occurrence is backslash-escaped
    (preceded by an odd run of backslashes) - i.e. the char is present but
    neutralised, so it cannot actually break out of a JS string."""
    seen = escaped_all = False
    for i, ch in enumerate(region):
        if ch != c:
            continue
        seen = True
        bs = 0
        j = i - 1
        while j >= 0 and region[j] == "\\":
            bs += 1
            j -= 1
        if bs % 2 == 0:            # an unescaped occurrence -> genuinely usable
            return False
        escaped_all = True
    return seen and escaped_all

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


def _current_attr_name(tag_fragment: str, quote: str) -> str:
    """Name of the attribute whose (still-open) quoted value we are inside.

    The current value is unclosed, so it contains no further `quote` char; its
    opening quote is therefore the last one in the fragment, and the attribute
    name is the identifier immediately before it."""
    open_pos = tag_fragment.rfind(quote)
    if open_pos < 0:
        return ""
    m = re.search(r'([A-Za-z_:][\w:.-]*)\s*=\s*$', tag_fragment[:open_pos])
    return m.group(1) if m else ""


def _attr_context(tag_fragment: str) -> Context:
    """Classify a position known to be inside an open tag (starts at '<')."""
    q = _html_attr_quote_state(tag_fragment)
    if q in ('"', "'"):
        # an on* handler is a JS context: entities decode before JS parses, so
        # classify the JS-string state of the handler value (like a <script>).
        name = _current_attr_name(tag_fragment, q)
        if name.lower().startswith("on"):
            val = tag_fragment[tag_fragment.rfind(q) + 1:]
            js_q = _js_string_state(val)
            if js_q == "'":
                return Context.EVENT_STRING_SINGLE
            if js_q == '"':
                return Context.EVENT_STRING_DOUBLE
            if js_q == "`":
                return Context.SCRIPT_TEMPLATE
            return Context.EVENT_BLOCK
        return Context.ATTR_DOUBLE if q == '"' else Context.ATTR_SINGLE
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


def analyze_char_survival(region: str, specials: list[str] | None = None,
                          context: Context | None = None) -> CharMatrix:
    """Given the raw reflected region of a probe, decide for each special char
    whether it survived literally, was encoded, was stripped, or (for a JS-string
    delimiter) was present but backslash-escaped and therefore neutralised.

    `context` enables the backslash-escape check for the right delimiter only: a
    `\\"` inside a JS string cannot break out, but inside an HTML attribute the
    backslash is literal and the quote still closes - so the check is scoped."""
    specials = specials or SPECIALS
    low = region.lower()
    js_delim = _JS_STRING_DELIM.get(context) if context is not None else None
    status: dict[str, str] = {}
    for c in specials:
        if c in region:
            # a JS-string delimiter reflected only as \" / \' / \` is neutralised
            if c == js_delim and _only_escaped(region, c):
                status[c] = "escaped"
            else:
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
    # a surviving quote is enough: you can add an event handler (" onmouseover=)
    # without needing < or >, so don't demand angle brackets here
    Context.ATTR_DOUBLE: ['"'],
    Context.ATTR_SINGLE: ["'"],
    Context.ATTR_UNQUOTED: ["="],
    Context.TAG_NAME: ["<", ">"],
    Context.ATTR_NAME: [">"],
    # already executable JS: calling a function is enough, no </script> needed
    Context.SCRIPT_BLOCK: ["(", ")"],
    Context.SCRIPT_STRING_DOUBLE: ['"'],
    Context.SCRIPT_STRING_SINGLE: ["'"],
    Context.SCRIPT_TEMPLATE: ["`"],
    # event-handler attributes are already-executing JS (entities pre-decoded)
    Context.EVENT_BLOCK: ["(", ")"],
    Context.EVENT_STRING_SINGLE: ["'"],
    Context.EVENT_STRING_DOUBLE: ['"'],
    Context.STYLE_BLOCK: ["<", "/"],
    # couldn't classify, but raw angle brackets came back -> a polyglot is worth
    # trying; if < > are encoded this stays False and the finding stays REFLECTED
    Context.UNKNOWN: ["<", ">"],
}


def breakout_possible(context: Context, matrix: CharMatrix) -> bool:
    """True if the characters required to escape `context` all survived literally.

    JS-string special case: if the delimiter is present but backslash-escaped
    (status 'escaped'), breakout is still possible IF a backslash is itself
    injectable - the attacker injects `\\` to consume the server's escaping. If
    the backslash is not injectable, the delimiter is genuinely neutralised and
    this returns False (an honest REFLECTED, not a misleading PROBABLE)."""
    needed = BREAKOUT_CHARS.get(context)
    if not needed:
        return False
    delim = _JS_STRING_DELIM.get(context)
    if delim is not None and matrix.status.get(delim) == "escaped":
        # delimiter neutralised: exploitable only via an injectable backslash
        others = [c for c in needed if c != delim]
        return matrix.survived("\\", *others)
    if context in _EVENT_CONTEXTS:
        # Inside an on* handler the browser HTML-decodes entities before the JS
        # engine runs, so an ENCODED breakout char (e.g. ' as &#39;) is just as
        # live as a literal one. A stripped char is still gone. (VERIFIED still
        # demands real execution, so this heuristic never over-claims on its own.)
        return all(matrix.status.get(c) in ("literal", "encoded") for c in needed)
    return matrix.survived(*needed)
