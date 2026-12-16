"""Static DOM-XSS analysis: trace attacker-controllable *sources* into dangerous
*sinks* in a page's JavaScript.

Prefers an AST (the pure-Python `esprima` ESTree parser, an optional dependency);
falls back to a conservative single-line regex scan when it is absent. A static
flow is only ever a *candidate* (PROBABLE at most) - execution is confirmed by the
browser (see `domdynamic.py`), never by this module.

Taint model: intraprocedural, fixpoint over assignments. A variable becomes tainted
if it is assigned an expression that references a source or an already-tainted
variable; a sink is reported when its relevant argument references a source or a
tainted variable.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

try:
    import esprima  # type: ignore
    HAVE_ESPRIMA = True
except Exception:  # pragma: no cover - exercised only when the dep is missing
    HAVE_ESPRIMA = False


# member-expression paths that are attacker-influenced
SOURCE_PATHS = (
    "location", "window.location", "document.location",
    "document.URL", "document.documentURI", "document.baseURI",
    "document.referrer", "document.cookie", "window.name", "history.state",
    # client-side storage: attacker-influenced in stored/DOM scenarios
    "localStorage", "sessionStorage",
)

# call sinks -> (category, index of the dangerous argument; -1 = any/all)
CALL_SINKS = {
    "eval": ("exec", 0),
    "Function": ("exec", -1),
    "setTimeout": ("exec", 0),
    "setInterval": ("exec", 0),
    "execScript": ("exec", 0),
    "document.write": ("html", -1),
    "document.writeln": ("html", -1),
    "$": ("html", 0),
    "jQuery": ("html", 0),
}
# member-method sinks (matched on the method name only)
METHOD_SINKS = {
    "insertAdjacentHTML": ("html", 1),
    "html": ("html", 0),
    "append": ("html", -1),
    "prepend": ("html", -1),
    "after": ("html", -1),
    "before": ("html", -1),
    "wrap": ("html", -1),
    "write": ("html", -1),
    "writeln": ("html", -1),
    "createContextualFragment": ("html", 0),
    "setAttribute": ("url", 1),
}
# assignment sinks: property name -> category
ASSIGN_SINKS = {
    "innerHTML": "html", "outerHTML": "html",
    "src": "url", "href": "url", "srcdoc": "html",
}


@dataclass(frozen=True)
class DomFlow:
    source: str          # e.g. "location.hash" or "(tainted variable)"
    sink: str            # e.g. "innerHTML" or "eval"
    category: str        # "html" | "exec" | "url"
    line: int
    snippet: str
    origin: str          # "inline#1" or a script URL


# ----------------------------------------------------------------------------
# AST helpers
# ----------------------------------------------------------------------------

def _children(node):
    d = getattr(node, "__dict__", None)
    if not d:
        return
    for v in d.values():
        if hasattr(v, "type"):
            yield v
        elif isinstance(v, (list, tuple)):
            for item in v:
                if hasattr(item, "type"):
                    yield item


def _iter_nodes(node):
    stack = [node]
    while stack:
        n = stack.pop()
        yield n
        stack.extend(_children(n))


def _member_path(node):
    """Return a dotted path for an Identifier/MemberExpression, else None."""
    t = getattr(node, "type", None)
    if t == "Identifier":
        return node.name
    if t == "ThisExpression":
        return "this"
    if t == "MemberExpression":
        base = _member_path(node.object)
        if base is None:
            return None
        if node.computed:
            return base  # location['hash'] -> "location"
        prop = getattr(node.property, "name", None)
        return f"{base}.{prop}" if prop else base
    return None


def _is_source(path):
    if not path:
        return False
    return any(path == s or path.startswith(s + ".") for s in SOURCE_PATHS)


def _sources_in(expr):
    found = []
    for n in _iter_nodes(expr):
        p = _member_path(n)
        if p and _is_source(p):
            found.append(p)
    return found


def _taint_source(expr, tainted):
    """Return the originating source label if `expr` references a source directly
    or via an already-tainted variable, else None."""
    srcs = _sources_in(expr)
    if srcs:
        return srcs[0]
    for n in _iter_nodes(expr):
        if getattr(n, "type", None) == "Identifier" and n.name in tainted:
            return tainted[n.name]
    return None


def _collect_tainted(tree):
    """Map each tainted variable name -> the source label that tainted it."""
    tainted: dict[str, str] = {}
    changed = True
    while changed:
        changed = False
        for n in _iter_nodes(tree):
            t = getattr(n, "type", None)
            if t == "VariableDeclarator" and n.init is not None:
                name = getattr(n.id, "name", None)
                if name and name not in tainted:
                    src = _taint_source(n.init, tainted)
                    if src:
                        tainted[name] = src
                        changed = True
            elif t == "AssignmentExpression" and getattr(n.left, "type", None) == "Identifier":
                name = n.left.name
                if name not in tainted:
                    src = _taint_source(n.right, tainted)
                    if src:
                        tainted[name] = src
                        changed = True
    return tainted


def _arg_exprs(args, index):
    if not args:
        return []
    if index == -1:
        return list(args)
    return [args[index]] if index < len(args) else []


def _line(node):
    try:
        return int(node.loc.start.line)
    except Exception:
        return 0


def _snippet(lines, lineno):
    if 1 <= lineno <= len(lines):
        return lines[lineno - 1].strip()[:200]
    return ""


def _analyze_ast(code, origin):
    flows: list[DomFlow] = []
    try:
        tree = esprima.parseScript(code, options={"loc": True, "tolerant": True})
    except Exception:
        try:
            tree = esprima.parseModule(code, options={"loc": True, "tolerant": True})
        except Exception:
            return flows  # unparseable script: skip rather than guess
    lines = code.splitlines()
    tainted = _collect_tainted(tree)
    seen = set()

    def emit(expr, sink, category, node):
        source = _taint_source(expr, tainted)
        if not source:
            return
        line = _line(node)
        key = (source, sink, category, line)
        if key in seen:
            return
        seen.add(key)
        flows.append(DomFlow(source, sink, category, line, _snippet(lines, line), origin))

    for n in _iter_nodes(tree):
        t = getattr(n, "type", None)
        if t in ("CallExpression", "NewExpression"):
            path = _member_path(n.callee)
            method = getattr(getattr(n.callee, "property", None), "name", None)
            if path in CALL_SINKS:
                category, idx = CALL_SINKS[path]
                for e in _arg_exprs(n.arguments, idx):
                    emit(e, path, category, n)
            elif method in METHOD_SINKS:
                category, idx = METHOD_SINKS[method]
                for e in _arg_exprs(n.arguments, idx):
                    emit(e, method, category, n)
        elif t == "AssignmentExpression" and getattr(n.left, "type", None) == "MemberExpression":
            prop = getattr(n.left.property, "name", None)
            if prop in ASSIGN_SINKS:
                emit(n.right, prop, ASSIGN_SINKS[prop], n)
    return flows


# ----------------------------------------------------------------------------
# regex fallback (no esprima): conservative, single line, source AND sink present
# ----------------------------------------------------------------------------

_SRC_RE = re.compile(
    r"\b(location\s*(\.\s*(href|search|hash|pathname))?|document\s*\.\s*(URL|documentURI|baseURI|referrer|cookie)|window\s*\.\s*name)\b"
)
_SINK_RE = re.compile(
    r"\b(eval|setTimeout|setInterval|document\s*\.\s*write(ln)?|innerHTML|outerHTML|insertAdjacentHTML|\.html\s*\()"
)


def _analyze_regex(code, origin):
    flows: list[DomFlow] = []
    for i, line in enumerate(code.splitlines(), start=1):
        sm = _SRC_RE.search(line)
        km = _SINK_RE.search(line)
        if sm and km:
            flows.append(DomFlow(
                source=re.sub(r"\s+", "", sm.group(1)), sink=km.group(1).strip(". ("),
                category="html", line=i, snippet=line.strip()[:200], origin=origin,
            ))
    return flows


# ----------------------------------------------------------------------------
# pattern-based detectors for sinks taint-tracking can't easily follow:
# postMessage handlers, framework HTML bindings, prototype-pollution gadgets.
# Conservative: each requires a strong co-occurring signal, and every flow is a
# PROBABLE lead that still needs browser confirmation (same as other DOM flows).
# ----------------------------------------------------------------------------

_MSG_LISTENER_RE = re.compile(
    r"addEventListener\s*\(\s*['\"]message['\"]|onmessage\s*=", re.I)
_HTML_SINK_RE = re.compile(
    r"(\b(innerHTML|outerHTML|insertAdjacentHTML)\b|"
    r"document\s*\.\s*write(?:ln)?|\beval\s*\(|new\s+Function\s*\(|"
    # jQuery HTML-insertion methods: each parses its argument as HTML, so a tainted
    # value reaching any of them is a DOM-XSS sink (e.g. $('body').append(e.data)).
    # No leading \b - these follow a ')' or identifier, not a word boundary.
    r"\.\s*(html|append|prepend|after|before|replaceWith|wrap|wrapInner|"
    r"appendTo|prependTo|insertAfter|insertBefore)\s*\()", re.I)
_FRAMEWORK_SINKS = (
    (re.compile(r"dangerouslySetInnerHTML"), "React dangerouslySetInnerHTML"),
    (re.compile(r"\bv-html\b"), "Vue v-html"),
    (re.compile(r"ng-bind-html|\[innerHTML\]\s*="), "Angular innerHTML binding"),
    (re.compile(r"\$sce\s*\.\s*trustAsHtml"), "Angular trustAsHtml"),
)
_PROTO_POLLUTION_RE = re.compile(
    r"(\$\.extend\s*\(\s*true|jQuery\.extend\s*\(\s*true|_\.merge(Deep)?\s*\(|"
    r"\b(deepmerge|deepMerge|setByPath|setValue)\s*\(|__proto__|constructor\s*\.\s*prototype)")


def _pattern_flows(code, origin):
    """Flows for postMessage handlers, framework HTML sinks and prototype-
    pollution gadgets - each a clearly-labelled lead to confirm in the browser."""
    flows: list[DomFlow] = []
    lines = code.splitlines()

    def first_line(rx):
        for i, ln in enumerate(lines, 1):
            if rx.search(ln):
                return i, ln.strip()[:200]
        return 0, ""

    if _MSG_LISTENER_RE.search(code) and _HTML_SINK_RE.search(code):
        ln, snip = first_line(_HTML_SINK_RE)
        flows.append(DomFlow(
            source="postMessage (event.data)", sink="HTML/exec sink", category="html",
            line=ln, snippet=snip, origin=origin))

    for rx, label in _FRAMEWORK_SINKS:
        m = rx.search(code)
        if m:
            ln, snip = first_line(rx)
            flows.append(DomFlow(
                source="(framework-bound value)", sink=label, category="html",
                line=ln, snippet=snip, origin=origin))

    if _PROTO_POLLUTION_RE.search(code):
        ln, snip = first_line(_PROTO_POLLUTION_RE)
        flows.append(DomFlow(
            source="(user-controlled keys)", sink="prototype-pollution gadget",
            category="exec", line=ln, snippet=snip, origin=origin))
    return flows


def analyze_js(code, origin="inline"):
    """Return DOM source->sink flows found in a single block of JavaScript."""
    flows = _analyze_ast(code, origin) if HAVE_ESPRIMA else _analyze_regex(code, origin)
    # append pattern-based leads, de-duplicated against taint flows by (sink,line)
    have = {(f.sink, f.line) for f in flows}
    for f in _pattern_flows(code, origin):
        if (f.sink, f.line) not in have:
            flows.append(f)
    return flows


# ----------------------------------------------------------------------------
# HTML -> scripts
# ----------------------------------------------------------------------------

_SCRIPT_RE = re.compile(r"<script\b([^>]*)>(.*?)</script>", re.IGNORECASE | re.DOTALL)
_SRC_ATTR_RE = re.compile(r"""\bsrc\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""", re.IGNORECASE)
_TYPE_ATTR_RE = re.compile(r"""\btype\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""", re.IGNORECASE)

_JS_TYPES = {"", "text/javascript", "application/javascript", "module",
             "text/ecmascript", "application/ecmascript"}


def iter_scripts(html):
    """Yield (origin_label, inline_code_or_None, src_or_None) for each <script>."""
    idx = 0
    for m in _SCRIPT_RE.finditer(html):
        idx += 1
        attrs, body = m.group(1), m.group(2)
        tm = _TYPE_ATTR_RE.search(attrs)
        stype = next((g for g in (tm.groups() if tm else ()) if g is not None), "").lower()
        if stype not in _JS_TYPES:
            continue  # JSON/template blocks are not script
        sm = _SRC_ATTR_RE.search(attrs)
        if sm:
            src = next((g for g in sm.groups() if g is not None), None)
            yield (f"script#{idx}", None, src)
        else:
            yield (f"inline#{idx}", body, None)


def analyze_html(html):
    """Analyze inline scripts of an HTML document (external scripts: see pipeline).
    Also scans the markup for framework HTML bindings (v-html, Angular/React), which
    live in templates rather than <script> blocks."""
    flows: list[DomFlow] = []
    for origin, code, src in iter_scripts(html):
        if code:
            flows.extend(analyze_js(code, origin))
    have = {(f.sink, f.line) for f in flows}
    for rx, label in _FRAMEWORK_SINKS:
        m = rx.search(html)
        if m:
            line = html[:m.start()].count("\n") + 1
            snip = html.splitlines()[line - 1].strip()[:200] if line <= len(
                html.splitlines()) else ""
            if (label, line) not in have:
                flows.append(DomFlow(source="(framework-bound value)", sink=label,
                                     category="html", line=line, snippet=snip,
                                     origin="markup"))
    return flows
