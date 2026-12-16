"""Filter-scenario coverage: for every real-world filter pattern the tool learned
to beat (each mirrors a sudo.co.il / xss-game level), assert the engine (a) judges
breakout correctly and (b) offers a payload technique that actually defeats that
filter. Pure/deterministic - no network, no browser - so regressions surface fast.

Each scenario documents the live level it generalises, but asserts only on the
tool's own logic, never on a remote target.
"""
from crossinjector.contexts import Context
from crossinjector.evasion import expand
from crossinjector.findings import CharMatrix
from crossinjector.payloads import candidates_for
from crossinjector.reflect import (
    analyze_char_survival,
    breakout_possible,
    classify_context,
)


def _matrix(region: str, context=None) -> CharMatrix:
    return analyze_char_survival(region, context=context)


def _techniques(context, matrix, mark="5"):
    cands = candidates_for(context, matrix)
    return {c.technique for c in cands}, [c.render(mark) for c in cands]


# --------------------------------------------------------------------------
# Attribute-context filters
# --------------------------------------------------------------------------

def test_scenario_double_quote_attr_event_handler():
    # level2: value="HERE", only the quote survives (no < >) -> event handler
    m = CharMatrix({'"': "literal", "<": "stripped", ">": "stripped"})
    assert breakout_possible(Context.ATTR_DOUBLE, m) is True
    techs, _ = _techniques(Context.ATTR_DOUBLE, m)
    assert "attr-event" in techs


def test_scenario_attr_space_rewritten_needs_slash():
    # level3: spaces are rewritten, but / and " survive -> slash-delimited handler
    m = CharMatrix({'"': "literal", "/": "literal", "<": "stripped", ">": "stripped"})
    techs, payloads = _techniques(Context.ATTR_DOUBLE, m)
    assert "attr-event-slash" in techs
    assert any("/autofocus/onfocus=" in p and p.endswith("//") for p in payloads)


def test_scenario_attr_autofocus_stripped_needs_nesting():
    # level7: the word "autofocus" is stripped once -> nested autoautofocusfocus
    m = CharMatrix({'"': "literal"})
    _, payloads = _techniques(Context.ATTR_DOUBLE, m)
    assert any("autoautofocusfocus" in p for p in payloads)


def test_scenario_attr_parens_and_alert_filtered_uses_alt_sink():
    # level4: parens stripped AND "alert" rewritten -> evasion offers confirm`x`
    m = CharMatrix({'"': "literal", "(": "stripped", ")": "stripped", "`": "literal"})
    base = [c.render("5") for c in candidates_for(Context.ATTR_DOUBLE, m)]
    evaded = expand(base, Context.ATTR_DOUBLE, m, "5")
    assert any("confirm`5`" in p for p in evaded)


# --------------------------------------------------------------------------
# JS-string-context filters
# --------------------------------------------------------------------------

def test_scenario_js_string_backslash_escaped_slash_ok():
    # level6: ' -> \' but \ is injectable and / is fine -> backslash break with //
    m = _matrix("\\';x();\\ /", context=Context.SCRIPT_STRING_SINGLE)
    assert m.status["'"] == "escaped"
    assert breakout_possible(Context.SCRIPT_STRING_SINGLE, m) is True
    _, payloads = _techniques(Context.SCRIPT_STRING_SINGLE, m)
    assert any(p.startswith("\\'") and p.endswith("//") for p in payloads)


def test_scenario_js_string_backslash_escaped_slash_filtered():
    # level5-2: ' -> \' and / -> \/ (so // is useless) but < survives -> <!-- variant
    m = CharMatrix({"'": "escaped", "\\": "literal", "/": "stripped", "<": "literal"})
    assert breakout_possible(Context.SCRIPT_STRING_SINGLE, m) is True
    _, payloads = _techniques(Context.SCRIPT_STRING_SINGLE, m)
    assert any(p.startswith("\\'") and p.endswith("<!--") for p in payloads)


def test_scenario_js_object_breakout_keyword_safe():
    # level8/9: value sits in a JS object/block; "alert" filtered -> "}; + this[..]
    m = CharMatrix({'"': "literal", "}": "literal", "{": "literal"})
    _, payloads = _techniques(Context.SCRIPT_STRING_DOUBLE, m)
    assert any("this[8680439..toString(30)]" in p and p.startswith('"}') for p in payloads)


def test_scenario_js_string_fully_escaped_is_not_exploitable():
    # honest negative: ' escaped AND no injectable backslash -> breakout impossible
    m = CharMatrix({"'": "escaped", "\\": "stripped"})
    assert breakout_possible(Context.SCRIPT_STRING_SINGLE, m) is False


# --------------------------------------------------------------------------
# DOM fragment (document.write / innerHTML reading location)
# --------------------------------------------------------------------------

def test_scenario_fragment_payloads_cover_docwrite_and_innerhtml():
    # level11 class: document.write executes <script>; innerHTML sinks need img/svg.
    from crossinjector.domdynamic import FRAGMENT_PAYLOADS
    joined = " ".join(FRAGMENT_PAYLOADS)
    assert "<script>alert({m})</script>" in FRAGMENT_PAYLOADS   # document.write
    assert "onerror=alert({m})" in joined                        # innerHTML sinks
    assert "onload=alert({m})" in joined


# --------------------------------------------------------------------------
# The load-bearing invariant: escaped/encoded reflections never falsely "survive"
# --------------------------------------------------------------------------

def test_scenario_postmessage_jquery_append_is_detected():
    # level12 class: window.addEventListener("message",...) -> $('body').append(e.data)
    # is a DOM-XSS sink (jQuery .append parses HTML). Scanner-resistant to auto-exec,
    # but the tool must at least FLAG the flow as a lead.
    from crossinjector import domstatic
    code = ('window.addEventListener("message", function(e){'
            "  $('body').append(e.data); }, false);")
    flows = list(domstatic.analyze_js(code, "l12.js"))
    assert any(f.source.startswith("postMessage") for f in flows)


def test_scenario_plain_append_without_message_is_not_flagged():
    # no false positive: a plain .append() with no message listener is not a lead
    from crossinjector import domstatic
    assert not domstatic._pattern_flows("el.append('literal');", "x")


# --------------------------------------------------------------------------
# Event-handler attribute context (xss-game level4): entities decode to live JS
# --------------------------------------------------------------------------

def test_scenario_event_handler_classified_as_js_string():
    html = "<img src=x onload=\"startTimer('AAA')\">"
    assert classify_context(html, html.index("AAA")) == Context.EVENT_STRING_SINGLE
    html2 = "<img src=x onload='doit(\"AAA\")'>"
    assert classify_context(html2, html2.index("AAA")) == Context.EVENT_STRING_DOUBLE
    html3 = "<body onload=\"AAA\">"
    assert classify_context(html3, html3.index("AAA")) == Context.EVENT_BLOCK


def test_scenario_event_handler_encoded_quote_still_breaks_out():
    # level4: the quote comes back as &#39; (encoded) but the handler decodes it,
    # so breakout IS possible - this is the load-bearing event-context rule.
    m = CharMatrix({"'": "encoded", ")": "literal", "/": "literal"})
    assert breakout_possible(Context.EVENT_STRING_SINGLE, m) is True
    techs = {c.technique for c in candidates_for(Context.EVENT_STRING_SINGLE, m)}
    assert "event-handler-break" in techs


def test_scenario_event_handler_stripped_quote_cannot_break_out():
    # if the quote is STRIPPED (not just encoded), there is no breakout
    m = CharMatrix({"'": "stripped", ")": "literal", "/": "literal"})
    assert breakout_possible(Context.EVENT_STRING_SINGLE, m) is False


def test_scenario_encoded_quote_in_plain_attribute_is_not_exploitable():
    # critical contrast: in a NON-handler attribute, an encoded quote is genuinely
    # neutralised - the browser does not decode it into a context break. This guards
    # against the event-handler rule leaking into ordinary attributes (a false pos).
    m = CharMatrix({'"': "encoded", "<": "stripped", ">": "stripped"})
    assert breakout_possible(Context.ATTR_DOUBLE, m) is False


def test_scenario_html_encoded_quote_never_breaks_out():
    for ctx, region in [
        (Context.ATTR_DOUBLE, "&quot;&lt;&gt;"),
        (Context.SCRIPT_STRING_SINGLE, "&#39;alert&#40;1&#41;&#39;"),
    ]:
        m = _matrix(region, context=ctx)
        assert breakout_possible(ctx, m) is False
