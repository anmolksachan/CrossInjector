from crossinjector.contexts import Context
from crossinjector.reflect import (
    SPECIALS,
    analyze_char_survival,
    breakout_possible,
    classify_context,
    extract_region,
    find_reflections,
    _js_string_state,
)


def ctx(html: str) -> Context:
    return classify_context(html, html.index("MARK"))


def test_find_reflections_multiple():
    html = "aMARKbMARKc"
    assert find_reflections(html, "MARK") == [1, 6]
    assert find_reflections(html, "nope") == []


def test_html_text():
    assert ctx("<div>MARK</div>") is Context.HTML_TEXT


def test_html_comment():
    assert ctx("<p>x</p><!-- MARK -->") is Context.HTML_COMMENT


def test_attribute_contexts():
    assert ctx('<input value="MARK">') is Context.ATTR_DOUBLE
    assert ctx("<input value='MARK'>") is Context.ATTR_SINGLE
    assert ctx("<input value=MARK>") is Context.ATTR_UNQUOTED


def test_tag_and_attr_name():
    assert ctx("<div><MARK") is Context.TAG_NAME
    assert ctx("<div MARK") is Context.ATTR_NAME


def test_script_contexts():
    assert ctx("<script>var x=MARK</script>") is Context.SCRIPT_BLOCK
    assert ctx('<script>var x="MARK"</script>') is Context.SCRIPT_STRING_DOUBLE
    assert ctx("<script>var x='MARK'</script>") is Context.SCRIPT_STRING_SINGLE
    assert ctx("<script>var x=`MARK`</script>") is Context.SCRIPT_TEMPLATE


def test_style_block():
    assert ctx("<style>.a{color:MARK}</style>") is Context.STYLE_BLOCK


def test_script_close_resets_context():
    # after </script>, a reflection is back in HTML text, not script
    assert ctx("<script>var y=1;</script><div>MARK</div>") is Context.HTML_TEXT


def test_js_string_state():
    assert _js_string_state('var x="abc') == '"'
    assert _js_string_state(r'var x="ab\"cd') == '"'   # escaped inner quote
    assert _js_string_state('var x="done"') is None
    assert _js_string_state("var x='open") == "'"


def test_extract_region_and_truncation():
    assert extract_region("..M1<>M2..", "M1", "M2") == "<>"
    assert extract_region("..M1<>oops", "M1", "M2") is None  # close marker gone


def test_char_survival_literal_vs_encoded():
    literal = analyze_char_survival("".join(SPECIALS))
    assert literal.status["<"] == "literal"
    assert literal.survived("<", ">", '"', "'")

    encoded = analyze_char_survival("&lt;&gt;&quot;&#39;")
    assert encoded.status["<"] == "encoded"
    assert encoded.status['"'] == "encoded"
    assert encoded.status["("] == "stripped"
    assert not encoded.survived("<", ">")


def test_breakout_possible():
    good = analyze_char_survival("".join(SPECIALS))
    assert breakout_possible(Context.HTML_TEXT, good) is True
    assert breakout_possible(Context.ATTR_DOUBLE, good) is True

    safe = analyze_char_survival("&lt;&gt;&quot;")
    assert breakout_possible(Context.HTML_TEXT, safe) is False
    assert breakout_possible(Context.ATTR_DOUBLE, safe) is False
