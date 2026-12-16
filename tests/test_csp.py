"""CSP analysis: does the policy block the finding's context, and why."""
from crossinjector import csp
from crossinjector.contexts import Context


def test_no_header_does_not_block():
    v = csp.evaluate(None, Context.HTML_TEXT)
    assert v.present is False and v.blocks is False


def test_unsafe_inline_does_not_block_and_is_flagged():
    v = csp.evaluate("script-src 'self' 'unsafe-inline'", Context.HTML_TEXT)
    assert v.present and v.blocks is False
    assert any("unsafe-inline" in w for w in v.weaknesses)


def test_strict_script_src_blocks_inline_context():
    v = csp.evaluate("default-src 'none'; script-src 'self'", Context.HTML_TEXT)
    assert v.blocks is True
    assert "unsafe-inline" in v.reason or "inline" in v.reason


def test_nonce_blocks_but_suggests_bypass():
    v = csp.evaluate("script-src 'nonce-abc123'", Context.ATTR_DOUBLE)
    assert v.blocks is True
    assert any("nonce" in w.lower() or "jsonp" in w.lower() for w in v.weaknesses)


def test_no_script_directive_means_no_block():
    v = csp.evaluate("img-src 'self'", Context.HTML_TEXT)
    assert v.present and v.blocks is False


def test_wildcard_script_src_flagged():
    v = csp.evaluate("script-src *", Context.HTML_TEXT)
    assert any("wildcard" in w or "*" in w for w in v.weaknesses)


def test_parse_directives():
    p = csp.parse("default-src 'self'; script-src 'self' https://cdn.x; object-src 'none'")
    assert p["default-src"] == ["'self'"]
    assert p["object-src"] == ["'none'"]
    assert "https://cdn.x" in p["script-src"]


def test_missing_base_uri_is_weakness():
    v = csp.evaluate("script-src 'self' 'unsafe-inline'", Context.HTML_TEXT)
    assert any("base-uri" in w for w in v.weaknesses)
