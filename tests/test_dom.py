"""DOM-XSS: static AST taint analysis + dynamic fragment verification."""
import pytest

from crossinjector import domstatic
from crossinjector.browser import BrowserVerifier
from crossinjector.findings import Confidence
from crossinjector.http_client import HttpClient
from crossinjector.pipeline import Scanner
from crossinjector.scope import Scope


# ---------------- static analysis (no browser) ----------------

def _sinks(flows):
    return {f.sink for f in flows}


def test_direct_source_to_innerHTML():
    flows = domstatic.analyze_js("document.getElementById('o').innerHTML = location.hash;")
    assert any(f.sink == "innerHTML" and "location" in f.source for f in flows)


def test_tainted_variable_multi_hop():
    code = "var a = location.hash; var b = a; el.innerHTML = b;"
    flows = domstatic.analyze_js(code)
    assert "innerHTML" in _sinks(flows)


def test_eval_and_document_write():
    flows = domstatic.analyze_js("eval(location.search); document.write(document.URL);")
    assert "eval" in _sinks(flows)
    assert "document.write" in _sinks(flows)


def test_safe_constant_is_not_flagged():
    flows = domstatic.analyze_js('var x = "static"; el.innerHTML = x;')
    assert flows == []


def test_safe_sink_textContent_is_not_flagged():
    flows = domstatic.analyze_js("el.textContent = location.hash;")
    assert flows == []


def test_analyze_html_reads_inline_scripts():
    html = "<div></div><script>el.innerHTML = location.hash;</script>"
    flows = domstatic.analyze_html(html)
    assert len(flows) == 1 and flows[0].origin == "inline#1"


def test_json_script_block_is_ignored():
    html = '<script type="application/json">{"innerHTML":"location.hash"}</script>'
    assert domstatic.analyze_html(html) == []


# ---------------- pipeline (static, no browser) ----------------

def _scanner(verifier=None):
    scope = Scope(hosts={"127.0.0.1"}, block_private=False)
    return Scanner(client=HttpClient(scope=scope, timeout=5),
                   scan_get=False, scan_dom=True, verifier=verifier)


def test_pipeline_static_dom_is_probable(server):
    findings = _scanner().scan_url(f"{server}/dom_sink")
    assert findings, "expected a static DOM candidate"
    f = findings[0]
    assert f.vector == "dom"
    assert f.confidence is Confidence.PROBABLE
    assert f.evidence["sink"] == "innerHTML"


def test_pipeline_safe_dom_has_no_finding(server):
    assert _scanner().scan_url(f"{server}/dom_safe") == []


# ---------------- live headless Chromium ----------------

@pytest.fixture(scope="module")
def live_verifier():
    if not BrowserVerifier.is_available():
        pytest.skip("Playwright not installed")
    v = BrowserVerifier(timeout_ms=5000)
    try:
        v.__enter__()
    except Exception as e:
        pytest.skip(f"browser launch failed: {e}")
    yield v
    v.__exit__()


def test_live_fragment_dom_is_verified(server, live_verifier):
    findings = _scanner(live_verifier).scan_url(f"{server}/dom_sink")
    assert any(f.confidence is Confidence.VERIFIED for f in findings)
    verified = next(f for f in findings if f.confidence is Confidence.VERIFIED)
    assert verified.evidence.get("poc_url", "").find("#") != -1


def test_live_safe_dom_not_verified(server, live_verifier):
    findings = _scanner(live_verifier).scan_url(f"{server}/dom_safe")
    assert all(f.confidence is not Confidence.VERIFIED for f in findings)
