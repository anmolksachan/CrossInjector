"""Stored (persistent) XSS: submit at one endpoint, detect/execute at another."""
import pytest

from crossinjector.browser import BrowserVerifier, VerificationResult
from crossinjector.contexts import Context
from crossinjector.findings import Confidence
from crossinjector.http_client import HttpClient
from crossinjector.points import PostParam
from crossinjector.scope import Scope
from crossinjector.stored import StoredScanner


def _client():
    return HttpClient(scope=Scope(hosts={"127.0.0.1"}, block_private=False), timeout=5)


def test_stored_reflection_is_probable(stored_server):
    sc = StoredScanner(client=_client())
    f = sc.scan(PostParam(f"{stored_server}/save", "comment"), f"{stored_server}/show")
    assert f is not None and f.vector == "stored"
    assert f.confidence is Confidence.PROBABLE
    assert f.context is Context.HTML_TEXT
    assert f.evidence["stored"] is True


def test_no_surfacing_returns_none(stored_server):
    sc = StoredScanner(client=_client())
    # /other never echoes the stored value
    f = sc.scan(PostParam(f"{stored_server}/save", "comment"), f"{stored_server}/other")
    assert f is None


def test_fake_verify_promotes_to_stored(stored_server):
    class FV:
        def verify(self, url, mark, headers=None, cookies=None):
            return VerificationResult(executed=True, engine="fake",
                                      sink="dialog:alert", poc_url=url)

    sc = StoredScanner(client=_client(), verifier=FV())
    f = sc.scan(PostParam(f"{stored_server}/save", "comment"), f"{stored_server}/show")
    assert f.confidence is Confidence.STORED
    assert f.confidence.confirmed is True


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


def test_live_stored_verified(stored_server, live_verifier):
    sc = StoredScanner(client=_client(), verifier=live_verifier)
    f = sc.scan(PostParam(f"{stored_server}/save", "comment"), f"{stored_server}/show")
    assert f.confidence is Confidence.STORED
    assert f.evidence.get("poc_read_url") == f"{stored_server}/show"
