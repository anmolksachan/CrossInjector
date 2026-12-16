"""Browser-driven stored XSS (Milestone 9).

Deterministic wiring test with a fake verifier, plus a live headless-Chromium run
against a local page that stores a submitted value in localStorage and re-renders
it via innerHTML (the XSS-game level2 shape). Live test skips without Playwright.
"""
import pytest

from crossinjector.browser import BrowserVerifier, VerificationResult
from crossinjector.findings import Confidence
from crossinjector.storedbrowser import StoredBrowserScanner


class FakeSubmitVerifier:
    """Reports execution when the payload is an onerror/onload image/svg."""
    def __init__(self):
        self.calls = []

    def submit_and_watch(self, submit_url, read_url, payload, mark,
                         headers=None, cookies=None):
        self.calls.append((submit_url, read_url, payload))
        executed = "onerror" in payload or "onload" in payload
        return VerificationResult(executed=executed, engine="fake",
                                  sink="dialog:alert", poc_url=read_url)


def test_stored_browser_confirms_execution():
    fv = FakeSubmitVerifier()
    f = StoredBrowserScanner(fv).scan("http://x/post", "http://x/view")
    assert f is not None
    assert f.confidence is Confidence.STORED
    assert f.confidence.confirmed is True
    assert f.vector == "stored"
    assert f.evidence["poc_read_url"] == "http://x/view"
    assert fv.calls, "verifier should have been driven"


def test_stored_browser_none_when_no_execution():
    class Dead:
        def submit_and_watch(self, *a, **k):
            return VerificationResult(executed=False, engine="fake")
    assert StoredBrowserScanner(Dead()).scan("http://x/post") is None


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


def test_live_stored_localstorage_xss(server, live_verifier):
    f = StoredBrowserScanner(live_verifier).scan(f"{server}/spa_stored")
    assert f is not None, "stored localStorage->innerHTML XSS should be confirmed"
    assert f.confidence is Confidence.STORED
    assert f.evidence.get("sink", "").startswith("dialog")
