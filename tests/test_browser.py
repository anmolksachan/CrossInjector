"""Browser verification: promotion of PROBABLE -> VERIFIED.

Two layers:
  * deterministic unit tests with a fake verifier (no Playwright needed) that
    prove the pipeline wiring: PROBABLE gets verified, escaped stays REFLECTED
    and the verifier is never even called for it.
  * live tests driving real headless Chromium, skipped if Playwright/browser is
    unavailable.
"""
import pytest

from crossinjector.browser import BrowserVerifier, VerificationResult
from crossinjector.findings import Confidence
from crossinjector.http_client import HttpClient
from crossinjector.pipeline import Scanner
from crossinjector.scope import Scope


def _scanner(verifier=None):
    scope = Scope(hosts={"127.0.0.1"}, block_private=False)
    return Scanner(client=HttpClient(scope=scope, timeout=5), verifier=verifier)


# ---------------- deterministic (no browser) ----------------

class FakeVerifier:
    """Reports execution when the unique exec mark reaches the PoC URL."""
    def __init__(self):
        self.calls = []

    def verify(self, url, mark, headers=None, cookies=None):
        self.calls.append((url, mark))
        return VerificationResult(executed=str(mark) in url, engine="fake",
                                  sink="dialog:alert", poc_url=url)


def test_fake_verifier_promotes_probable_to_verified(server):
    fv = FakeVerifier()
    findings = _scanner(fv).scan_url(f"{server}/text?q=seed")
    assert len(findings) == 1
    f = findings[0]
    assert f.confidence is Confidence.VERIFIED
    assert f.confidence.confirmed is True
    assert "alert(" in (f.payload or "")
    assert f.evidence.get("poc_url")
    assert fv.calls, "verifier should have been invoked"


def test_verifier_not_called_when_no_breakout(server):
    fv = FakeVerifier()
    findings = _scanner(fv).scan_url(f"{server}/safe?q=seed")
    assert findings[0].confidence is Confidence.REFLECTED
    assert fv.calls == [], "escaped context must not trigger browser work"


# ---------------- live headless Chromium ----------------

@pytest.fixture(scope="module")
def live_verifier():
    if not BrowserVerifier.is_available():
        pytest.skip("Playwright not installed")
    v = BrowserVerifier(timeout_ms=5000)
    try:
        v.__enter__()
    except Exception as e:  # browser binary missing / launch blocked
        pytest.skip(f"browser launch failed: {e}")
    yield v
    v.__exit__()


@pytest.mark.parametrize("path", ["/text", "/attr", "/js"])
def test_live_execution_is_verified(server, live_verifier, path):
    findings = _scanner(live_verifier).scan_url(f"{server}{path}?q=seed")
    assert len(findings) == 1
    f = findings[0]
    assert f.confidence is Confidence.VERIFIED, f"{path} should execute"
    assert f.evidence.get("sink", "").startswith("dialog")
    assert f.evidence.get("poc_url")


def test_live_escaped_is_not_verified(server, live_verifier):
    findings = _scanner(live_verifier).scan_url(f"{server}/safe?q=seed")
    assert findings[0].confidence is Confidence.REFLECTED
