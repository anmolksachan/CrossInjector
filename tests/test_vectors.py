"""Additional injection vectors: header, cookie, path, POST.

Each reuses the same reflection -> context -> matrix -> verify flow as GET, so
these tests focus on the plumbing: the right request shape per vector, PROBABLE
on raw reflection, VERIFIED when a browser can replay it (header/cookie/path),
and POST correctly capped at PROBABLE (navigation can't replay a POST body).
"""
import pytest

from crossinjector.browser import BrowserVerifier, VerificationResult
from crossinjector.findings import Confidence
from crossinjector.http_client import HttpClient
from crossinjector.pipeline import Scanner
from crossinjector.scope import Scope


def _client():
    return HttpClient(scope=Scope(hosts={"127.0.0.1"}, block_private=False), timeout=5)


class FakeVerifier:
    def __init__(self):
        self.calls = []

    def verify(self, url, mark, headers=None, cookies=None):
        self.calls.append((url, headers, cookies))
        pool = [url] + list((headers or {}).values()) + list((cookies or {}).values())
        return VerificationResult(executed=any(str(mark) in v for v in pool),
                                  engine="fake", sink="dialog:alert", poc_url=url)


# ---------------- reflection / PROBABLE (no browser) ----------------

def test_header_vector_probable(server):
    sc = Scanner(client=_client(), scan_get=False, scan_headers=True,
                 header_names=("X-Forwarded-For",))
    findings = sc.scan_url(f"{server}/header")
    assert len(findings) == 1
    assert findings[0].vector == "header"
    assert findings[0].confidence is Confidence.PROBABLE


def test_cookie_vector_probable(server):
    sc = Scanner(client=_client(), scan_get=False, scan_cookies=True)
    findings = sc.scan_url(f"{server}/cookie")
    assert len(findings) == 1 and findings[0].vector == "cookie"
    assert findings[0].confidence is Confidence.PROBABLE


def test_path_vector_probable(server):
    sc = Scanner(client=_client(), scan_get=False, scan_path=True)
    findings = sc.scan_url(f"{server}/path")
    assert len(findings) == 1 and findings[0].vector == "path"
    assert findings[0].confidence is Confidence.PROBABLE


def test_post_vector_probable_but_not_verified(server):
    fv = FakeVerifier()
    sc = Scanner(client=_client(), scan_get=False, scan_post=True,
                 post_params=("q",), verifier=fv)
    findings = sc.scan_url(f"{server}/postecho")
    assert len(findings) == 1 and findings[0].vector == "post"
    assert findings[0].confidence is Confidence.PROBABLE
    assert fv.calls == [], "POST is not browser-verifiable"


# ---------------- fake-verifier promotion (header/cookie) ----------------

def test_header_fake_verify_promotes(server):
    fv = FakeVerifier()
    sc = Scanner(client=_client(), scan_get=False, scan_headers=True,
                 header_names=("X-Forwarded-For",), verifier=fv)
    findings = sc.scan_url(f"{server}/header")
    assert findings[0].confidence is Confidence.VERIFIED
    assert findings[0].evidence.get("poc_headers")
    assert fv.calls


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


def test_live_header_verified(server, live_verifier):
    sc = Scanner(client=_client(), scan_get=False, scan_headers=True,
                 header_names=("X-Forwarded-For",), verifier=live_verifier)
    findings = sc.scan_url(f"{server}/header")
    assert findings[0].confidence is Confidence.VERIFIED


def test_live_cookie_verified(server, live_verifier):
    sc = Scanner(client=_client(), scan_get=False, scan_cookies=True,
                 verifier=live_verifier)
    findings = sc.scan_url(f"{server}/cookie")
    assert findings[0].confidence is Confidence.VERIFIED


def test_live_path_verified(server, live_verifier):
    sc = Scanner(client=_client(), scan_get=False, scan_path=True,
                 verifier=live_verifier)
    findings = sc.scan_url(f"{server}/path")
    assert findings[0].confidence is Confidence.VERIFIED
