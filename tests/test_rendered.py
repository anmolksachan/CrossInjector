"""Client-side (rendered-DOM) detection: param mining + the rendered fallback.

These cover the failure class the HTTP-only engine is blind to - reflections
that only exist after JavaScript runs, and parameters that aren't in the URL.
No real browser is needed: a fake renderer stands in for Playwright so the logic
is tested deterministically. A live-browser version lives in test_browser.py.
"""
from crossinjector import parammine, ui
from crossinjector.browser import VerificationResult
from crossinjector.contexts import Context
from crossinjector.findings import Confidence
from crossinjector.http_client import HttpClient
from crossinjector.pipeline import Scanner
from crossinjector.scope import Scope
from crossinjector.urlutils import set_query_param


# ---------------- set_query_param append (mining depends on it) ----------------

def test_set_query_param_appends_when_absent():
    assert set_query_param("https://x/p", "query", "1") == "https://x/p?query=1"


def test_set_query_param_replaces_when_present():
    assert set_query_param("https://x/p?query=0&a=9", "query", "1") == \
        "https://x/p?query=1&a=9"


def test_spinner_silent_without_tty(capsys):
    # under capture isatty() is False -> no animation thread, no stray output
    sp = ui.Spinner()
    assert sp.enabled is False
    sp.start("working"); ui.spin_set("x"); sp.stop()
    assert capsys.readouterr().err == ""


def _client(server_host="127.0.0.1"):
    return HttpClient(scope=Scope(hosts={server_host}, block_private=False), timeout=5)


# ---------------- param mining ----------------

def test_discover_finds_reflecting_param(server):
    # the local server reflects ?q= ; mining should surface 'q' from the wordlist
    names = parammine.discover(_client(), f"{server}/text")
    assert "q" in names


def test_discover_skips_existing_and_nonreflecting(server):
    # /none never reflects -> nothing discovered
    assert parammine.discover(_client(), f"{server}/none") == []


# ---------------- rendered fallback in the pipeline ----------------

class SpaRenderer:
    """Mimics a client-rendered page: the HTTP body is an empty shell, but the
    'rendered DOM' contains whatever value is in the ?q= parameter, raw."""
    def __init__(self):
        self.render_calls = 0
        self.verify_calls = 0

    def render_dom(self, url, headers=None, cookies=None):
        self.render_calls += 1
        from urllib.parse import parse_qs, urlparse
        q = parse_qs(urlparse(url).query).get("q", [""])[0]
        return f"<html><body><div>{q}</div></body></html>"

    def verify(self, url, mark, headers=None, cookies=None):
        self.verify_calls += 1
        return VerificationResult(executed=str(mark) in url, engine="fake",
                                  sink="dialog:alert", poc_url=url)


def test_rendered_fallback_detects_client_side_reflection(spa_server):
    # spa_server returns a shell with NO reflection in the HTTP body
    r = SpaRenderer()
    sc = Scanner(client=_client(), verifier=r)
    findings = sc.scan_url(f"{spa_server}/spa?q=seed")
    assert len(findings) == 1
    f = findings[0]
    assert f.evidence["source"] == "dom-rendered"
    assert f.context is Context.HTML_TEXT
    # breakout chars survive in the rendered DOM -> PROBABLE, then verified
    assert f.confidence is Confidence.VERIFIED
    assert r.render_calls >= 1 and r.verify_calls >= 1


def test_http_reflection_skips_rendering(server):
    # when the HTTP body already reflects, the rendered path must NOT run
    r = SpaRenderer()
    sc = Scanner(client=_client(), verifier=r)
    findings = sc.scan_url(f"{server}/text?q=seed")
    assert findings[0].evidence["source"] == "http"
    assert r.render_calls == 0


def test_no_param_no_rendered_finding(spa_server):
    # nothing to inject into -> no points -> no rendered attempt
    r = SpaRenderer()
    sc = Scanner(client=_client(), verifier=r)
    assert sc.scan_url(f"{spa_server}/spa") == []
