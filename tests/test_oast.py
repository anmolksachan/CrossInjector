"""Out-of-band (blind XSS) detection via a local collector."""
import requests
import pytest

from crossinjector.browser import BrowserVerifier
from crossinjector.oast import LocalCollector, OastProvider, OastScanner, new_interaction_id
from crossinjector.urlutils import set_query_param


def test_payloads_reference_operator_callback():
    p = OastProvider(callback_base="http://cb.example/")
    pls = p.payloads("oobABC")
    assert pls and all("http://cb.example/oobABC" in x for x in pls)
    # no default/hardcoded callback leaked in
    assert all("cb.example" in x for x in pls)


def test_interaction_ids_unique():
    assert new_interaction_id() != new_interaction_id()


def test_local_collector_records_and_checks():
    c = LocalCollector()
    try:
        iid = new_interaction_id()
        assert c.check(iid) is False
        requests.get(f"{c.callback_base}/{iid}", timeout=3)
        assert c.wait(iid, timeout=3) is True
    finally:
        c.close()


# ---------------- live headless Chromium ----------------

@pytest.fixture(scope="module")
def live_verifier():
    if not BrowserVerifier.is_available():
        pytest.skip("Playwright not installed")
    v = BrowserVerifier(timeout_ms=6000)
    try:
        v.__enter__()
    except Exception as e:
        pytest.skip(f"browser launch failed: {e}")
    yield v
    v.__exit__()


def test_live_oast_beacon_fires(server, live_verifier):
    c = LocalCollector()
    try:
        scanner = OastScanner(verifier=live_verifier, provider=c, timeout=6)
        iid = scanner.probe(lambda payload: set_query_param(f"{server}/text?q=1", "q", payload))
        assert iid is not None, "expected an out-of-band callback"
        assert c.check(iid)
    finally:
        c.close()
