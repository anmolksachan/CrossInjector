"""End-to-end pipeline test (no browser) against the shared local server.

Covers the cases that matter most: a raw reflection (PROBABLE), an HTML-escaped
reflection (must stay REFLECTED - not a false positive), an attribute-context
reflection (PROBABLE), and a non-reflecting endpoint (no finding).
"""
import pytest

from crossinjector.contexts import Context
from crossinjector.findings import Confidence
from crossinjector.http_client import HttpClient
from crossinjector.pipeline import Scanner
from crossinjector.scope import Scope


@pytest.fixture
def scanner():
    scope = Scope(hosts={"127.0.0.1"}, block_private=False)
    return Scanner(client=HttpClient(scope=scope, timeout=5))


def test_raw_html_reflection_is_probable(server, scanner):
    findings = scanner.scan_url(f"{server}/text?q=seed")
    assert len(findings) == 1
    f = findings[0]
    assert f.context is Context.HTML_TEXT
    assert f.confidence is Confidence.PROBABLE
    assert f.payload and "alert(" in f.payload


def test_escaped_reflection_is_only_reflected(server, scanner):
    findings = scanner.scan_url(f"{server}/safe?q=seed")
    assert len(findings) == 1
    assert findings[0].confidence is Confidence.REFLECTED
    assert findings[0].payload is None


def test_attribute_context_probable(server, scanner):
    findings = scanner.scan_url(f"{server}/attr?q=seed")
    assert len(findings) == 1
    assert findings[0].context is Context.ATTR_DOUBLE
    assert findings[0].confidence is Confidence.PROBABLE


def test_non_reflecting_endpoint_has_no_finding(server, scanner):
    assert scanner.scan_url(f"{server}/none?q=seed") == []
