"""WAF fingerprinting and report rendering (SARIF/Markdown/HTML)."""
import json

from crossinjector import waf
from crossinjector.contexts import Context
from crossinjector.findings import CharMatrix, Confidence, Finding
from crossinjector.http_client import HttpClient
from crossinjector.report import to_html, to_markdown, to_sarif
from crossinjector.scope import Scope


# ---------------- WAF passive detection ----------------

def test_detect_cloudflare_by_header():
    names = waf.detect_passive(403, {"Server": "cloudflare", "CF-RAY": "abc"}, "")
    assert "Cloudflare" in names


def test_detect_incapsula_by_cookie_and_body():
    names = waf.detect_passive(200, {"Set-Cookie": "incap_ses_123=x"}, "Incapsula blocked")
    assert "Imperva Incapsula" in names


def test_detect_none_on_plain_response():
    assert waf.detect_passive(200, {"Server": "nginx"}, "<html>ok</html>") == []


def test_active_probe_detects_blocking(waf_server):
    client = HttpClient(scope=Scope(hosts={"127.0.0.1"}, block_private=False), timeout=5)
    try:
        result = waf.probe(client, f"{waf_server}/?q=1")
    finally:
        client.close()
    assert result.blocking is True
    assert result.block_status == 403


# ---------------- report rendering ----------------

def _findings():
    m = CharMatrix(status={"<": "literal", ">": "literal"})
    return [
        Finding(url="http://t/a?q=1", parameter="q", vector="get",
                context=Context.HTML_TEXT, confidence=Confidence.VERIFIED,
                payload="<svg onload=alert(1)>", char_matrix=m,
                evidence={"poc_url": "http://t/a?q=%3Csvg%3E"}, note="verified"),
        Finding(url="http://t/b", parameter="X-Forwarded-For", vector="header",
                context=Context.HTML_TEXT, confidence=Confidence.PROBABLE,
                note="probable"),
    ]


def test_sarif_is_valid_and_has_results():
    doc = json.loads(to_sarif(_findings()))
    assert doc["version"] == "2.1.0"
    run = doc["runs"][0]
    assert run["tool"]["driver"]["name"] == "CrossInjector"
    assert len(run["results"]) == 2
    levels = {r["level"] for r in run["results"]}
    assert "error" in levels and "warning" in levels


def test_markdown_lists_findings():
    md = to_markdown(_findings())
    assert "# CrossInjector report" in md
    assert "verified" in md and "<svg onload=alert(1)>" in md


def test_html_is_self_contained():
    doc = to_html(_findings())
    assert doc.startswith("<!DOCTYPE html>")
    assert "CrossInjector report" in doc
    # payload must be HTML-escaped, not live markup
    assert "&lt;svg onload=alert(1)&gt;" in doc
    assert "<svg onload=alert(1)>" not in doc


def test_empty_reports_do_not_crash():
    assert "No findings" in to_markdown([])
    assert "No findings" in to_html([])
    assert json.loads(to_sarif([]))["runs"][0]["results"] == []
