"""End-to-end pipeline test against a local, intentionally-reflecting WSGI app.

Covers the cases that matter most: a raw reflection (PROBABLE), an HTML-escaped
reflection (must stay REFLECTED, i.e. NOT a false positive), an attribute-context
reflection (PROBABLE, ATTR_DOUBLE), and a non-reflecting endpoint (no finding).
No external network is touched.
"""
import html
import threading
from urllib.parse import parse_qs
from wsgiref.simple_server import WSGIRequestHandler, make_server

import pytest

from crossinjector.contexts import Context
from crossinjector.findings import Confidence
from crossinjector.http_client import HttpClient
from crossinjector.pipeline import Scanner
from crossinjector.scope import Scope


def app(environ, start_response):
    q = parse_qs(environ.get("QUERY_STRING", "")).get("q", [""])[0]
    path = environ.get("PATH_INFO", "/")
    if path == "/text":
        body = f"<html><body><div>{q}</div></body></html>"
    elif path == "/safe":
        body = f"<html><body><div>{html.escape(q)}</div></body></html>"
    elif path == "/attr":
        body = f'<html><body><input value="{q}"></body></html>'
    else:
        body = "<html><body><div>static</div></body></html>"
    start_response("200 OK", [("Content-Type", "text/html; charset=utf-8")])
    return [body.encode("utf-8")]


class _Quiet(WSGIRequestHandler):
    def log_message(self, *a):  # silence test server
        pass


@pytest.fixture(scope="module")
def server():
    srv = make_server("127.0.0.1", 0, app, handler_class=_Quiet)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    host, port = srv.server_address
    yield f"http://127.0.0.1:{port}"
    srv.shutdown()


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
    # the key false-positive case: input comes back, but HTML-encoded
    findings = scanner.scan_url(f"{server}/safe?q=seed")
    assert len(findings) == 1
    f = findings[0]
    assert f.confidence is Confidence.REFLECTED
    assert f.payload is None


def test_attribute_context_probable(server, scanner):
    findings = scanner.scan_url(f"{server}/attr?q=seed")
    assert len(findings) == 1
    f = findings[0]
    assert f.context is Context.ATTR_DOUBLE
    assert f.confidence is Confidence.PROBABLE


def test_non_reflecting_endpoint_has_no_finding(server, scanner):
    assert scanner.scan_url(f"{server}/none?q=seed") == []
