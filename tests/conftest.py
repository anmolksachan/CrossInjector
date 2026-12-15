"""Shared local test server: an intentionally-reflecting WSGI app.

Endpoints:
  /text  - raw reflection in HTML text   (executes <svg onload=...>)
  /safe  - HTML-escaped reflection        (never executes)
  /attr  - raw reflection in an attribute (executes after breakout)
  /js    - raw reflection in a JS string  (executes after breakout)
  /none  - no reflection
"""
import html
import threading
from urllib.parse import parse_qs
from wsgiref.simple_server import WSGIRequestHandler, make_server

import pytest


def app(environ, start_response):
    q = parse_qs(environ.get("QUERY_STRING", "")).get("q", [""])[0]
    path = environ.get("PATH_INFO", "/")
    if path == "/text":
        body = f"<html><body><div>{q}</div></body></html>"
    elif path == "/safe":
        body = f"<html><body><div>{html.escape(q)}</div></body></html>"
    elif path == "/attr":
        body = f'<html><body><input value="{q}"></body></html>'
    elif path == "/js":
        body = f'<html><body><script>var u="{q}";</script></body></html>'
    elif path == "/dom_sink":
        # classic DOM XSS: fragment flows into innerHTML
        body = ("<html><body><div id=o></div><script>"
                "var h=decodeURIComponent(location.hash.slice(1));"
                "document.getElementById('o').innerHTML=h;"
                "</script></body></html>")
    elif path == "/dom_safe":
        # source into a safe sink (textContent) - must NOT be flagged
        body = ("<html><body><div id=o></div><script>"
                "document.getElementById('o').textContent=location.hash;"
                "</script></body></html>")
    else:
        body = "<html><body><div>static</div></body></html>"
    start_response("200 OK", [("Content-Type", "text/html; charset=utf-8")])
    return [body.encode("utf-8")]


class _Quiet(WSGIRequestHandler):
    def log_message(self, *a):  # silence test server
        pass


@pytest.fixture(scope="session")
def server():
    srv = make_server("127.0.0.1", 0, app, handler_class=_Quiet)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    _, port = srv.server_address
    yield f"http://127.0.0.1:{port}"
    srv.shutdown()
