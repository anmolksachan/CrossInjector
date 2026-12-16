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
from urllib.parse import parse_qs, unquote
from wsgiref.simple_server import WSGIRequestHandler, make_server

import pytest


def _flatten_json(obj):
    if isinstance(obj, dict):
        for v in obj.values():
            yield from _flatten_json(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from _flatten_json(v)
    else:
        yield obj


def _post_body(environ):
    try:
        size = int(environ.get("CONTENT_LENGTH") or 0)
    except ValueError:
        size = 0
    raw = environ["wsgi.input"].read(size).decode("utf-8", "replace") if size else ""
    return parse_qs(raw)


def app(environ, start_response):
    q = parse_qs(environ.get("QUERY_STRING", "")).get("q", [""])[0]
    path = environ.get("PATH_INFO", "/")
    if path == "/text":
        body = f"<html><body><div>{q}</div></body></html>"
    elif path == "/header":
        xff = environ.get("HTTP_X_FORWARDED_FOR", "")
        body = f"<html><body><div>{xff}</div></body></html>"
    elif path == "/cookie":
        # lenient raw-header parse (mirrors frameworks that don't RFC-validate),
        # so chars that survive cookie transport up to ';' are reflected
        raw = environ.get("HTTP_COOKIE", "")
        val = ""
        for part in raw.split(";"):
            part = part.strip()
            if part.startswith("xss="):
                val = part[4:]
                break
        body = f"<html><body><div>{val}</div></body></html>"
    elif path.startswith("/path/"):
        body = f"<html><body><div>{unquote(path[len('/path/'):])}</div></body></html>"
    elif path == "/postecho":
        v = _post_body(environ).get("q", [""])[0]
        body = f"<html><body><div>{v}</div></body></html>"
    elif path == "/jsonecho":
        # reflect a JSON body's values back into HTML (raw), so JSON-leaf
        # injection can be exercised end to end
        try:
            size = int(environ.get("CONTENT_LENGTH") or 0)
        except ValueError:
            size = 0
        raw = environ["wsgi.input"].read(size).decode("utf-8", "replace") if size else ""
        import json as _j
        try:
            data = _j.loads(raw)
            flat = " ".join(str(x) for x in _flatten_json(data))
        except Exception:
            flat = ""
        body = f"<html><body><div>{flat}</div></body></html>"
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
    elif path == "/spa_stored":
        # client-side STORED XSS: a form handler writes to localStorage and the
        # page re-renders stored posts via innerHTML (the XSS-game level2 shape).
        body = (
            "<html><body>"
            "<form id=f><textarea name=msg></textarea>"
            "<button type=submit>Post</button></form>"
            "<div id=out></div>"
            "<script>"
            "function render(){var p=JSON.parse(localStorage.getItem('posts')||'[]');"
            "document.getElementById('out').innerHTML="
            "p.map(function(x){return '<div>'+x+'</div>';}).join('');}"
            "document.getElementById('f').addEventListener('submit',function(e){"
            "e.preventDefault();"
            "var p=JSON.parse(localStorage.getItem('posts')||'[]');"
            "p.push(document.querySelector('[name=msg]').value);"
            "localStorage.setItem('posts',JSON.stringify(p));render();});"
            "render();"
            "</script></body></html>")
    elif path == "/spa":
        # a client-rendered shell: the ?q= value is NOT in the HTTP body (a real
        # SPA would inject it via JS). The rendered-DOM pass is what catches it.
        body = ('<html><body><div id="root"></div>'
                '<script src="/static/app.js"></script></body></html>')
    else:
        body = "<html><body><div>static</div></body></html>"
    start_response("200 OK", [("Content-Type", "text/html; charset=utf-8")])
    return [body.encode("utf-8")]


class _Quiet(WSGIRequestHandler):
    def log_message(self, *a):  # silence test server
        pass


def crawl_app(environ, start_response):
    path = environ.get("PATH_INFO", "/")
    if path == "/":
        body = ('<html><body>'
                '<a href="/search?q=1">search</a>'
                '<a href="/page2">more</a>'
                '<a href="http://evil.example/x">offsite</a>'
                '<form action="/comment" method="post">'
                '<input name="comment"><input name="author"></form>'
                '</body></html>')
    elif path == "/page2":
        body = '<html><body><a href="/deep?id=9">deep</a></body></html>'
    else:
        body = "<html><body>ok</body></html>"
    start_response("200 OK", [("Content-Type", "text/html; charset=utf-8")])
    return [body.encode("utf-8")]


@pytest.fixture(scope="session")
def server():
    srv = make_server("127.0.0.1", 0, app, handler_class=_Quiet)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    _, port = srv.server_address
    yield f"http://127.0.0.1:{port}"
    srv.shutdown()


@pytest.fixture(scope="session")
def spa_server(server):
    """Same app as `server`; use its /spa route for client-rendered-shell tests."""
    return server


_STORE = {"comment": ""}


def stored_app(environ, start_response):
    path = environ.get("PATH_INFO", "/")
    if path == "/save":
        _STORE["comment"] = _post_body(environ).get("comment", [""])[0]
        body = "saved"
    elif path == "/show":
        body = f"<html><body><div>{_STORE['comment']}</div></body></html>"
    else:
        body = "<html><body>ok</body></html>"
    start_response("200 OK", [("Content-Type", "text/html; charset=utf-8")])
    return [body.encode("utf-8")]


@pytest.fixture
def stored_server():
    srv = make_server("127.0.0.1", 0, stored_app, handler_class=_Quiet)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    _STORE["comment"] = ""
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


@pytest.fixture(scope="session")
def crawl_server():
    srv = make_server("127.0.0.1", 0, crawl_app, handler_class=_Quiet)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    _, port = srv.server_address
    yield f"http://127.0.0.1:{port}"
    srv.shutdown()


def waf_app(environ, start_response):
    q = parse_qs(environ.get("QUERY_STRING", "")).get("q", [""])[0]
    blocked = "<" in q or "script" in q.lower()
    status = "403 Forbidden" if blocked else "200 OK"
    body = "blocked by filter" if blocked else f"<html><body>{q}</body></html>"
    start_response(status, [("Content-Type", "text/html")])
    return [body.encode("utf-8")]


@pytest.fixture(scope="session")
def waf_server():
    srv = make_server("127.0.0.1", 0, waf_app, handler_class=_Quiet)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    _, port = srv.server_address
    yield f"http://127.0.0.1:{port}"
    srv.shutdown()
