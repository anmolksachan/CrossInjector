"""Request importers (raw / HAR / OpenAPI) + JSON-body injection end to end."""
import json

import pytest

from crossinjector import importers
from crossinjector.findings import Confidence
from crossinjector.http_client import HttpClient
from crossinjector.pipeline import Scanner
from crossinjector.points import json_leaf_paths, set_json_path
from crossinjector.scope import Scope

RAW = ("POST /api/x?a=1 HTTP/1.1\r\n"
       "Host: ex.com\r\n"
       "Content-Type: application/json\r\n"
       "Cookie: s=1; t=2\r\n"
       "\r\n"
       '{"q":"hi","deep":{"k":"v"}}')


def test_parse_raw_request():
    s = importers.parse_raw_request(RAW)
    assert s.method == "POST"
    assert s.url == "https://ex.com/api/x?a=1"
    assert s.cookies == {"s": "1", "t": "2"}
    assert s.is_json and not s.is_form
    assert s.content_type == "application/json"


def test_parse_raw_relative_needs_host():
    with pytest.raises(ValueError):
        importers.parse_raw_request("GET /x HTTP/1.1\r\n\r\n")


def test_parse_har():
    har = {"log": {"entries": [
        {"request": {"method": "GET", "url": "https://h/a?x=1",
                     "headers": [{"name": "Cookie", "value": "k=v"}],
                     "cookies": [{"name": "k", "value": "v"}]}},
        {"request": {"method": "POST", "url": "https://h/b",
                     "headers": [{"name": "Content-Type",
                                  "value": "application/json"}],
                     "postData": {"mimeType": "application/json",
                                  "text": '{"q":"1"}'}}},
    ]}}
    specs = importers.parse_har(json.dumps(har))
    assert len(specs) == 2
    assert specs[0].method == "GET" and specs[0].url == "https://h/a?x=1"
    assert specs[1].is_json


def test_parse_openapi():
    spec = {"openapi": "3.0.0", "servers": [{"url": "https://api.x"}],
            "paths": {"/search": {"get": {"parameters": [
                {"name": "q", "in": "query"}, {"name": "lang", "in": "query"}]}}}}
    specs = importers.parse_openapi(json.dumps(spec))
    assert specs[0].method == "GET"
    assert "q=1" in specs[0].url and "lang=1" in specs[0].url


def test_load_detects_kind(tmp_path):
    f = tmp_path / "r.txt"
    f.write_text(RAW)
    assert importers.load(str(f))[0].method == "POST"
    h = tmp_path / "x.har"
    h.write_text(json.dumps({"log": {"entries": []}}))
    assert importers.load(str(h)) == []


def test_json_leaf_paths_skips_bools():
    body = {"a": "x", "b": True, "n": 3, "list": ["y"]}
    paths = list(json_leaf_paths(body))
    assert ("a",) in paths and ("n",) in paths and ("list", 0) in paths
    assert ("b",) not in paths            # booleans are not injectable text


# ---------------- JSON injection end to end ----------------

def test_json_leaf_injection_detects_reflection(server):
    client = HttpClient(scope=Scope(hosts={"127.0.0.1"}, block_private=False),
                        timeout=5)
    body = {"q": "seed", "nested": {"k": "seed"}}
    sc = Scanner(client=client, scan_get=False, scan_json=True, json_body=body)
    findings = sc.scan_url(f"{server}/jsonecho")
    # both leaves reflect raw into HTML text -> PROBABLE, JSON vector
    assert findings, "expected JSON-leaf reflections"
    assert all(f.vector == "json" for f in findings)
    assert any(f.confidence is Confidence.PROBABLE for f in findings)
    names = {f.parameter for f in findings}
    assert "q" in names and "nested.k" in names
