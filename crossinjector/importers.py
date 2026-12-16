"""Request importers: raw HTTP request, HAR, and a light OpenAPI reader.

Bug-bounty work starts from captured traffic, not hand-typed URLs: a request
saved from Burp/Caido, a HAR exported from the browser, or an API spec. These
parsers turn that into `RequestSpec`s the scanner can drive, carrying the method,
URL, headers, cookies and body (form or JSON) so authenticated and POST/JSON
endpoints are testable, not just bare GET URLs.

All three take untrusted files: they only parse (no code is executed, no schema
is dereferenced over the network) and never follow external references.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, urljoin, urlparse


@dataclass
class RequestSpec:
    method: str
    url: str
    headers: dict[str, str] = field(default_factory=dict)
    cookies: dict[str, str] = field(default_factory=dict)
    body: str | None = None
    content_type: str | None = None

    @property
    def is_json(self) -> bool:
        ct = (self.content_type or "").lower()
        if "json" in ct:
            return True
        if self.body and not ct:  # sniff: looks like a JSON document
            s = self.body.lstrip()
            return s[:1] in ("{", "[")
        return False

    @property
    def is_form(self) -> bool:
        ct = (self.content_type or "").lower()
        return "x-www-form-urlencoded" in ct or (
            self.body is not None and not self.is_json and "=" in self.body)

    def form_fields(self) -> list[str]:
        if not self.body:
            return []
        return [k for k, _ in parse_qsl(self.body, keep_blank_values=True)]


def _split_header_line(line: str) -> tuple[str, str] | None:
    if ":" not in line:
        return None
    k, v = line.split(":", 1)
    return k.strip(), v.strip()


def parse_raw_request(text: str, default_scheme: str = "https") -> RequestSpec:
    """Parse a Burp/Caido-style raw HTTP request into a RequestSpec.

    The request line may carry an absolute URL or a path (then the Host header
    supplies the authority). The scheme defaults to https unless the request line
    gives one.
    """
    # normalise line endings and split headers from body on the blank line
    norm = text.replace("\r\n", "\n").replace("\r", "\n")
    head, _, body = norm.partition("\n\n")
    lines = [ln for ln in head.split("\n") if ln.strip()]
    if not lines:
        raise ValueError("empty request")

    parts = lines[0].split()
    if len(parts) < 2:
        raise ValueError(f"malformed request line: {lines[0]!r}")
    method, target = parts[0].upper(), parts[1]

    headers: dict[str, str] = {}
    cookies: dict[str, str] = {}
    for ln in lines[1:]:
        kv = _split_header_line(ln)
        if not kv:
            continue
        k, v = kv
        if k.lower() == "cookie":
            for c in v.split(";"):
                if "=" in c:
                    ck, cv = c.split("=", 1)
                    cookies[ck.strip()] = cv.strip()
        else:
            headers[k] = v

    if target.startswith("http://") or target.startswith("https://"):
        url = target
    else:
        host = next((v for k, v in headers.items() if k.lower() == "host"), None)
        if not host:
            raise ValueError("relative request target but no Host header")
        url = f"{default_scheme}://{host}{target}"

    ct = next((v for k, v in headers.items() if k.lower() == "content-type"), None)
    body_val = body if body.strip() else None
    return RequestSpec(method=method, url=url, headers=headers, cookies=cookies,
                       body=body_val, content_type=ct)


def parse_har(text: str) -> list[RequestSpec]:
    """Parse a HAR export into one RequestSpec per recorded request."""
    data = json.loads(text)
    entries = (data.get("log") or {}).get("entries") or []
    specs: list[RequestSpec] = []
    for e in entries:
        req = e.get("request") or {}
        url = req.get("url")
        if not url:
            continue
        headers = {h["name"]: h.get("value", "") for h in req.get("headers", [])
                   if h.get("name") and not h["name"].startswith(":")}
        cookies = {c["name"]: c.get("value", "") for c in req.get("cookies", [])
                   if c.get("name")}
        post = req.get("postData") or {}
        body = post.get("text")
        ct = post.get("mimeType") or next(
            (v for k, v in headers.items() if k.lower() == "content-type"), None)
        specs.append(RequestSpec(
            method=(req.get("method") or "GET").upper(), url=url, headers=headers,
            cookies=cookies, body=body or None, content_type=ct))
    return specs


def parse_openapi(text: str) -> list[RequestSpec]:
    """Light OpenAPI/Swagger reader: emit one GET-ish RequestSpec per path that
    has query parameters, filling a placeholder value. Deliberately shallow - it
    surfaces injectable query params without resolving $ref graphs or servers.
    """
    data = json.loads(text)
    servers = data.get("servers") or []
    base = ""
    if servers and isinstance(servers, list):
        base = (servers[0] or {}).get("url", "") or ""
    specs: list[RequestSpec] = []
    for path, item in (data.get("paths") or {}).items():
        if not isinstance(item, dict):
            continue
        for method, op in item.items():
            if method.lower() not in ("get", "post", "put", "delete", "patch"):
                continue
            params = (op or {}).get("parameters", []) if isinstance(op, dict) else []
            qnames = [p.get("name") for p in params
                      if isinstance(p, dict) and p.get("in") == "query" and p.get("name")]
            url = urljoin(base + "/", path.lstrip("/")) if base else path
            if qnames:
                sep = "&" if "?" in url else "?"
                url = url + sep + "&".join(f"{n}=1" for n in qnames)
            specs.append(RequestSpec(method=method.upper(), url=url))
    return specs


def load(path: str) -> list[RequestSpec]:
    """Detect the file kind by content and return its RequestSpecs. A HAR or an
    OpenAPI doc is JSON; anything else is treated as a raw HTTP request."""
    with open(path, encoding="utf-8", errors="replace") as fh:
        text = fh.read()
    stripped = text.lstrip()
    if stripped[:1] in ("{", "["):
        try:
            data = json.loads(text)
        except ValueError:
            data = None
        if isinstance(data, dict):
            if "log" in data and isinstance(data["log"], dict):
                return parse_har(text)
            if "paths" in data or "openapi" in data or "swagger" in data:
                return parse_openapi(text)
    return [parse_raw_request(text)]
