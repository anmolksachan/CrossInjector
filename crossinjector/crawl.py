"""Lightweight, scope-bound crawler and form/parameter discovery.

Breadth-first over same-scope links and forms, with a page budget and depth
limit so it never wanders or floods. Discovers GET URLs that carry parameters
(the useful scan surface) and HTML forms (method, action, field names), which
the pipeline turns into GET/POST injection points.
"""
from __future__ import annotations

import re
from collections import deque
from dataclasses import dataclass, field
from html import unescape

from .urlutils import iter_query_params, urljoin

_HREF_RE = re.compile(r"""<a\b[^>]*?\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""",
                      re.IGNORECASE)
_FORM_RE = re.compile(r"<form\b([^>]*)>(.*?)</form>", re.IGNORECASE | re.DOTALL)
_ATTR_RE = re.compile(r"""\b(\w[\w-]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""",
                      re.IGNORECASE)
_INPUT_RE = re.compile(r"<(?:input|textarea|select)\b([^>]*)>", re.IGNORECASE)


def _attr(attrs: str, name: str) -> str | None:
    for m in _ATTR_RE.finditer(attrs):
        if m.group(1).lower() == name.lower():
            return next((g for g in m.groups()[1:] if g is not None), "")
    return None


@dataclass(frozen=True)
class Form:
    action: str
    method: str                       # "get" | "post"
    fields: tuple[str, ...]


def extract_links(html: str, base_url: str) -> list[str]:
    out: list[str] = []
    for m in _HREF_RE.finditer(html):
        href = next((g for g in m.groups() if g is not None), "")
        href = unescape(href).strip()
        if not href or href.startswith(("#", "javascript:", "mailto:", "tel:", "data:")):
            continue
        out.append(urljoin(base_url, href))
    return out


def extract_forms(html: str, base_url: str) -> list[Form]:
    forms: list[Form] = []
    for m in _FORM_RE.finditer(html):
        attrs, body = m.group(1), m.group(2)
        action = unescape(_attr(attrs, "action") or "").strip()
        method = (_attr(attrs, "method") or "get").strip().lower()
        fields: list[str] = []
        for im in _INPUT_RE.finditer(body):
            name = _attr(im.group(1), "name")
            if name and name not in fields:
                fields.append(name)
        forms.append(Form(action=urljoin(base_url, action) if action else base_url,
                          method="post" if method == "post" else "get",
                          fields=tuple(fields)))
    return forms


@dataclass
class CrawlResult:
    get_urls: list[str] = field(default_factory=list)   # URLs carrying query params
    forms: list[Form] = field(default_factory=list)
    visited: list[str] = field(default_factory=list)


@dataclass
class Crawler:
    client: object           # HttpClient
    depth: int = 1
    max_pages: int = 50

    def crawl(self, seeds: list[str]) -> CrawlResult:
        scope = self.client.scope
        result = CrawlResult()
        seen: set[str] = set()
        form_keys: set[tuple] = set()
        queue: deque[tuple[str, int]] = deque((s, 0) for s in seeds)

        while queue and len(result.visited) < self.max_pages:
            url, d = queue.popleft()
            if url in seen or not scope.is_in_scope(url):
                continue
            seen.add(url)
            try:
                resp = self.client.get(url)
            except Exception:
                continue
            result.visited.append(url)

            if iter_query_params(url) and url not in result.get_urls:
                result.get_urls.append(url)

            for form in extract_forms(resp.text, url):
                if form.fields and scope.is_in_scope(form.action):
                    key = (form.action, form.method, form.fields)
                    if key not in form_keys:
                        form_keys.add(key)
                        result.forms.append(form)

            if d < self.depth:
                for link in extract_links(resp.text, url):
                    if link not in seen and scope.is_in_scope(link):
                        queue.append((link, d + 1))
                        if iter_query_params(link) and link not in result.get_urls:
                            result.get_urls.append(link)
        return result
