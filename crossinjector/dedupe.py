"""Target deduplication ("smartness").

A crawl or a URL list usually contains many URLs that are the same test: the
same endpoint with the same parameter *names* and only different values
(``?id=1`` ... ``?id=999``), or the same templated path with a different id in a
segment (``/user/12/edit`` vs ``/user/34/edit``). Testing each one injects the
identical payloads into the identical sink and wastes requests (and, with
``--browser``, real page loads).

The signature folds those together: method + host + path (numeric / long-hex
segments collapsed to a placeholder) + the *set* of parameter names (values
ignored, order ignored). Two URLs with the same signature are one test, so only
the first is kept. This is deliberately conservative - it never merges two
different paths or two different parameter-name sets - so no real injection point
is dropped.
"""
from __future__ import annotations

import re
from urllib.parse import parse_qsl, urlparse

# a path segment that is purely an id: digits, a long hex blob, or a uuid-ish run
_IDISH = re.compile(r"^(?:\d+|[0-9a-fA-F]{8,}|[0-9a-fA-F-]{16,})$")


def _norm_segment(seg: str) -> str:
    return "{id}" if seg and _IDISH.match(seg) else seg


def signature(url: str, method: str = "get") -> str:
    """A value-independent identity for a request target. URLs that are the same
    test collapse to the same string."""
    p = urlparse(url)
    path = "/".join(_norm_segment(s) for s in p.path.split("/"))
    names = ",".join(sorted({k for k, _ in
                             parse_qsl(p.query, keep_blank_values=True)}))
    host = (p.hostname or "").lower()
    port = f":{p.port}" if p.port else ""
    return f"{method.lower()}|{p.scheme}://{host}{port}{path}?{names}"


def dedupe_urls(urls, method: str = "get") -> list[str]:
    """Return `urls` with same-signature duplicates removed, order preserved
    (first occurrence wins)."""
    seen: set[str] = set()
    out: list[str] = []
    for u in urls:
        s = signature(u, method)
        if s in seen:
            continue
        seen.add(s)
        out.append(u)
    return out


def form_signature(action: str, method: str, fields) -> str:
    """Identity for a discovered form: endpoint + method + the set of field
    names. Two forms that submit the same fields to the same endpoint are one."""
    p = urlparse(action)
    host = (p.hostname or "").lower()
    names = ",".join(sorted(set(fields)))
    return f"{method.lower()}|{p.scheme}://{host}{p.path}#{names}"
