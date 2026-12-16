"""Parameter discovery ("param mining").

Many targets are vulnerable through a parameter that is not present in the URL
you were handed - a classic example is a page that reads ``?query=`` but is
linked without it. Without discovery the scanner has nothing to inject into and
reports a misleading "no findings".

Strategy (cheap first): place a *distinct* canary in every candidate name inside
a single request, then see which canaries come back. One request reveals every
reflecting name at once, instead of one request per name. The same batched probe
is run against the rendered DOM when a browser is attached, so parameters that
only surface after client-side JavaScript (SPAs, framework templating) are found
too - which is exactly the level1/frame class of target.

The wordlist is intentionally small and XSS-relevant (names applications tend to
echo), not a mega-list: discovery should be a quick widening of surface, not a
brute-force phase. Pass --mine-wordlist to supply your own.
"""
from __future__ import annotations

import re
from urllib.parse import urlencode, urljoin

from .http_client import HttpClient
from .markers import make_marker
from .urlutils import iter_query_params

# param names referenced by client-side JS: URLSearchParams.get('x'),
# getParameterByName('x'), params['x'], query.x, $_GET-style, etc.
_JS_PARAM_RE = re.compile(
    r"""(?:
        \.\s*get\s*\(\s*['"]([\w.-]+)['"]   # URLSearchParams(...).get('x'), params.get('x')
      | (?:params|query|args|qs)\s*\[\s*['"]([\w.-]+)['"]   # params['x']
      | getParameterByName\s*\(\s*['"]([\w.-]+)['"]
      | [?&]([\w.-]+)=                      # literal query strings in the source
    )""",
    re.X,
)

# Curated names that applications commonly reflect into a response or the DOM.
COMMON_PARAMS: tuple[str, ...] = (
    "q", "query", "search", "s", "keyword", "keywords", "term", "text",
    "name", "username", "user", "id", "page", "p", "ref", "referer", "referrer",
    "url", "uri", "link", "redirect", "redir", "return", "returnurl", "next",
    "goto", "dest", "destination", "continue", "callback", "jsonp", "cb",
    "lang", "language", "locale", "title", "subject", "message", "msg", "comment",
    "body", "content", "description", "desc", "value", "val", "data", "input",
    "email", "from", "to", "file", "filename", "path", "dir", "category", "cat",
    "type", "tag", "label", "filter", "sort", "order", "view", "mode", "action",
    "error", "err", "status", "code", "debug", "test", "html", "xml", "format",
)


def _batched_urls(url: str, names: list[str], marks: dict[str, str],
                  batch: int = 25) -> list[str]:
    sep = "&" if "?" in url else "?"
    out: list[str] = []
    for i in range(0, len(names), batch):
        chunk = names[i:i + batch]
        qs = urlencode({n: marks[n] for n in chunk})
        out.append(url + sep + qs)
    return out


def names_from_js(text: str, limit: int = 40) -> list[str]:
    """Extract candidate parameter names referenced by client-side JavaScript."""
    found: list[str] = []
    for m in _JS_PARAM_RE.finditer(text or ""):
        name = next((g for g in m.groups() if g), None)
        if name and name not in found and 1 < len(name) <= 40:
            found.append(name)
            if len(found) >= limit:
                break
    return found


def discover_from_source(client: HttpClient, url: str,
                         max_scripts: int = 8) -> list[str]:
    """Mine parameter names from the page HTML and its same-scope scripts - names
    the application's own code reads, which a generic wordlist would miss."""
    try:
        resp = client.get(url)
    except Exception:
        return []
    names = names_from_js(resp.text)
    fetched = 0
    for m in re.finditer(r'<script[^>]+src=["\']([^"\']+)["\']', resp.text, re.I):
        if fetched >= max_scripts:
            break
        src = urljoin(url, m.group(1))
        if not client.scope.is_in_scope(src):
            continue
        try:
            js = client.get(src).text
        except Exception:
            continue
        fetched += 1
        for n in names_from_js(js):
            if n not in names:
                names.append(n)
    return names


def discover(client: HttpClient, url: str,
             names: tuple[str, ...] | list[str] = COMMON_PARAMS,
             render=None, max_batch: int = 25) -> list[str]:
    """Return the subset of candidate parameter names that are reflected at
    ``url`` - in the HTTP response, or (when ``render`` is given) in the rendered
    DOM. Existing parameters already on the URL are skipped.

    ``render`` is an optional ``render_dom(url) -> str`` callable (a
    BrowserVerifier bound method); when supplied, names that only appear after
    client-side scripts run are discovered as well.
    """
    existing = set(iter_query_params(url))
    candidates = [n for n in dict.fromkeys(names) if n not in existing]
    if not candidates:
        return []

    marks = {n: make_marker("mine") for n in candidates}
    found: list[str] = []
    seen: set[str] = set()
    for probe_url in _batched_urls(url, candidates, marks, batch=max_batch):
        bodies: list[str] = []
        try:
            bodies.append(client.get(probe_url).text or "")
        except Exception:
            pass
        if render is not None:
            try:
                dom = render(probe_url)
                if dom:
                    bodies.append(dom)
            except Exception:
                pass
        for name in candidates:
            if name in seen:
                continue
            mark = marks[name]
            if any(mark in b for b in bodies):
                found.append(name)
                seen.add(name)
    return found
