"""HTTP engine.

A thin, safety-first wrapper over requests.Session:
  * scope + scheme validated before every request and on every redirect hop
  * redirects followed manually so each hop is re-checked (no silent scope creep)
  * response body capped at max_bytes (memory safety on large/hostile responses)
  * fixed timeout, configurable headers/proxy/verify
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import requests

from .scope import Scope, ScopeError

DEFAULT_UA = "CrossInjector/2.0 (+https://github.com/anmolksachan/CrossInjector)"


@dataclass
class Response:
    url: str
    status: int
    headers: dict[str, str]
    text: str
    elapsed_ms: float
    truncated: bool = False


@dataclass
class HttpClient:
    scope: Scope
    timeout: float = 10.0
    max_bytes: int = 3_000_000
    max_redirects: int = 5
    user_agent: str = DEFAULT_UA
    headers: dict[str, str] = field(default_factory=dict)
    cookies: dict[str, str] = field(default_factory=dict)
    proxies: dict[str, str] | None = None
    verify_tls: bool = True

    def __post_init__(self) -> None:
        self._session = requests.Session()

    def clone(self) -> "HttpClient":
        """A copy with its own requests.Session (so it can run on another thread).
        Scope and config are shared; only the session is independent."""
        return HttpClient(
            scope=self.scope, timeout=self.timeout, max_bytes=self.max_bytes,
            max_redirects=self.max_redirects, user_agent=self.user_agent,
            headers=dict(self.headers), cookies=dict(self.cookies),
            proxies=self.proxies, verify_tls=self.verify_tls,
        )

    def close(self) -> None:
        self._session.close()

    def _read_capped(self, resp: requests.Response) -> tuple[str, bool]:
        chunks: list[bytes] = []
        total = 0
        for chunk in resp.iter_content(chunk_size=16384):
            if not chunk:
                continue
            chunks.append(chunk)
            total += len(chunk)
            if total >= self.max_bytes:
                return b"".join(chunks).decode(resp.encoding or "utf-8", "replace"), True
        return b"".join(chunks).decode(resp.encoding or "utf-8", "replace"), False

    def request(self, method: str, url: str, *, params=None, data=None,
                json=None, headers=None, cookies=None) -> Response:
        """Issue a request, following redirects manually with scope re-checks."""
        self.scope.validate(url)
        hdrs = {"User-Agent": self.user_agent, **self.headers, **(headers or {})}
        if self.cookies:
            cookies = {**self.cookies, **(cookies or {})}
        current = url
        for _ in range(self.max_redirects + 1):
            resp = self._session.request(
                method, current, params=params, data=data, json=json,
                headers=hdrs, cookies=cookies, timeout=self.timeout,
                allow_redirects=False, stream=True, proxies=self.proxies,
                verify=self.verify_tls,
            )
            if resp.is_redirect or resp.is_permanent_redirect:
                loc = resp.headers.get("Location", "")
                resp.close()
                nxt = requests.compat.urljoin(current, loc)
                self.scope.validate(nxt)  # re-check every hop
                current, params, data, json = nxt, None, None, None
                continue
            text, truncated = self._read_capped(resp)
            return Response(
                url=str(resp.url), status=resp.status_code,
                headers=dict(resp.headers), text=text,
                elapsed_ms=resp.elapsed.total_seconds() * 1000.0, truncated=truncated,
            )
        raise ScopeError(f"too many redirects (>{self.max_redirects}) from {url}")

    def get(self, url: str, **kw) -> Response:
        return self.request("GET", url, **kw)

    def post(self, url: str, **kw) -> Response:
        return self.request("POST", url, **kw)
