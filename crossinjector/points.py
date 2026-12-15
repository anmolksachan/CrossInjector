"""Injection points.

An injection point is one place a value can be placed in a request (a query
parameter, a header, a cookie, a path segment, a POST field). Each knows how to
(a) issue a request carrying a given value and (b) produce a browser proof-of-
concept, so the pipeline runs the identical reflection -> context -> matrix ->
verify flow against every vector.
"""
from __future__ import annotations

from dataclasses import dataclass

from .http_client import HttpClient, Response
from .urlutils import append_path_segment, origin, set_query_param

# headers that applications commonly reflect
DEFAULT_HEADERS = ("User-Agent", "Referer", "X-Forwarded-For", "X-Forwarded-Host")


@dataclass
class Poc:
    url: str
    headers: dict | None = None
    cookies: dict | None = None


@dataclass
class InjectionPoint:
    base_url: str
    name: str
    vector: str = "base"
    verifiable: bool = True   # can a browser reproduce it by navigation?

    def request(self, client: HttpClient, value: str) -> Response:
        raise NotImplementedError

    def poc(self, value: str) -> Poc | None:
        raise NotImplementedError


class GetParam(InjectionPoint):
    def __init__(self, base_url, name):
        super().__init__(base_url, name, vector="get")

    def request(self, client, value):
        return client.get(set_query_param(self.base_url, self.name, value))

    def poc(self, value):
        return Poc(url=set_query_param(self.base_url, self.name, value))


class HeaderPoint(InjectionPoint):
    def __init__(self, base_url, name):
        super().__init__(base_url, name, vector="header")

    def request(self, client, value):
        return client.get(self.base_url, headers={self.name: value})

    def poc(self, value):
        return Poc(url=self.base_url, headers={self.name: value})


class CookiePoint(InjectionPoint):
    def __init__(self, base_url, name):
        super().__init__(base_url, name, vector="cookie")

    def request(self, client, value):
        return client.get(self.base_url, cookies={self.name: value})

    def poc(self, value):
        return Poc(url=self.base_url, cookies={self.name: value})


class PathPoint(InjectionPoint):
    def __init__(self, base_url):
        super().__init__(base_url, "path", vector="path")

    def request(self, client, value):
        return client.get(append_path_segment(self.base_url, value))

    def poc(self, value):
        return Poc(url=append_path_segment(self.base_url, value))


class PostParam(InjectionPoint):
    # browser navigation can't replay a POST body, so these stop at PROBABLE
    def __init__(self, base_url, name):
        super().__init__(base_url, name, vector="post", verifiable=False)

    def request(self, client, value):
        return client.post(self.base_url, data={self.name: value})

    def poc(self, value):
        return None
