"""Injection points.

An injection point is one place a value can be placed in a request (a query
parameter, a header, a cookie, a path segment, a POST field). Each knows how to
(a) issue a request carrying a given value and (b) produce a browser proof-of-
concept, so the pipeline runs the identical reflection -> context -> matrix ->
verify flow against every vector.
"""
from __future__ import annotations

import copy
import json
from dataclasses import dataclass

from .http_client import HttpClient, Response
from .urlutils import append_path_segment, origin, set_query_param


def json_leaf_paths(obj, prefix=()):
    """Yield the path (tuple of keys/indices) to every string/number leaf in a
    parsed JSON document - the places a value can be injected."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from json_leaf_paths(v, prefix + (k,))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from json_leaf_paths(v, prefix + (i,))
    elif isinstance(obj, (str, int, float)) and not isinstance(obj, bool):
        yield prefix


def set_json_path(obj, path, value):
    """Return a deep copy of `obj` with the leaf at `path` replaced by `value`."""
    out = copy.deepcopy(obj)
    cur = out
    for key in path[:-1]:
        cur = cur[key]
    cur[path[-1]] = value
    return out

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
    def __init__(self, base_url, name, fields=None):
        super().__init__(base_url, name, vector="post", verifiable=False)
        # other form fields to send alongside (so the endpoint accepts the request)
        self.fields = dict(fields) if fields else {}

    def request(self, client, value):
        data = {**self.fields, self.name: value}
        return client.post(self.base_url, data=data)

    def poc(self, value):
        return None


class JsonParam(InjectionPoint):
    """Inject into one leaf of a JSON request body. Navigation can't replay a
    JSON POST, so like PostParam these cap at PROBABLE (no browser verify)."""
    def __init__(self, base_url, template: dict | list, path: tuple):
        name = ".".join(str(p) for p in path) or "(root)"
        super().__init__(base_url, name, vector="json", verifiable=False)
        self.template = template
        self.path = path

    def request(self, client, value):
        body = set_json_path(self.template, self.path, value)
        return client.post(self.base_url, json=body)

    def poc(self, value):
        return None
