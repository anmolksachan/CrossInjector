"""Small URL helpers shared by the pipeline, injection points and crawler."""
from __future__ import annotations

from urllib.parse import parse_qsl, quote, urlencode, urljoin, urlparse, urlunparse

__all__ = ["iter_query_params", "set_query_param", "append_path_segment",
           "origin", "urljoin"]


def iter_query_params(url: str) -> list[str]:
    seen: list[str] = []
    for name, _ in parse_qsl(urlparse(url).query, keep_blank_values=True):
        if name not in seen:
            seen.append(name)
    return seen


def set_query_param(url: str, name: str, value: str) -> str:
    """Return `url` with every occurrence of `name` set to `value`."""
    parts = urlparse(url)
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    new = [(k, value if k == name else v) for k, v in pairs]
    return urlunparse(parts._replace(query=urlencode(new, doseq=True)))


def append_path_segment(url: str, value: str) -> str:
    """Return `url` with `value` added as a trailing, percent-encoded path segment."""
    parts = urlparse(url)
    new_path = parts.path.rstrip("/") + "/" + quote(value, safe="")
    return urlunparse(parts._replace(path=new_path))


def origin(url: str) -> str:
    parts = urlparse(url)
    return f"{parts.scheme}://{parts.netloc}"
