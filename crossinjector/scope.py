"""Scope and safety enforcement.

The tool must never silently test outside what the operator authorized. Scope
is checked on the seed URL and re-checked on every redirect hop. Private/loopback
address literals are blocked by default (basic SSRF guard); pass
block_private=False for local-lab testing against 127.0.0.1.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from urllib.parse import urlparse

ALLOWED_SCHEMES = {"http", "https"}


class ScopeError(Exception):
    """Raised when a URL is out of scope or uses a forbidden scheme/target."""


def _host_is_private(host: str) -> bool:
    """True if host is an IP literal in a private/loopback/link-local/reserved
    range. Hostnames (non-literals) return False here - resolution is opt-in."""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast


@dataclass
class Scope:
    hosts: set[str] = field(default_factory=set)   # allowed netlocs (host[:port]); empty = derive from seeds
    allow_subdomains: bool = False
    block_private: bool = True

    def add_seed(self, url: str) -> None:
        self.hosts.add(self._netloc(url))

    @staticmethod
    def _netloc(url: str) -> str:
        return urlparse(url).hostname or ""

    def validate(self, url: str) -> None:
        """Raise ScopeError if the URL must not be requested."""
        parsed = urlparse(url)
        if parsed.scheme.lower() not in ALLOWED_SCHEMES:
            raise ScopeError(f"forbidden scheme: {parsed.scheme!r} in {url}")
        host = parsed.hostname
        if not host:
            raise ScopeError(f"no host in URL: {url}")
        if self.block_private and _host_is_private(host):
            raise ScopeError(f"private/loopback target blocked (use block_private=False for labs): {host}")
        if not self.is_in_scope(url):
            raise ScopeError(f"out of scope: {host} not in {sorted(self.hosts)}")

    def is_in_scope(self, url: str) -> bool:
        if not self.hosts:
            return True  # no allowlist configured -> caller is responsible
        host = urlparse(url).hostname or ""
        if host in self.hosts:
            return True
        if self.allow_subdomains:
            return any(host == h or host.endswith("." + h) for h in self.hosts)
        return False
