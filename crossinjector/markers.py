"""Canary markers.

A canary is a unique, low-risk token injected into a parameter so we can
locate exactly where (and whether) input is reflected, without relying on an
XSS payload. Markers are lowercase alphanumeric so they survive nearly every
context unchanged and are trivial to find again.
"""
from __future__ import annotations

import secrets
import string

_ALPHABET = string.ascii_lowercase + string.digits


def make_marker(prefix: str = "cinj", length: int = 8) -> str:
    """Return a unique marker like 'cinj9f3a2b7c'. Collision-safe per scan."""
    body = "".join(secrets.choice(_ALPHABET) for _ in range(length))
    return f"{prefix}{body}"


def bracketed(marker: str, tag: str) -> str:
    """A sub-marker, e.g. bracketed('cinjab12', 'lt') -> 'cinjab12lt'.
    Used to label individual probe characters so each is locatable in output.
    """
    return f"{marker}{tag}"
