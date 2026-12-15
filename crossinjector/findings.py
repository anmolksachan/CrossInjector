"""Findings and the evidence-based confidence model.

Confidence is the heart of CrossInjector's false-positive reduction. A reflection
is never silently promoted to "vulnerable". Each level requires strictly more
evidence than the last:

    REFLECTED  - the canary came back in the response (input is reflected).
    PROBABLE   - reflected in a known context AND the characters required to
                 break out of that context survived unencoded. Exploitation is
                 plausible but not proven.
    VERIFIED   - a real browser executed the payload (alert/DOM sink fired).
                 [implemented by the browser milestone]
    STORED     - injected on one endpoint, executed when a second was loaded.
    OAST       - an out-of-band callback fired for a unique interaction id.

Only VERIFIED/STORED/OAST are "confirmed". REFLECTED/PROBABLE are leads.
"""
from __future__ import annotations

import dataclasses
import json
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any

from .contexts import Context


class Confidence(IntEnum):
    REFLECTED = 10
    PROBABLE = 40
    VERIFIED = 90
    STORED = 95
    OAST = 95

    @property
    def confirmed(self) -> bool:
        return self >= Confidence.VERIFIED

    @property
    def label(self) -> str:
        return self.name.lower()


@dataclass
class CharMatrix:
    """Per-character survival in the reflected region.

    status maps a character -> one of: 'literal' (survived unencoded, dangerous),
    'encoded' (HTML/JS escaped), 'stripped' (removed/missing).
    """
    status: dict[str, str] = field(default_factory=dict)

    def survived(self, *chars: str) -> bool:
        return all(self.status.get(c) == "literal" for c in chars)

    def to_dict(self) -> dict[str, str]:
        return dict(self.status)


@dataclass
class Finding:
    url: str
    parameter: str | None
    vector: str                      # get | post | path | header | cookie | fragment
    context: Context
    confidence: Confidence
    payload: str | None = None       # the candidate that would be used, if any
    marker: str | None = None
    char_matrix: CharMatrix | None = None
    evidence: dict[str, Any] = field(default_factory=dict)
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "parameter": self.parameter,
            "vector": self.vector,
            "context": self.context.value,
            "confidence": self.confidence.label,
            "confidence_score": int(self.confidence),
            "confirmed": self.confidence.confirmed,
            "payload": self.payload,
            "marker": self.marker,
            "char_matrix": self.char_matrix.to_dict() if self.char_matrix else None,
            "evidence": self.evidence,
            "note": self.note,
        }


def to_json(findings: list[Finding], indent: int | None = 2) -> str:
    return json.dumps([f.to_dict() for f in findings], indent=indent)


def to_jsonl(findings: list[Finding]) -> str:
    return "\n".join(json.dumps(f.to_dict()) for f in findings)
