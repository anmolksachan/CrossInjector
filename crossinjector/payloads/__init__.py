"""Payload engine: context-aware, matrix-filtered candidate generation."""
from __future__ import annotations

from ..contexts import Context
from ..findings import CharMatrix
from .library import LIBRARY, PayloadDef


def candidates_for(context: Context, matrix: CharMatrix | None = None) -> list[PayloadDef]:
    """Payloads whose target context matches AND whose required characters all
    survived literally (when a matrix is supplied). Ordered fewest-requirements
    first, so the most broadly-viable candidate comes first."""
    out = []
    for p in LIBRARY:
        if context not in p.contexts:
            continue
        if matrix is not None and p.requires and not matrix.survived(*p.requires):
            continue
        out.append(p)
    out.sort(key=lambda p: len(p.requires))
    return out


def render_candidates(context: Context, mark: str, matrix: CharMatrix | None = None) -> list[str]:
    return [p.render(mark) for p in candidates_for(context, matrix)]


__all__ = ["candidates_for", "render_candidates", "LIBRARY", "PayloadDef"]
