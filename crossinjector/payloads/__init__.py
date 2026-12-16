"""Payload engine: context-aware, matrix-filtered candidate generation."""
from __future__ import annotations

from ..contexts import Context
from ..findings import CharMatrix
from .library import LIBRARY, PayloadDef


def candidates_for(context: Context, matrix: CharMatrix | None = None) -> list[PayloadDef]:
    """Payloads whose target context matches AND whose required characters all
    survived literally (when a matrix is supplied). Ordered fewest-requirements
    first, so the most broadly-viable candidate comes first."""
    def _available(req) -> bool:
        if context.in_event_handler:
            # on* handlers decode HTML entities before JS parsing, so an encoded
            # required char is still usable (see reflect.breakout_possible).
            return all(matrix.status.get(c) in ("literal", "encoded") for c in req)
        return matrix.survived(*req)

    out = []
    for p in LIBRARY:
        if context not in p.contexts:
            continue
        if matrix is not None and p.requires and not _available(p.requires):
            continue
        out.append(p)
    out.sort(key=lambda p: len(p.requires))
    return out


def render_candidates(context: Context, mark: str, matrix: CharMatrix | None = None) -> list[str]:
    return [p.render(mark) for p in candidates_for(context, matrix)]


__all__ = ["candidates_for", "render_candidates", "LIBRARY", "PayloadDef"]
