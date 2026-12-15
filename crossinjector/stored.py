"""Stored (persistent) XSS.

A payload is submitted at a write endpoint (a form field, say) and may surface at
a different read endpoint. Detection correlates the two via a unique marker;
confirmation loads the read page in a browser *after* the payload is persisted, so
STORED stays execution-based - a stored reflection alone is only PROBABLE.
"""
from __future__ import annotations

from dataclasses import dataclass

from .findings import Confidence, Finding
from .http_client import HttpClient
from .markers import make_marker
from .payloads import render_candidates
from .pipeline import _exec_mark
from .points import InjectionPoint
from .reflect import (
    SPECIALS,
    analyze_char_survival,
    breakout_possible,
    classify_context,
    extract_region,
    find_reflections,
)


@dataclass
class StoredScanner:
    client: HttpClient
    verifier: object | None = None
    max_verify_candidates: int = 4

    def _read(self, read_url: str):
        return self.client.get(read_url)

    def scan(self, submit: InjectionPoint, read_url: str) -> Finding | None:
        # 1) submit a canary, see if it surfaces on the read endpoint
        marker = make_marker()
        submit.request(self.client, marker)
        rresp = self._read(read_url)
        hits = find_reflections(rresp.text, marker)
        if not hits:
            return None

        # 2) context + character survival on the read page
        context = classify_context(rresp.text, hits[0])
        m1, m2 = make_marker("cax"), make_marker("cay")
        probe = m1 + "".join(SPECIALS) + m2
        submit.request(self.client, probe)
        r2 = self._read(read_url)
        region = extract_region(r2.text, m1, m2)
        if region is None:
            region = extract_region(r2.text, m1, m2, window=len(SPECIALS) + 2)
        matrix = analyze_char_survival(region) if region is not None else None

        ev = {"read_url": read_url, "submit": f"{submit.vector}:{submit.name}",
              "context": context.value, "reflections": len(hits)}

        if matrix is not None and breakout_possible(context, matrix):
            mark = _exec_mark()
            cands = render_candidates(context, mark, matrix)
            confidence = Confidence.PROBABLE
            chosen = cands[0] if cands else None
            ev = {**ev, "exec_mark": mark, "stored": True}
            note = ("stored reflection with surviving breakout characters; browser "
                    "verification required to confirm execution")

            if self.verifier is not None and cands:
                for cand in cands[: self.max_verify_candidates]:
                    submit.request(self.client, cand)       # persist the payload
                    try:
                        result = self.verifier.verify(read_url, mark)  # then load the read page
                    except Exception as exc:
                        ev["verify_error"] = str(exc)
                        break
                    if result.executed:
                        confidence = Confidence.STORED
                        chosen = cand
                        ev["poc_read_url"] = read_url
                        ev["sink"] = result.sink
                        note = (f"stored XSS: payload submitted via {submit.vector} "
                                f"executed when {read_url} was loaded")
                        break

            return Finding(url=read_url, parameter=submit.name, vector="stored",
                           context=context, confidence=confidence, payload=chosen,
                           char_matrix=matrix, evidence=ev, note=note)

        return Finding(url=read_url, parameter=submit.name, vector="stored",
                       context=context, confidence=Confidence.REFLECTED, payload=None,
                       char_matrix=matrix, evidence=ev,
                       note="input stored and reflected but breakout characters are "
                            "encoded/stripped on the read endpoint")
