"""Scanning pipeline.

Milestone 1 implements the GET-parameter path end to end, but the stages are
generic so other vectors (POST/header/path/fragment) reuse the same reflection
-> context -> matrix -> candidate flow in later milestones.

Per parameter:
  1. inject a canary, locate reflections
  2. classify the context at the reflection
  3. inject a character probe, build the survival matrix
  4. assign confidence from evidence:
       - reflected only                      -> REFLECTED (a lead)
       - context + breakout chars survived   -> PROBABLE  (likely exploitable)
     VERIFIED is reserved for the browser milestone; this pipeline never claims it.
"""
from __future__ import annotations

import secrets
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from .findings import Confidence, Finding
from .http_client import HttpClient
from .markers import make_marker
from .payloads import render_candidates
from .reflect import (
    SPECIALS,
    analyze_char_survival,
    breakout_possible,
    classify_context,
    extract_region,
    find_reflections,
)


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


def _exec_mark() -> str:
    return str(secrets.randbelow(900000) + 100000)


@dataclass
class Scanner:
    client: HttpClient
    scan_get: bool = True
    verifier: object | None = None   # a BrowserVerifier (optional); promotes PROBABLE -> VERIFIED
    max_verify_candidates: int = 4

    def scan_url(self, url: str) -> list[Finding]:
        findings: list[Finding] = []
        if self.scan_get:
            for name in iter_query_params(url):
                f = self._scan_get_param(url, name)
                if f:
                    findings.append(f)
        return findings

    def _scan_get_param(self, url: str, name: str) -> Finding | None:
        # 1) canary -> reflections
        marker = make_marker()
        resp = self.client.get(set_query_param(url, name, marker))
        hits = find_reflections(resp.text, marker)
        if not hits:
            return None

        # 2) context at the first reflection
        context = classify_context(resp.text, hits[0])

        # 3) character survival probe
        m1, m2 = make_marker("cax"), make_marker("cay")
        probe = m1 + "".join(SPECIALS) + m2
        presp = self.client.get(set_query_param(url, name, probe))
        region = extract_region(presp.text, m1, m2)
        matrix = analyze_char_survival(region) if region is not None else None

        # 4) evidence -> confidence
        evidence = {
            "reflections": len(hits),
            "status": resp.status,
            "probe_truncated": region is None,
            "context": context.value,
        }
        if matrix is not None and breakout_possible(context, matrix):
            mark = _exec_mark()
            cands = render_candidates(context, mark, matrix)
            confidence = Confidence.PROBABLE
            chosen = cands[0] if cands else None
            ev = {**evidence, "exec_mark": mark, "candidates": len(cands)}
            note = ("context breakout characters survived unencoded; browser "
                    "verification required to confirm execution")

            # browser verification: load each PoC until one actually executes
            if self.verifier is not None and cands:
                for cand in cands[: self.max_verify_candidates]:
                    poc = set_query_param(url, name, cand)
                    try:
                        result = self.verifier.verify(poc, mark)
                    except Exception as exc:  # keep the PROBABLE finding
                        ev["verify_error"] = str(exc)
                        break
                    if result.executed:
                        confidence = Confidence.VERIFIED
                        chosen = cand
                        ev["poc_url"] = poc
                        ev["sink"] = result.sink
                        note = f"browser-verified execution via {result.sink}"
                        break

            return Finding(
                url=url, parameter=name, vector="get", context=context,
                confidence=confidence, payload=chosen, marker=marker,
                char_matrix=matrix, evidence=ev, note=note,
            )
        return Finding(
            url=url, parameter=name, vector="get", context=context,
            confidence=Confidence.REFLECTED, payload=None, marker=marker,
            char_matrix=matrix, evidence=evidence,
            note="input reflected but breakout characters are encoded/stripped "
                 "in this context",
        )
