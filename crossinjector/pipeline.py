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
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse

from . import domdynamic, domstatic
from .contexts import Context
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
    scan_dom: bool = False
    verifier: object | None = None   # a BrowserVerifier (optional); promotes PROBABLE -> VERIFIED
    max_verify_candidates: int = 4
    max_external_scripts: int = 8

    def scan_url(self, url: str) -> list[Finding]:
        findings: list[Finding] = []
        if self.scan_get:
            for name in iter_query_params(url):
                f = self._scan_get_param(url, name)
                if f:
                    findings.append(f)
        if self.scan_dom:
            findings.extend(self._scan_dom(url))
        return findings

    # ------------------------------------------------------------------ DOM
    def _scan_dom(self, url: str) -> list[Finding]:
        try:
            resp = self.client.get(url)
        except Exception:
            return []

        flows = list(domstatic.analyze_html(resp.text))

        # external, same-scope scripts (bounded)
        fetched = 0
        for origin, code, src in domstatic.iter_scripts(resp.text):
            if not src or fetched >= self.max_external_scripts:
                continue
            abs_url = urljoin(url, src)
            if not self.client.scope.is_in_scope(abs_url):
                continue
            try:
                sresp = self.client.get(abs_url)
            except Exception:
                continue
            fetched += 1
            flows.extend(domstatic.analyze_js(sresp.text, abs_url))

        findings = [
            Finding(
                url=url, parameter=f.source, vector="dom", context=Context.DOM,
                confidence=Confidence.PROBABLE, payload=None,
                evidence={"sink": f.sink, "sink_category": f.category,
                          "line": f.line, "snippet": f.snippet, "script": f.origin,
                          "engine": "ast" if domstatic.HAVE_ESPRIMA else "regex"},
                note=f"static DOM flow: {f.source} -> {f.sink}; "
                     "dynamic verification required to confirm execution",
            )
            for f in flows
        ]

        # dynamic confirmation via the URL fragment (pure client-side)
        if self.verifier is not None:
            mark = _exec_mark()
            hit = domdynamic.verify_fragment(self.verifier, url, mark)
            if hit is not None:
                upgraded = False
                for fnd in findings:
                    if fnd.evidence.get("sink_category") in ("html", "exec"):
                        fnd.confidence = Confidence.VERIFIED
                        fnd.payload = hit.payload
                        fnd.evidence["poc_url"] = hit.poc_url
                        fnd.evidence["verify_sink"] = hit.sink
                        fnd.note = f"browser-verified DOM execution via {hit.sink}"
                        upgraded = True
                        break
                if not upgraded:
                    findings.append(Finding(
                        url=url, parameter="location.hash (fragment)", vector="dom",
                        context=Context.DOM, confidence=Confidence.VERIFIED,
                        payload=hit.payload,
                        evidence={"poc_url": hit.poc_url, "verify_sink": hit.sink,
                                  "sink_category": "html"},
                        note=f"browser-verified DOM execution via {hit.sink}",
                    ))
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
