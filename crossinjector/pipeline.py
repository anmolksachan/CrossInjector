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
from urllib.parse import urljoin

from . import domdynamic, domstatic, evasion
from .contexts import Context
from .findings import Confidence, Finding
from .http_client import HttpClient
from .markers import make_marker
from .payloads import render_candidates
from .points import (
    DEFAULT_HEADERS,
    CookiePoint,
    GetParam,
    HeaderPoint,
    InjectionPoint,
    PathPoint,
    PostParam,
)
from .reflect import (
    SPECIALS,
    analyze_char_survival,
    breakout_possible,
    classify_context,
    extract_region,
    find_reflections,
)
# re-exported for backward compatibility
from .urlutils import iter_query_params, set_query_param  # noqa: F401


def _exec_mark() -> str:
    return str(secrets.randbelow(900000) + 100000)


@dataclass
class Scanner:
    client: HttpClient
    scan_get: bool = True
    scan_headers: bool = False
    scan_cookies: bool = False
    scan_path: bool = False
    scan_post: bool = False
    scan_json: bool = False
    scan_dom: bool = False
    header_names: tuple = DEFAULT_HEADERS
    cookie_names: tuple = ("xss",)
    post_params: tuple = ()
    post_fields: dict | None = None      # other form fields to carry on POST
    json_body: object | None = None      # parsed JSON template to inject leaves of
    verifier: object | None = None   # a BrowserVerifier (optional); promotes PROBABLE -> VERIFIED
    max_verify_candidates: int = 12  # base candidates + matrix-driven evasion variants
    max_external_scripts: int = 8

    def scan_url(self, url: str) -> list[Finding]:
        findings: list[Finding] = []
        for point in self._points_for(url):
            f = self._scan_point(point)
            if f:
                findings.append(f)
        if self.scan_dom:
            findings.extend(self._scan_dom(url))
        return findings

    def _points_for(self, url: str) -> list[InjectionPoint]:
        pts: list[InjectionPoint] = []
        if self.scan_get:
            pts += [GetParam(url, n) for n in iter_query_params(url)]
        if self.scan_headers:
            pts += [HeaderPoint(url, h) for h in self.header_names]
        if self.scan_cookies:
            pts += [CookiePoint(url, c) for c in self.cookie_names]
        if self.scan_path:
            pts.append(PathPoint(url))
        if self.scan_post:
            names = self.post_params or iter_query_params(url)
            pts += [PostParam(url, n, fields=self.post_fields) for n in names]
        if self.scan_json and self.json_body is not None:
            from .points import JsonParam, json_leaf_paths
            pts += [JsonParam(url, self.json_body, path)
                    for path in json_leaf_paths(self.json_body)]
        return pts

    def _scan_point(self, point: InjectionPoint) -> Finding | None:
        # First, the cheap server-side pass: does the canary come back in the
        # HTTP response body? This is the classic reflection path.
        f = self._reflect_and_build(
            point, fetch=lambda v: self._fetch_http(point, v), source="http")
        if f is not None:
            return f

        # Nothing in the HTTP body. On an SPA / framework-templated / DOM-driven
        # page the reflection only exists after JavaScript runs, so re-run the
        # exact same evidence flow against the *rendered* DOM. Gated on a browser
        # being attached (--browser); a verifier without render_dom is skipped.
        render = getattr(self.verifier, "render_dom", None)
        if render is not None and point.verifiable and point.poc("probe") is not None:
            return self._reflect_and_build(
                point, fetch=lambda v: self._fetch_rendered(point, v, render),
                source="dom-rendered")
        return None

    def _fetch_http(self, point: InjectionPoint, value: str):
        resp = point.request(self.client, value)
        return resp.text, resp.status

    def _fetch_rendered(self, point: InjectionPoint, value: str, render):
        poc = point.poc(value)
        if poc is None:
            return None, None
        return render(poc.url, poc.headers, poc.cookies), None

    def _reflect_and_build(self, point: InjectionPoint, fetch, source: str
                           ) -> Finding | None:
        # 1) canary -> reflections (in whichever HTML `fetch` returns)
        marker = make_marker()
        html, status = fetch(marker)
        if not html:
            return None
        hits = find_reflections(html, marker)
        if not hits:
            return None

        # 2) context at the first reflection
        context = classify_context(html, hits[0])

        # 3) character survival probe
        m1, m2 = make_marker("cax"), make_marker("cay")
        probe = m1 + "".join(SPECIALS) + m2
        phtml, _ = fetch(probe)
        region = None
        truncated = False
        if phtml:
            region = extract_region(phtml, m1, m2)
            truncated = region is None
            if region is None:  # a special char broke the value (e.g. ';' in a cookie)
                region = extract_region(phtml, m1, m2, window=len(SPECIALS) + 2)
        matrix = (analyze_char_survival(region, context=context)
                  if region is not None else None)

        evidence = {
            "reflections": len(hits),
            "probe_truncated": truncated,
            "context": context.value,
            "source": source,
        }
        if status is not None:
            evidence["status"] = status

        if matrix is not None and breakout_possible(context, matrix):
            mark = _exec_mark()
            cands = evasion.expand(render_candidates(context, mark, matrix),
                                   context, matrix, mark)
            confidence = Confidence.PROBABLE
            chosen = cands[0] if cands else None
            ev = {**evidence, "exec_mark": mark, "candidates": len(cands)}
            note = ("context breakout characters survived unencoded; browser "
                    "verification required to confirm execution")

            if self.verifier is not None and point.verifiable and cands:
                tried = 0
                ev["verify_attempted"] = True
                for cand in cands[: self.max_verify_candidates]:
                    poc = point.poc(cand)
                    if poc is None:
                        break
                    tried += 1
                    try:
                        result = self.verifier.verify(
                            poc.url, mark, headers=poc.headers, cookies=poc.cookies)
                    except Exception as exc:
                        ev["verify_error"] = str(exc)
                        break
                    if result.executed:
                        confidence = Confidence.VERIFIED
                        chosen = cand
                        ev["poc_url"] = poc.url
                        if poc.headers:
                            ev["poc_headers"] = poc.headers
                        if poc.cookies:
                            ev["poc_cookies"] = poc.cookies
                        ev["sink"] = result.sink
                        if getattr(result, "screenshot", ""):
                            ev["screenshot"] = result.screenshot
                        note = f"browser-verified execution via {result.sink}"
                        break
                else:
                    ev["verify_tried"] = tried
                    note = ("context breakout characters survived unencoded, but the "
                            f"browser did not observe execution across {tried} payload(s) "
                            "- a filter (keyword, whitespace or encoding) likely defeats "
                            "the standard payloads; worth a manual look")

            return Finding(
                url=point.base_url, parameter=point.name, vector=point.vector,
                context=context, confidence=confidence, payload=chosen,
                marker=marker, char_matrix=matrix, evidence=ev, note=note,
            )

        return Finding(
            url=point.base_url, parameter=point.name, vector=point.vector,
            context=context, confidence=Confidence.REFLECTED, payload=None,
            marker=marker, char_matrix=matrix, evidence=evidence,
            note="input reflected but breakout characters are encoded/stripped "
                 "in this context",
        )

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
                # A fragment hit proves delivery via location.hash/URL, so it may
                # only upgrade a finding whose SOURCE is URL/location-based. It must
                # not be pinned onto, say, a postMessage finding (a different vector
                # this run did not exercise) - that would mislabel the PoC.
                def _url_sourced(fnd):
                    src = (fnd.parameter or "").lower()
                    return any(k in src for k in (
                        "location", "hash", "url", "referrer", "fragment", "document.uri"))
                for fnd in findings:
                    if (fnd.evidence.get("sink_category") in ("html", "exec")
                            and _url_sourced(fnd)):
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
