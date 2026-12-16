"""Browser-driven stored XSS (Milestone 9).

Some stored XSS never touches the server in a replayable way: a form's JavaScript
handler writes the value into client-side storage (localStorage/IndexedDB) and
the page re-renders it through innerHTML. The HTTP stored flow can't reach it
(nothing is stored server-side) and navigation can't replay it. This driver does
what a human would: fill the form in a real browser, submit via the page's own
handler, reload/visit the read page, and confirm a genuine execution.

STORED is only claimed on a real execution event, same evidence bar as elsewhere.
"""
from __future__ import annotations

import secrets

from .contexts import Context
from .findings import Confidence, Finding

# stored XSS usually lands in an HTML context; try a few shapes
STORED_PAYLOADS = (
    "<img src=x onerror=alert({m})>",
    "<svg onload=alert({m})>",
    '"><img src=x onerror=alert({m})>',
)


def _mark() -> str:
    return str(secrets.randbelow(900000) + 100000)


class StoredBrowserScanner:
    """Drive a submit -> read cycle in the browser and confirm stored execution."""

    def __init__(self, verifier, payloads=STORED_PAYLOADS, max_payloads: int = 3):
        self.verifier = verifier
        self.payloads = payloads
        self.max_payloads = max_payloads

    def scan(self, submit_url: str, read_url: str | None = None,
             headers: dict | None = None, cookies: dict | None = None
             ) -> Finding | None:
        read = read_url or submit_url
        for template in self.payloads[: self.max_payloads]:
            mark = _mark()
            payload = template.format(m=mark)
            try:
                result = self.verifier.submit_and_watch(
                    submit_url, read, payload, mark, headers=headers, cookies=cookies)
            except Exception:
                continue
            if getattr(result, "executed", False):
                ev = {"poc_submit_url": submit_url, "poc_read_url": read,
                      "sink": result.sink, "exec_mark": mark}
                if getattr(result, "screenshot", ""):
                    ev["screenshot"] = result.screenshot
                return Finding(
                    url=read, parameter="(form fields)", vector="stored",
                    context=Context.HTML_TEXT, confidence=Confidence.STORED,
                    payload=payload, marker=mark, evidence=ev,
                    note="browser-driven stored XSS: submitted via the page's form "
                         f"handler, executed on the read page via {result.sink}")
        return None
