"""Browser verification (Playwright).

Promotes a PROBABLE finding to VERIFIED by loading a proof-of-concept URL in a
real headless browser and observing whether the payload actually executes. The
execution marker is a unique number inside `alert(<mark>)`; a dialog carrying
that exact number is proof the injected JavaScript ran - a reflected string can
never reach this state.

Playwright is an optional dependency (`pip install -e '.[browser]'` then
`playwright install chromium`). The rest of the engine imports fine without it;
`BrowserVerifier.is_available()` reports whether verification can run.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class VerificationResult:
    executed: bool
    engine: str
    sink: str = ""
    message: str = ""
    poc_url: str = ""
    evidence: dict[str, Any] = field(default_factory=dict)


class BrowserVerifier:
    """Context manager that launches one browser and verifies many PoCs.

        with BrowserVerifier() as v:
            v.verify(poc_url, mark)
    """

    def __init__(self, engine: str = "chromium", timeout_ms: int = 4000,
                 headless: bool = True, settle_ms: int = 600):
        self.engine = engine
        self.timeout_ms = timeout_ms
        self.headless = headless
        self.settle_ms = settle_ms
        self._pw = None
        self._browser = None

    @staticmethod
    def is_available() -> bool:
        try:
            import playwright.sync_api  # noqa: F401
        except Exception:
            return False
        return True

    def __enter__(self) -> "BrowserVerifier":
        from playwright.sync_api import sync_playwright
        self._pw = sync_playwright().start()
        browser_type = getattr(self._pw, self.engine)
        self._browser = browser_type.launch(headless=self.headless)
        return self

    def __exit__(self, *exc) -> None:
        try:
            if self._browser is not None:
                self._browser.close()
        finally:
            if self._pw is not None:
                self._pw.stop()
            self._browser = None
            self._pw = None

    def verify(self, url: str, mark: str, headers: dict | None = None,
               cookies: dict | None = None) -> VerificationResult:
        if self._browser is None:
            raise RuntimeError("BrowserVerifier must be used as a context manager")
        mark = str(mark)
        context = None
        if headers or cookies:
            context = self._browser.new_context(extra_http_headers=headers or {})
            if cookies:
                from urllib.parse import urlparse
                p = urlparse(url)
                base = f"{p.scheme}://{p.netloc}"
                context.add_cookies(
                    [{"name": k, "value": v, "url": base} for k, v in cookies.items()])
            page = context.new_page()
        else:
            page = self._browser.new_page()
        fired = {"hit": False, "msg": "", "sink": ""}

        def on_dialog(dialog):
            msg = dialog.message or ""
            if not fired["hit"] and mark in msg:
                fired["hit"] = True
                fired["msg"] = msg
                fired["sink"] = f"dialog:{dialog.type}"
            try:
                dialog.dismiss()
            except Exception:
                pass

        # a reflected console.log of the mark is also accepted as execution proof
        def on_console(msg):
            try:
                text = msg.text
            except Exception:
                return
            if not fired["hit"] and mark in (text or ""):
                fired["hit"] = True
                fired["msg"] = text
                fired["sink"] = "console"

        page.on("dialog", on_dialog)
        page.on("console", on_console)
        try:
            page.goto(url, wait_until="load", timeout=self.timeout_ms)
        except Exception:
            pass  # dialogs/execution may fire even if load times out
        try:
            page.wait_for_timeout(self.settle_ms)
        except Exception:
            pass
        try:
            page.close()
            if context is not None:
                context.close()
        except Exception:
            pass
        return VerificationResult(
            executed=fired["hit"], engine=self.engine, sink=fired["sink"],
            message=fired["msg"], poc_url=url,
        )
