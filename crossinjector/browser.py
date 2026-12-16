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


def _is_exec_console(text: str, mark: str) -> bool:
    """A console message proves execution only if it *is* the mark (optionally
    quoted), not merely contains it. Rejects echoes of the payload and browser
    error messages that quote the injected string - both would be false positives."""
    if not text:
        return False
    t = text.strip().strip("'\"")
    return t == mark


def _console_text(msg) -> str:
    try:
        return msg.text
    except Exception:
        return ""


def _settle_until_fired(page, fired, settle_ms: int, cap_ms: int = 1600) -> None:
    """Wait for an execution event, polling so we return the instant one fires.

    A dialog from an inline sink fires within the first tick, so synchronous XSS
    stays fast. But an <img onerror>/<script src> sink only fires after its request
    404s over the network - that can outlast the base settle. We therefore keep
    polling up to cap_ms when nothing has fired yet, giving network-dependent
    handlers time to run without slowing the common (already-fired) case.
    """
    waited = 0
    step = 100
    cap = max(settle_ms, cap_ms)
    while waited < cap:
        try:
            page.wait_for_timeout(step)
        except Exception:
            return
        waited += step
        if fired.get("hit"):
            return


def _click_first(page, selectors) -> bool:
    """Click the first element matching any selector; True if one was clicked."""
    for sel in selectors:
        try:
            el = page.query_selector(sel)
        except Exception:
            el = None
        if el:
            try:
                el.click(timeout=1500)
                return True
            except Exception:
                continue
    return False


@dataclass
class VerificationResult:
    executed: bool
    engine: str
    sink: str = ""
    message: str = ""
    poc_url: str = ""
    screenshot: str = ""
    # True if execution fired during submit (reflected), not on the clean re-read
    reflected_on_submit: bool = False
    evidence: dict[str, Any] = field(default_factory=dict)


class BrowserVerifier:
    """Context manager that launches one browser and verifies many PoCs.

        with BrowserVerifier() as v:
            v.verify(poc_url, mark)
    """

    def __init__(self, engine: str = "chromium", timeout_ms: int = 4000,
                 headless: bool = True, settle_ms: int = 600,
                 screenshot_dir: str | None = None):
        self.engine = engine
        self.timeout_ms = timeout_ms
        self.headless = headless
        self.settle_ms = settle_ms
        self.screenshot_dir = screenshot_dir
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

    def render_dom(self, url: str, headers: dict | None = None,
                   cookies: dict | None = None) -> str | None:
        """Load the page, let its JavaScript run, and return the serialized live
        DOM (``document.documentElement`` outer HTML). This is what makes
        client-side reflections visible: on an SPA the HTTP response is an empty
        shell, but after scripts run the canary appears in the rendered DOM. No
        payload is involved here - only a canary is placed in the URL - so this
        is pure observation, not exploitation.

        Returns None if the browser is unavailable or the navigation fails
        outright, so the caller can fall back to the HTTP-only result.
        """
        if self._browser is None:
            raise RuntimeError("BrowserVerifier must be used as a context manager")
        context = None
        try:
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
            # dismiss any dialog so an incidental alert() can't wedge rendering
            page.on("dialog", lambda d: d.dismiss())
            try:
                page.goto(url, wait_until="load", timeout=self.timeout_ms)
            except Exception:
                pass  # partial render is still worth inspecting
            try:
                page.wait_for_timeout(self.settle_ms)
            except Exception:
                pass
            try:
                return page.content()
            except Exception:
                return None
        finally:
            try:
                page.close()
            except Exception:
                pass
            if context is not None:
                try:
                    context.close()
                except Exception:
                    pass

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

        # A console.log of the mark counts as execution ONLY when the message *is*
        # the mark (a payload that ran console.log(mark)). Merely CONTAINING the mark
        # is rejected: a page echoing location.hash, or a browser error quoting the
        # injected payload, both contain the mark without any code having executed -
        # accepting those would be a false positive. Dialogs remain the primary proof.
        def on_console(msg):
            try:
                text = msg.text
            except Exception:
                return
            if not fired["hit"] and _is_exec_console(text, mark):
                fired["hit"] = True
                fired["msg"] = text
                fired["sink"] = "console"

        page.on("dialog", on_dialog)
        page.on("console", on_console)
        try:
            page.goto(url, wait_until="load", timeout=self.timeout_ms)
        except Exception:
            pass  # dialogs/execution may fire even if load times out
        _settle_until_fired(page, fired, self.settle_ms)
        # proof artifact: on a real execution, capture a screenshot for the report
        shot = ""
        if fired["hit"] and self.screenshot_dir:
            shot = self._capture(page, mark)
        try:
            page.close()
            if context is not None:
                context.close()
        except Exception:
            pass
        return VerificationResult(
            executed=fired["hit"], engine=self.engine, sink=fired["sink"],
            message=fired["msg"], poc_url=url, screenshot=shot,
        )

    def submit_and_watch(self, submit_url: str, read_url: str, payload: str,
                         mark: str, headers: dict | None = None,
                         cookies: dict | None = None) -> VerificationResult:
        """Browser-driven stored XSS: load the submit page, fill its text fields
        with `payload`, submit via the page's own handler, then load the read page
        and watch for a real execution. This reaches stored XSS that lives in
        client-side state (localStorage/IndexedDB) via a JS form handler, which no
        HTTP submit/replay can trigger.
        """
        if self._browser is None:
            raise RuntimeError("BrowserVerifier must be used as a context manager")
        mark = str(mark)
        context = None
        if headers or cookies:
            context = self._browser.new_context(extra_http_headers=headers or {})
            if cookies:
                from urllib.parse import urlparse
                p = urlparse(submit_url)
                base = f"{p.scheme}://{p.netloc}"
                context.add_cookies(
                    [{"name": k, "value": v, "url": base} for k, v in cookies.items()])
            page = context.new_page()
        else:
            page = self._browser.new_page()
        fired = {"hit": False, "msg": "", "sink": ""}

        def on_event(kind, text):
            # dialogs: the mark is the alert argument (contains-match is right).
            # console: require the message to BE the mark, else a logged/echoed
            # value or an error quoting the payload would be a false positive.
            hit = (_is_exec_console(text, mark) if kind == "console"
                   else (text and mark in text))
            if not fired["hit"] and hit:
                fired["hit"] = True
                fired["msg"] = text
                fired["sink"] = kind

        page.on("dialog", lambda d: (on_event(f"dialog:{d.type}", d.message or ""),
                                     d.dismiss()))
        page.on("console", lambda m: on_event("console", _console_text(m)))

        try:
            page.goto(submit_url, wait_until="load", timeout=self.timeout_ms)
        except Exception:
            pass
        # fill every plausible free-text field with the payload
        try:
            page.eval_on_selector_all(
                "input[type=text], input[type=search], input:not([type]), textarea",
                "(els,v)=>els.forEach(e=>{e.value=v;"
                "e.dispatchEvent(new Event('input',{bubbles:true}))})", payload)
        except Exception:
            pass
        # submit via a submit control, else the first form's own submit()
        if not _click_first(page, ("button[type=submit]", "input[type=submit]",
                                   "form button", "button")):
            try:
                page.eval_on_selector("form", "f=>f.submit()")
            except Exception:
                pass
        try:
            page.wait_for_timeout(self.settle_ms)
        except Exception:
            pass
        # Execution seen so far happened *during submit*. If the form submits via
        # GET, that is just reflected XSS firing on the navigated URL - NOT stored.
        # Reset the watcher and read back from a CLEAN page (payload not in the URL)
        # so only genuinely persisted state can fire. This is what makes STORED mean
        # stored, instead of mislabelling every reflected form as STORED.
        reflected_on_submit = fired["hit"]
        fired["hit"], fired["msg"], fired["sink"] = False, "", ""
        if read_url and read_url != submit_url:
            clean_read = read_url
        else:
            from urllib.parse import urlparse, urlunparse
            pr = urlparse(submit_url)
            clean_read = urlunparse((pr.scheme, pr.netloc, pr.path, "", "", ""))
        try:
            page.goto(clean_read, wait_until="load", timeout=self.timeout_ms)
        except Exception:
            pass
        _settle_until_fired(page, fired, self.settle_ms)
        shot = self._capture(page, mark) if fired["hit"] and self.screenshot_dir else ""
        try:
            page.close()
            if context is not None:
                context.close()
        except Exception:
            pass
        return VerificationResult(executed=fired["hit"], engine=self.engine,
                                  sink=fired["sink"], message=fired["msg"],
                                  poc_url=clean_read, screenshot=shot,
                                  reflected_on_submit=reflected_on_submit)

    def _capture(self, page, mark: str) -> str:
        import os
        try:
            os.makedirs(self.screenshot_dir, exist_ok=True)
            path = os.path.join(self.screenshot_dir, f"xss-{mark}.png")
            page.screenshot(path=path, full_page=True)
            return path
        except Exception:
            return ""
