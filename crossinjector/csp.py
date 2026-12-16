"""Content-Security-Policy analysis as evidence.

A found reflection can be real yet unexploitable because a CSP blocks inline
execution - or look blocked yet be trivially bypassable. Rather than ignore the
header (most scanners do) or guess, CrossInjector parses it and says, for the
finding's context, whether the policy would actually stop the payload and, if
so, which weaknesses could be leveraged. This is analysis, not an exploit: it
never fires a bypass, it explains the policy.

Pure and deterministic (no I/O), so it is unit-tested like reflect.py.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .contexts import Context

# contexts whose payloads rely on inline script / event handlers / javascript:
_INLINE_CONTEXTS = {
    Context.HTML_TEXT, Context.HTML_COMMENT, Context.TAG_NAME, Context.ATTR_NAME,
    Context.ATTR_DOUBLE, Context.ATTR_SINGLE, Context.ATTR_UNQUOTED,
    Context.STYLE_BLOCK,
}


@dataclass
class CspVerdict:
    present: bool
    policy: dict[str, list[str]] = field(default_factory=dict)
    blocks: bool = False           # would this CSP stop the finding's payload?
    reason: str = ""
    weaknesses: list[str] = field(default_factory=list)   # bypass leads

    def to_dict(self) -> dict:
        return {"present": self.present, "blocks": self.blocks,
                "reason": self.reason, "weaknesses": self.weaknesses}


def parse(header: str) -> dict[str, list[str]]:
    """Parse a CSP header into {directive: [sources]} (lowercased directives)."""
    policy: dict[str, list[str]] = {}
    for part in (header or "").split(";"):
        part = part.strip()
        if not part:
            continue
        bits = part.split()
        name = bits[0].lower()
        policy[name] = bits[1:]
    return policy


def _effective_script_src(policy: dict[str, list[str]]) -> list[str] | None:
    if "script-src-elem" in policy:
        return policy["script-src-elem"]
    if "script-src" in policy:
        return policy["script-src"]
    if "default-src" in policy:
        return policy["default-src"]
    return None  # nothing governs scripts


def evaluate(header: str | None, context: Context) -> CspVerdict:
    """Decide whether the CSP in `header` would block an injected payload landing
    in `context`, and collect bypass-relevant weaknesses."""
    if not header:
        return CspVerdict(present=False, blocks=False,
                          reason="no Content-Security-Policy set")
    policy = parse(header)
    script_src = _effective_script_src(policy)
    weaknesses: list[str] = []

    # generic policy weaknesses worth reporting regardless of context
    if "object-src" not in policy and "default-src" not in policy:
        weaknesses.append("no object-src/default-src (plugin/data injection surface)")
    if "base-uri" not in policy:
        weaknesses.append("no base-uri (base-tag injection can hijack relative script src)")

    if script_src is None:
        return CspVerdict(present=True, policy=policy, blocks=False,
                          reason="no script-src/default-src governs script execution",
                          weaknesses=weaknesses)

    tokens = [t.strip("'") if t.startswith("'") else t for t in script_src]
    toklower = {t.lower() for t in tokens}
    has_unsafe_inline = "unsafe-inline" in toklower
    has_nonce = any(t.startswith("nonce-") for t in tokens)
    has_hash = any(t.startswith(("sha256-", "sha384-", "sha512-")) for t in tokens)
    has_strict_dynamic = "strict-dynamic" in toklower
    wildcard = any(t in ("*", "http:", "https:", "data:") for t in toklower)

    if has_unsafe_inline and not (has_nonce or has_strict_dynamic):
        # 'unsafe-inline' with no nonce/strict-dynamic to neutralise it
        weaknesses.insert(0, "script-src allows 'unsafe-inline' - inline XSS executes")
        return CspVerdict(present=True, policy=policy, blocks=False,
                          reason="'unsafe-inline' permits inline script/handlers",
                          weaknesses=weaknesses)

    if wildcard:
        weaknesses.insert(0, "script-src uses a wildcard/scheme source "
                             "(*/https:/data:) - host an external script")
    if has_strict_dynamic:
        weaknesses.append("'strict-dynamic' present - a script-gadget in an "
                          "allowed bundle can still inject")
    if has_nonce or has_hash:
        weaknesses.append("nonce/hash allowlisting - look for nonce reuse or a "
                          "JSONP/callback endpoint on an allowed origin")

    # inline payloads (event handlers, injected <script>, javascript:) are blocked
    # by any script-src lacking 'unsafe-inline'
    if context in _INLINE_CONTEXTS or context.in_script:
        return CspVerdict(
            present=True, policy=policy, blocks=True,
            reason="script-src has no 'unsafe-inline'; inline script/handlers blocked",
            weaknesses=weaknesses)
    return CspVerdict(present=True, policy=policy, blocks=False,
                      reason="CSP present but does not block this context",
                      weaknesses=weaknesses)
