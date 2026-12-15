"""Report rendering: SARIF, Markdown and self-contained HTML.

JSON/JSONL live in findings.py; these are the human- and tooling-facing formats.
SARIF 2.1.0 lets findings load into GitHub code scanning and other SARIF viewers.
"""
from __future__ import annotations

import html
import json

from .findings import Confidence, Finding

__version__ = "2.0.0"

# confidence -> SARIF level
_SARIF_LEVEL = {
    Confidence.REFLECTED: "note",
    Confidence.PROBABLE: "warning",
    Confidence.VERIFIED: "error",
    Confidence.STORED: "error",
    Confidence.OAST: "error",
}


def to_sarif(findings: list[Finding]) -> str:
    rules: dict[str, dict] = {}
    results = []
    for f in findings:
        rule_id = f"xss/{f.vector}/{f.confidence.label}"
        rules.setdefault(rule_id, {
            "id": rule_id,
            "name": f"XSS-{f.vector}-{f.confidence.label}",
            "shortDescription": {"text": f"{f.confidence.label} XSS via {f.vector}"},
            "defaultConfiguration": {"level": _SARIF_LEVEL.get(f.confidence, "warning")},
        })
        msg = f.note or f"{f.confidence.label} XSS ({f.vector})"
        if f.parameter:
            msg = f"[{f.parameter}] {msg}"
        results.append({
            "ruleId": rule_id,
            "level": _SARIF_LEVEL.get(f.confidence, "warning"),
            "message": {"text": msg},
            "locations": [{
                "physicalLocation": {"artifactLocation": {"uri": f.url}}
            }],
            "properties": {
                "confidence": f.confidence.label,
                "confidence_score": int(f.confidence),
                "confirmed": f.confidence.confirmed,
                "vector": f.vector,
                "context": f.context.value,
                "parameter": f.parameter,
                "payload": f.payload,
                "evidence": f.evidence,
            },
        })
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "CrossInjector",
                "informationUri": "https://github.com/anmolksachan/CrossInjector",
                "version": __version__,
                "rules": list(rules.values()),
            }},
            "results": results,
        }],
    }
    return json.dumps(doc, indent=2)


def to_markdown(findings: list[Finding]) -> str:
    if not findings:
        return "# CrossInjector report\n\nNo findings.\n"
    lines = ["# CrossInjector report", "",
             f"**{len(findings)}** findings "
             f"({sum(1 for f in findings if f.confidence.confirmed)} confirmed).", "",
             "| Confidence | Vector | Parameter | Context | URL |",
             "|---|---|---|---|---|"]
    for f in sorted(findings, key=lambda x: int(x.confidence), reverse=True):
        lines.append(f"| {f.confidence.label} | {f.vector} | "
                     f"{f.parameter or '-'} | {f.context.value} | {f.url} |")
    lines += ["", "## Details", ""]
    for f in sorted(findings, key=lambda x: int(x.confidence), reverse=True):
        lines.append(f"### {f.confidence.label.upper()} - {f.vector} "
                     f"{('[' + f.parameter + ']') if f.parameter else ''}")
        lines.append(f"- URL: `{f.url}`")
        if f.payload:
            lines.append(f"- Payload: `{f.payload}`")
        if f.note:
            lines.append(f"- Note: {f.note}")
        poc = f.evidence.get("poc_url") or f.evidence.get("poc_read_url")
        if poc:
            lines.append(f"- PoC: `{poc}`")
        lines.append("")
    return "\n".join(lines)


_COLOR = {"reflected": "#9ca3af", "probable": "#d97706",
          "verified": "#dc2626", "stored": "#dc2626", "oast": "#dc2626"}


def to_html(findings: list[Finding]) -> str:
    def esc(s):
        return html.escape(str(s))

    rows = []
    for f in sorted(findings, key=lambda x: int(x.confidence), reverse=True):
        c = _COLOR.get(f.confidence.label, "#6b7280")
        poc = f.evidence.get("poc_url") or f.evidence.get("poc_read_url") or ""
        rows.append(
            f'<tr><td><span class="badge" style="background:{c}">'
            f'{esc(f.confidence.label)}</span></td>'
            f"<td>{esc(f.vector)}</td><td>{esc(f.parameter or '-')}</td>"
            f"<td>{esc(f.context.value)}</td>"
            f'<td class="u">{esc(f.url)}</td>'
            f"<td><code>{esc(f.payload or '')}</code></td>"
            f"<td><code>{esc(poc)}</code></td></tr>")
    confirmed = sum(1 for f in findings if f.confidence.confirmed)
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>CrossInjector report</title>
<style>
 body{{font:14px/1.5 system-ui,sans-serif;margin:2rem;color:#111;background:#fff}}
 h1{{font-size:1.4rem}} .sum{{color:#555;margin-bottom:1rem}}
 table{{border-collapse:collapse;width:100%}}
 th,td{{border:1px solid #e5e7eb;padding:6px 9px;text-align:left;vertical-align:top}}
 th{{background:#f9fafb}} td.u{{word-break:break-all;max-width:28rem}}
 code{{font:12px ui-monospace,monospace;word-break:break-all}}
 .badge{{color:#fff;padding:1px 8px;border-radius:9px;font-size:12px;font-weight:600}}
 @media(prefers-color-scheme:dark){{body{{background:#0b0d10;color:#e5e7eb}}
  th{{background:#161a1f}} th,td{{border-color:#2a2f37}}}}
</style></head><body>
<h1>CrossInjector report</h1>
<div class="sum">{len(findings)} findings, {confirmed} confirmed.</div>
<table><thead><tr><th>Confidence</th><th>Vector</th><th>Parameter</th>
<th>Context</th><th>URL</th><th>Payload</th><th>PoC</th></tr></thead>
<tbody>{''.join(rows) or '<tr><td colspan=7>No findings.</td></tr>'}</tbody></table>
</body></html>"""
