# CrossInjector Roadmap

This is the engineering plan for turning CrossInjector into a full XSS testing
framework. Milestone 1 is implemented and tested; the rest are sequenced by value
and dependency. Nothing here is claimed as "done" until it is implemented **and**
tested.

## Competitor feature matrix (research baseline)

Grounded in each project's own docs/source (see notes). Used to prioritize, not to copy.

| Capability | Dalfox (Go) | XSStrike (Py) | XSSRush (Py) | CrossInjector v2 |
|---|---|---|---|---|
| Canary reflection localization | yes | yes | yes (`n45ht` canary) | **yes** |
| Context classification | yes (body/attr/script/JSONP) | yes (html/attr/script/comment) | yes (body/attr/script) | **yes (+ template/unquoted/style)** |
| Character/efficiency analysis | abstraction-based | Levenshtein 0-100 score | — | **per-char survival matrix** |
| Context-aware payloads | yes | yes (fuzzing engine) | yes | **yes (matrix-filtered)** |
| Browser verification | headless (popup/DOM/fetch) | — | Playwright | **yes (Playwright, M2)** |
| DOM-XSS source/sink | yes (`--deep-domxss`) | yes (parsing) | yes | planned (M3) |
| Stored XSS | yes (2-URL mode) | — | — | planned (M5) |
| Blind/OAST | yes | — | — | planned (M5, opt-in) |
| WAF detection | BAV | yes | — | planned (M6) |
| Crawling / param mining | yes | yes | — | planned (M4) |
| Reporting formats | JSON etc. | text | — | JSON/JSONL now; SARIF/MD/HTML (M6) |
| Evidence-based confidence tiers | partial (tags) | score only | "no FP" claim | **explicit REFLECTED→VERIFIED** |

Notes: Dalfox verifies at the DOM/AST level in a headless browser and tags findings
by how they were found; XSStrike analyzes responses with multiple parsers and scores
payloads by Levenshtein distance; XSSRush is Playwright-based and classifies HTML
body/attribute/script contexts. CrossInjector's differentiator is the **character
matrix** feeding both payload selection and confidence.

## Milestone 1 - Evidence engine (DONE)

- Package architecture; scope/SSRF-safe HTTP engine.
- Canary reflection, context classifier, character matrix.
- Context-aware payload engine with provenance metadata.
- Confidence model (REFLECTED/PROBABLE) + JSON/JSONL/pretty CLI.
- pytest suite: unit (classifier, matrix, payloads, scope, findings) + integration
  (local reflecting app: raw=PROBABLE, escaped=REFLECTED, non-reflecting=none).

## Milestone 2 - Browser verification (Playwright) (DONE)

- Playwright headless verifier (`crossinjector/browser.py`); Chromium wired, engine
  selectable (chromium/firefox/webkit).
- Execution markers: `alert(<mark>)` + dialog interception and console capture;
  PROBABLE -> VERIFIED only on a real, marker-matched execution event.
- Reproducible PoC recorded (`poc_url` + sink) in the finding evidence.
- Off by default (`--browser` to enable); reflection-only pass is the default.
- Tests: deterministic fake-verifier wiring tests + live headless-Chromium tests
  (skipped if Playwright/browser absent) proving /text, /attr, /js execute and
  escaped reflections do not.

### Still open in M2 (follow-ups)
- DOM-write / network-fetch sinks beyond dialogs; Firefox/WebKit CI coverage;
  a persistent page pool for throughput.

## Milestone 3 - DOM-XSS intelligence

- Source/sink model (`location.*`, `document.URL`, `postMessage`, `innerHTML`,
  `document.write`, `eval`, `setTimeout(string)`, framework sinks, ...).
- Prefer JS AST parsing over regex; bounded first-party bundle analysis with size/origin limits.
- Fragment/`#`-driven taint with browser confirmation.

## Milestone 4 - Discovery & input surface

- POST (urlencoded/multipart/JSON/nested/XML), headers, cookies, path, fragment, form inputs.
- Parameter mining (HTML/JS extraction, wordlists), light crawling.
- Raw-request / HAR / OpenAPI / Postman import.

## Milestone 5 - Stored XSS + optional OAST

- Submit/retrieve workflow with configurable verification URLs; delayed checks.
- OAST: operator-configured callback only, unique interaction ids, no default public service.
- Both strictly opt-in; never create destructive records without explicit config.

## Milestone 6 - WAF intel, reporting, integrations

- WAF/filter fingerprinting; conservative adaptive throttling/backoff (no flooding/evasion-for-concealment).
- SARIF, Markdown, HTML reports; Python library API; optional REST/MCP.
- Scan profiles, request budgets, resumable checkpoints, concurrency with per-host rate limits.

## Milestone 7 - Benchmarking

- Controlled targets only (OWASP-style labs, local fixtures).
- Measure TP/FP/FN, coverage by class, request count, duration, reproducibility vs Dalfox/XSSRush
  under equivalent budgets. No manipulated conditions; publish method with results.

## Non-goals / guardrails

- No external AI APIs or required cloud services; detection stays local and deterministic.
- No uncontrolled request multiplication, flooding, or evasion designed to hide activity.
- Scope is never silently expanded.
