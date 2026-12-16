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
| Character/efficiency analysis | abstraction-based | Levenshtein 0-100 score | - | **per-char survival matrix** |
| Context-aware payloads | yes | yes (fuzzing engine) | yes | **yes (matrix-filtered)** |
| Browser verification | headless (popup/DOM/fetch) | - | Playwright | **yes (Playwright, M2)** |
| DOM-XSS source/sink | yes (`--deep-domxss`) | yes (parsing) | yes | **yes (AST taint + fragment verify, M3)** |
| Stored XSS | yes (2-URL mode) | - | - | **yes (M5)** |
| Blind/OAST | yes | - | - | **yes (opt-in, operator collector, M5)** |
| WAF detection | BAV | yes | - | **yes (passive + active probe, M6)** |
| Crawling / param mining | yes | yes | - | **yes (scope-bound crawler + forms, M4)** |
| Reporting formats | JSON etc. | text | - | **JSON/JSONL/SARIF/MD/HTML (M6)** |
| Injection vectors | many | GET | GET | **GET/header/cookie/path/POST + DOM (M4)** |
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

## Milestone 3 - DOM-XSS intelligence (DONE)

- AST source/sink taint (`crossinjector/domstatic.py`) via esprima: sources
  (`location.*`, `document.URL/referrer/cookie`, `window.name`, ...) into sinks
  (`innerHTML`/`outerHTML`, `document.write`, `eval`/`Function`, `setTimeout(str)`,
  `insertAdjacentHTML`, jQuery `html`/`append`, ...). Regex fallback without esprima.
- Bounded, same-scope external-script analysis; fragment-driven dynamic
  confirmation in the browser (`domdynamic.py`).
- Follow-ups: framework-sink catalogues, `postMessage` taint, bundle source maps.

## Milestone 4 - Discovery & input surface (DONE)

- Vectors: GET, header, cookie, path segment, POST field (`points.py`); one shared
  reflection->context->matrix->verify flow. Browser-reproducible PoCs for GET/
  header/cookie/path.
- Light scope-bound crawler with link + form discovery (`crawl.py`).
- Follow-ups: multipart/JSON/nested bodies, wordlist param mining, raw-request/
  HAR/OpenAPI import.

## Milestone 5 - Stored XSS + optional OAST (DONE)

- Stored submit/detect workflow across two endpoints; STORED requires execution
  on the read page (`stored.py`).
- OAST: operator-configured callback only, unique interaction ids, no default
  public service; LocalCollector for labs + `OastProvider.check` integration
  point (`oast.py`). Both opt-in.
- Follow-ups: delayed/async stored checks, interactsh/Collaborator adapters.

## Milestone 6 - WAF intel & reporting (DONE)

- Passive WAF fingerprinting + optional active blocking probe (`waf.py`),
  observe-only (no evasion).
- SARIF 2.1.0, Markdown, self-contained HTML reports (`report.py`); Python
  library API throughout.
- Follow-ups: adaptive throttling, resumable checkpoints, REST/MCP surface.

## Milestone 7 - Benchmarking (DONE)

- Ground-truth local fixtures with a known-answer manifest; confusion matrix
  (TP/FP/FN/TN), precision/recall/F1, requests, timing (`benchmark.py`,
  `crossinjector-bench`). On the bundled fixtures: P=R=F1=1.00, zero FPs.
- Best-effort Dalfox side-by-side when installed (not validated in CI here).
- Follow-ups: OWASP-style lab corpora, validated competitor runs under equal budgets.

## Milestone 8 - Client-side reflection + param mining + point-and-shoot (DONE)

- **Rendered-reflection engine** (`browser.render_dom` + `pipeline`): when the
  HTTP body shows no reflection, the identical canary -> context -> matrix ->
  verify flow is re-run against the serialized rendered DOM. This is the lever
  that makes SPA / framework-templated / client-written reflections visible; the
  evidence bar is unchanged (escaped-in-DOM stays REFLECTED). Differentiator vs.
  render-and-grep tools: the character-survival matrix runs on the *rendered* DOM.
- **Parameter mining** (`parammine.py`): one batched probe discovers undeclared
  reflecting params (matched in the response or the rendered DOM), so a bare URL
  with no visible params is still testable. Fixed `set_query_param` to append a
  missing parameter (mining depends on it).
- **`-a/--all`**: point-and-shoot - every vector + DOM + browser + crawl + mining.
- **Evidence-ladder UI** (`ui.py`): findings print as a proof chain (reflected ->
  context -> survived -> executed) foregrounding the matrix; a TTY-only spinner;
  no-findings output headlines `--all`. Deliberately not Dalfox's `[POC][V][GET]`.

### Still open in M8 (follow-ups)
- Per-point render reuse (one page load for canary+probe) to cut browser cost.
- Promote a server-side REFLECTED to a rendered PROBABLE when a client script
  re-injects an escaped value raw (currently the rendered pass runs only when the
  HTTP pass finds nothing).

## Milestone 9 - Browser-driven stored XSS (client-side storage) (DONE)

Targets like Google XSS-game level2 store a submission in client-side state
(`localStorage`/`PostDB`) via a form's JS handler and re-render it through
`innerHTML`. Neither the HTTP stored flow nor the rendered-reflection pass
reaches it. `storedbrowser.py` + `BrowserVerifier.submit_and_watch` load the
submit page, fill its text fields with a marked payload, submit via the page's
own handler, reload/visit the read page, and claim STORED only on a real
execution event. Proven live against a local localStorage->innerHTML lab.

### Still open in M9 (follow-ups)
- Smarter form targeting (field semantics, multi-step/wizard forms, CSRF tokens);
  the current driver fills all free-text fields and submits the first form, which
  does not yet crack every SPA (e.g. XSS-game level2's exact post flow).

## Milestone 10 - Input surface, evasion, CSP, scale (DONE)

- **Request import** (`importers.py`): raw HTTP (Burp/Caido), HAR, and a light
  OpenAPI reader -> `RequestSpec`s carrying method/headers/cookies/body.
- **JSON + form-body injection** (`points.JsonParam`, `PostParam.fields`): inject
  into every JSON leaf / form field, reusing the one evidence flow.
- **Matrix-driven evasion** (`evasion.py`): mutate payloads around the exact
  filtered characters (parens->backtick/entities, space->slash) + a polyglot
  fallback for unclassifiable contexts.
- **CSP analysis** (`csp.py`): per-finding, does the policy block the payload and
  what are the bypass leads.
- **Proof screenshots** on VERIFIED (`BrowserVerifier.screenshot_dir`).
- **Concurrency** (`--threads`, `HttpClient.clone`) for the HTTP pass; **dedupe**
  (`dedupe.py`) collapses same-signature targets; **JS-source param mining**.
- **UX**: evidence-ladder output, TTY spinner, data-writing disclaimer, graceful
  Ctrl-C.

### Still open in M10 (follow-ups)
- interactsh/Collaborator OAST adapters + screenshot-on-blind-fire; multipart
  bodies; resolving OpenAPI `$ref`s; per-request auth for multi-session HARs.

## Non-goals / guardrails

- No external AI APIs or required cloud services; detection stays local and deterministic.
- No uncontrolled request multiplication, flooding, or evasion designed to hide activity.
- Scope is never silently expanded.
