# CrossInjector

**An evidence-based XSS research and testing framework.**
Created and maintained by **Anmol K Sachan ([@FR13ND0x7F](https://twitter.com/fr13nd0x7f))**.

CrossInjector is being rebuilt from a single-file reflection checker into a modular
detection engine whose guiding principle is simple:

> A reflected string is **not** a vulnerability. Every finding carries an explicit
> confidence level backed by evidence.

The original flat "payload appears in response => VULNERABLE" approach produces
false positives. CrossInjector v2 instead localizes where input reflects, classifies
the rendering **context**, measures which characters survive **unencoded**, and only
then decides whether exploitation is even possible - reserving a "confirmed" verdict
for real browser execution.

> Use CrossInjector only against targets you are explicitly authorized to test.

---

## In action

Every finding is a proof chain, not a raw match. A `VERIFIED` verdict means a real
headless browser executed the payload and a dialog fired carrying a unique marker.

**Reflected XSS, confirmed by real browser execution**

![Reflected XSS confirmed in a real browser](docs/images/reflected-xss.png)

**Filter bypass with the character-survival matrix** - the value lands inside an
`on*` event-handler attribute, where the browser decodes `&#39;` back to `'`
before the JS engine runs, so the quote still breaks out:

![Event-handler attribute bypass with the survival matrix](docs/images/event-handler-bypass.png)

**DOM XSS, and honest confidence** - a `location.hash` sink is confirmed, while a
separate `postMessage` sink that this run could not auto-execute stays `PROBABLE`
rather than being overclaimed:

![DOM XSS verified alongside an honest PROBABLE postMessage lead](docs/images/dom-xss.png)

---

## Why it is different

| Capability | Old CrossInjector | CrossInjector v2 |
|---|---|---|
| Detection basis | payload string in response | canary reflection + context + character matrix |
| Context awareness | none | HTML text / comment / attribute (quoted + unquoted) / `on*` event handler / script string / template / raw script / style |
| False-positive control | none (raw reflection flagged) | encoded/stripped characters downgrade the finding |
| Confidence model | binary | REFLECTED → PROBABLE → VERIFIED → STORED/OAST |
| Scope / SSRF safety | none | scheme allowlist, scope allowlist, private-IP block, per-redirect re-check |
| Output | overwritten JSON file | JSON / JSONL / pretty, evidence per finding |

The **character-reflection matrix** is the core idea: for each dangerous character
(`< > " ' \` ( ) / ; = { }`) the engine records whether it survived *literally*,
was *encoded*, or was *stripped*. Payloads whose required characters did not survive
are never suggested - which removes both false positives and wasted requests.

## Architecture

```
            targets (-u / -l / --stdin)
                      |
             +--------v---------+
             |  scope + SSRF    |  scheme allowlist, host allowlist,
             |  guard (scope.py)|  private-IP block, redirect re-check
             +--------+---------+
                      |
             +--------v---------+
             | HTTP engine      |  requests.Session, size cap, timeouts
             | (http_client.py) |
                      |
   per parameter:     |
   +------------------v------------------------------+
   | 1. canary inject  -> find_reflections            |
   | 2. classify_context  (reflect.py)                |
   | 3. character probe   -> analyze_char_survival    |  <- the matrix
   | 4. breakout_possible? -> payload engine          |  (payloads/)
   | 5. Finding(confidence, context, matrix, evidence)|  (findings.py)
   +------------------+------------------------------+
                      |
            JSON / JSONL / pretty
```

Modules: `scope`, `http_client`, `markers`, `reflect`, `contexts`, `payloads/`,
`findings`, `pipeline`, `cli`, plus `browser` (Playwright verify), `domstatic` /
`domdynamic` (DOM XSS), `parammine`, `crawl`, `evasion`, `csp`, `waf`, `stored` /
`storedbrowser`, `oast`, `importers`, `dedupe`, `report` and `ui`.

## Confidence model

| Level | Meaning | Confirmed? |
|---|---|---|
| `reflected` | canary came back in the response | no (a lead) |
| `probable` | reflected in a known context **and** breakout characters survived unencoded | no |
| `verified` | a real headless browser executed the payload (dialog/console fired with the exec marker) | **yes** |
| `stored` | injected on one endpoint, executed on another (HTTP or browser-driven, incl. client-side storage) | yes |
| `oast` | out-of-band callback fired for a unique id | yes |

## Install

```sh
git clone https://github.com/anmolksachan/CrossInjector
cd CrossInjector
python3 -m venv .venv && source .venv/bin/activate
pip install -e .            # installs the `crossinjector` command + requests
pip install -e '.[cli]'     # add coloured output
pip install -e '.[test]'    # add pytest to run the suite
pip install -e '.[dom]'     # AST-based DOM analysis (esprima)
pip install -e '.[browser]' && playwright install chromium   # browser verification
# everything:
pip install -e '.[cli,test,dom,browser]' && playwright install chromium
```

## Usage

```sh
# single URL (scope defaults to the URL's host)
crossinjector -u 'https://target/search?q=1'

# many URLs, JSON out
crossinjector -l urls.txt --format json -o findings.json

# pipeline + subdomains in scope + evidence matrix in pretty output
cat urls.txt | crossinjector --stdin --allow-subdomains --show-matrix

# local lab (private IPs are blocked unless you opt in)
crossinjector -u 'http://127.0.0.1:8000/?q=1' --allow-private

# browser-verify findings in real headless Chromium (promotes PROBABLE -> VERIFIED)
crossinjector -u 'https://target/search?q=1' --browser --format json

# point-and-shoot: every vector + DOM + browser rendering + crawl + param mining
crossinjector -u 'https://target/app' --all

# discover an undeclared reflecting parameter (e.g. ?query=) then test it
crossinjector -u 'https://target/search' --mine --browser

# drive a scan from a captured request (raw Burp/Caido, HAR or OpenAPI)
crossinjector --request login.req --browser --screenshot

# browser-driven stored XSS on a client-side-storage app, with a proof screenshot
crossinjector -u 'https://target/wall' --browser --stored-browser --screenshot shots/

# scan a large URL list fast (dedupe collapses same-signature URLs automatically)
cat urls.txt | crossinjector --stdin --threads 10 --format jsonl -o out.jsonl

# more vectors + DOM analysis + crawl + WAF check, HTML report
crossinjector -u 'https://target/?q=1' --headers --cookies --path --post \
  --dom --crawl 1 --waf --browser --format html -o report.html

# stored XSS: submit a field at one URL, detect it at another
crossinjector -u 'https://target/comment' --stored-read 'https://target/thread' \
  --stored-field body --browser

# blind XSS beacons to your own collector (interactsh/Collaborator/webhook)
crossinjector -u 'https://target/?q=1' --oast-url 'https://xxxx.oast.example'

# benchmark against the bundled ground-truth fixtures
crossinjector-bench            # add --browser to score at the VERIFIED threshold
```

### CLI reference (v2 engine)

| Flag | Purpose |
|---|---|
| `-u, --url` | single target URL |
| `-l, --list` | file of URLs (one per line) |
| `--stdin` | read URLs from stdin |
| `--request FILE` | import a captured request: raw HTTP (Burp/Caido), HAR, or OpenAPI (auto-detected) |
| `--scope-host` | allowed host (repeatable); default = hosts of the seeds |
| `--allow-subdomains` | also allow subdomains of scope hosts |
| `--allow-private` | permit private/loopback targets (local labs only) |
| `--dom` | static DOM source→sink analysis (+ fragment verification with `--browser`) |
| `--no-get` | do not test GET query parameters |
| `--headers` / `--header-name` | test reflected headers (defaults, or named) |
| `--cookies` / `--cookie-name` | test cookie reflection |
| `--path` | test a trailing path segment |
| `--post` / `--post-param` | test POST body fields (named, or from the query) |
| `--crawl DEPTH` / `--max-pages` | crawl same-scope links/forms before scanning |
| `--mine` / `--mine-wordlist` | discover hidden/undeclared reflecting parameters |
| `--no-dedupe` | test every target (don't collapse same-path/same-param-name URLs) |
| `-a, --all` | deep point-and-shoot: every vector + DOM + browser + crawl + mining |
| `--waf` | fingerprint any WAF/filter on the target first |
| `--stored-read` / `--stored-field` / `--stored-get` | stored-XSS submit→detect workflow (HTTP) |
| `--stored-browser` | browser-driven stored XSS: fill & submit the form, read back, confirm (client-side storage) |
| `--oast-url` | plant blind-XSS beacons to your operator-run collector |
| `--browser` | verify PROBABLE findings by executing them in headless Chromium/Firefox/WebKit |
| `--browser-engine` | `chromium` (default), `firefox`, `webkit` |
| `--browser-timeout` | per-PoC navigation timeout (ms) |
| `--screenshot [DIR]` | save a full-page screenshot as proof on each VERIFIED finding |
| `--timeout` | per-request timeout (s) |
| `-H, --header` | extra request header `Name: value` (repeatable) |
| `--proxy` | proxy URL (e.g. Burp at `http://127.0.0.1:8080`) |
| `--threads N` | scan up to N targets concurrently (HTTP pass only; browser stays serial) |
| `--insecure` | skip TLS verification |
| `--format` | `pretty` (default), `json`, `jsonl`, `sarif`, `md`, `html` |
| `-o, --output` | write findings to a file |
| `--show-matrix` | (pretty) also show literal/encoded/stripped characters per finding |
| `-q, --quiet` | suppress the banner, spinner and progress lines |

### Output: the evidence ladder

Pretty output prints each finding as a short proof chain on stdout, so you can
see exactly how far the evidence goes:

```
  VERIFIED  query (get)
  https://target/level1/frame?query=%3Csvg+onload%3Dalert%28215721%29%3E
    + reflected echoed in the HTTP response
    + context   HTML text  <div>HERE</div>
    + survived  context breakout chars survived unencoded:  <>"'`()/;={}
    + executed  payload ran in the browser via dialog:alert   CONFIRMED
    payload     <svg onload=alert(215721)>
```

The `survived` step is the differentiator: the verdict follows the character
survival matrix, not raw reflection, so an escaped reflection prints a failed
`survived` step and stays `REFLECTED` (a lead), never a confirmed bug. When the
reflection only appears after client-side JavaScript runs (SPAs, framework
templating), the `reflected` step says **rendered DOM** instead of HTTP response.

The banner, the progress spinner and the indented progress lines go to stderr,
so `--format json` on stdout stays machine-clean. A scan with no findings prints
hints (headlined by `--all`) for opening more attack surface, so an empty result
is never misread as "safe".

Exit code is `1` if any **confirmed** finding exists, else `0`.

## Detection methodology

1. Inject a unique alphanumeric **canary** into a parameter and find where it reflects.
2. **Classify the context** at the reflection by parsing the surrounding markup
   (inside `<script>`? a quoted attribute? an HTML comment? raw text?).
3. Inject a **character probe** and build the survival matrix.
4. Decide if the characters needed to break out of that context survived; if so the
   finding is `probable` and a context-correct candidate payload is attached.
5. If the HTTP response shows no reflection, re-run the same flow against the
   **rendered DOM** (with `--browser`): on an SPA the canary only appears after
   JavaScript runs, so the context and matrix are read from `document` after load.
6. With `--browser`, each candidate PoC is loaded in a real headless browser; a
   `verified` finding requires an actual execution event (a dialog/console carrying
   the unique exec marker), and the reproducible `poc_url` is recorded as evidence.

## Capabilities

- **Reflected XSS** across GET params, headers, cookies, path segments and POST
  fields - one shared reflection → context → matrix → verify flow per vector.
- **Client-side / rendered reflection** - when the HTTP body carries no
  reflection, the canary → context → matrix flow is re-run against the rendered
  DOM, so SPA and framework-templated reflections that pure-HTTP scanners miss
  are caught and still held to the same evidence bar.
- **DOM XSS** - static AST source→sink taint analysis plus fragment-driven browser
  confirmation (payload never touches the server).
- **Parameter mining** - discover undeclared reflecting parameters (one batched
  probe, matched in the HTTP response or the rendered DOM; names are also read
  from the app's own JavaScript) so a bare URL with no visible params still gets
  tested.
- **Browser-driven stored XSS** - fill and submit a page's form in a real
  browser, read the result page back, and confirm execution - reaching stored
  XSS held in client-side storage (localStorage) that HTTP replay cannot.
- **Request import** - drive scans from a captured raw HTTP request (Burp/Caido),
  a HAR, or an OpenAPI/Swagger spec, carrying method, headers, cookies and body.
- **JSON / form body injection** - inject into each JSON leaf or form field of a
  POST, not just GET query parameters.
- **Matrix-driven evasion** - mutate a payload around the exact characters a
  filter removed (parens -> backtick call or HTML entities, space -> slash),
  justified by the survival matrix rather than blind fuzzing.
- **CSP analysis** - parse the target's Content-Security-Policy and report, per
  finding, whether it would block the payload and which weaknesses enable a bypass.
- **Proof artifacts** - a full-page screenshot captured on each verified execution.
- **Concurrency** - scan many targets in parallel (HTTP pass); smart dedupe
  collapses same-signature URLs so a crawl is tested once, not thousands of times.
- **Stored XSS** - submit at one endpoint, detect/execute at another; `STORED`
  requires real execution on the read page.
- **Blind XSS (OAST)** - opt-in beacons to an operator-run collector; no default
  callback, unique per-probe interaction ids.
- **Browser verification** - headless Chromium/Firefox/WebKit promotes `PROBABLE`
  to `VERIFIED` only on a real execution event, with a reproducible PoC.
- **Discovery** - scope-bound crawler with link and form extraction.
- **WAF fingerprinting** - passive signatures + an optional active blocking probe.
- **Reporting** - pretty, JSON, JSONL, SARIF 2.1.0, Markdown, self-contained HTML.
- **Benchmarking** - `crossinjector-bench` scores detection against ground-truth
  local fixtures (precision/recall/F1, false positives counted).

## Roadmap

See [ROADMAP.md](ROADMAP.md) for the full milestone plan (browser verification with
Playwright, DOM-XSS source/sink analysis, stored-XSS workflow, optional OAST, WAF
intelligence, crawling/parameter mining, SARIF/HTML/Markdown reporting, and benchmarking
against controlled test applications).

## Security considerations

- Private/loopback targets are blocked unless `--allow-private` is set.
- Only `http`/`https` schemes are requested; redirects are re-validated against scope.
- Response bodies are size-capped. No telemetry, no hardcoded keys, no external services.

## The original single-file tool

The classic scanner remains as [`CrossInjector.py`](CrossInjector.py) for reference and
for the Selenium-based cookie/fragment checks not yet ported. Install its extras with
`pip install -e '.[legacy]'`.

## Contributing

New detectors, contexts, sources/sinks, and verification strategies are meant to be
pluggable. Run the suite with `pytest` before sending a change. Please keep the
evidence-based confidence model intact - do not let a raw reflection become a confirmed
finding.

## License

MIT. See [LICENSE](LICENSE). **Free Software, Hell Yeah!**
