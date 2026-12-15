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
then decides whether exploitation is even possible — reserving a "confirmed" verdict
for real browser execution.

> Use CrossInjector only against targets you are explicitly authorized to test.

---

## Why it is different

| Capability | Old CrossInjector | CrossInjector v2 |
|---|---|---|
| Detection basis | payload string in response | canary reflection + context + character matrix |
| Context awareness | none | HTML text / comment / attribute (quoted + unquoted) / script string / template / raw script / style |
| False-positive control | none (raw reflection flagged) | encoded/stripped characters downgrade the finding |
| Confidence model | binary | REFLECTED → PROBABLE → VERIFIED → STORED/OAST |
| Scope / SSRF safety | none | scheme allowlist, scope allowlist, private-IP block, per-redirect re-check |
| Output | overwritten JSON file | JSON / JSONL / pretty, evidence per finding |

The **character-reflection matrix** is the core idea: for each dangerous character
(`< > " ' \` ( ) / ; = { }`) the engine records whether it survived *literally*,
was *encoded*, or was *stripped*. Payloads whose required characters did not survive
are never suggested — which removes both false positives and wasted requests.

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
`findings`, `pipeline`, `cli`.

## Confidence model

| Level | Meaning | Confirmed? |
|---|---|---|
| `reflected` | canary came back in the response | no (a lead) |
| `probable` | reflected in a known context **and** breakout characters survived unencoded | no |
| `verified` | a real headless browser executed the payload (dialog/console fired with the exec marker) | **yes** |
| `stored` | injected on one endpoint, executed on another | yes *(milestone)* |
| `oast` | out-of-band callback fired for a unique id | yes *(milestone)* |

## Install

```sh
git clone https://github.com/anmolksachan/CrossInjector
cd CrossInjector
python3 -m venv .venv && source .venv/bin/activate
pip install -e .            # installs the `crossinjector` command + requests
pip install -e '.[cli]'     # add coloured output
pip install -e '.[test]'    # add pytest to run the suite
pip install -e '.[browser]' && playwright install chromium   # browser verification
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
```

### CLI reference (v2 engine)

| Flag | Purpose |
|---|---|
| `-u, --url` | single target URL |
| `-l, --list` | file of URLs (one per line) |
| `--stdin` | read URLs from stdin |
| `--scope-host` | allowed host (repeatable); default = hosts of the seeds |
| `--allow-subdomains` | also allow subdomains of scope hosts |
| `--allow-private` | permit private/loopback targets (local labs only) |
| `--browser` | verify PROBABLE findings by executing them in headless Chromium/Firefox/WebKit |
| `--browser-engine` | `chromium` (default), `firefox`, `webkit` |
| `--browser-timeout` | per-PoC navigation timeout (ms) |
| `--timeout` | per-request timeout (s) |
| `-H, --header` | extra request header `Name: value` (repeatable) |
| `--proxy` | proxy URL (e.g. Burp at `http://127.0.0.1:8080`) |
| `--insecure` | skip TLS verification |
| `--format` | `pretty` (default), `json`, `jsonl` |
| `-o, --output` | write findings to a file |
| `--show-matrix` | (pretty) show surviving characters per finding |

Exit code is `1` if any **confirmed** finding exists, else `0`.

## Detection methodology

1. Inject a unique alphanumeric **canary** into a parameter and find where it reflects.
2. **Classify the context** at the reflection by parsing the surrounding markup
   (inside `<script>`? a quoted attribute? an HTML comment? raw text?).
3. Inject a **character probe** and build the survival matrix.
4. Decide if the characters needed to break out of that context survived; if so the
   finding is `probable` and a context-correct candidate payload is attached.
5. With `--browser`, each candidate PoC is loaded in a real headless browser; a
   `verified` finding requires an actual execution event (a dialog/console carrying
   the unique exec marker), and the reproducible `poc_url` is recorded as evidence.

## Supported injection points

- **Milestone 1 (now):** GET query parameters, fully evidence-based.
- **Planned:** POST (urlencoded / multipart / JSON / nested), headers, cookies,
  path segments, URL fragments, HTML form inputs. The pipeline stages are vector-agnostic
  by design, so these reuse the same reflection → context → matrix flow.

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
evidence-based confidence model intact — do not let a raw reflection become a confirmed
finding.

## License

MIT. See [LICENSE](LICENSE). **Free Software, Hell Yeah!**
