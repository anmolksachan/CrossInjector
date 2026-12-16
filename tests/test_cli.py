"""CLI + evidence-ladder UI tests against the shared local server (no browser).

Checks the stream split (findings on stdout, progress on stderr), --quiet, the
evidence-ladder shape, --show-matrix, the empty-result hint (incl. the --all
pointer) and exit codes.
"""
import json

from crossinjector import cli, ui
from crossinjector.contexts import Context
from crossinjector.findings import CharMatrix, Confidence, Finding


def _run(capsys, *argv):
    code = cli.main(list(argv))
    out, err = capsys.readouterr()
    return code, out, err


def test_probable_finding_prints_evidence_ladder(server, capsys):
    code, out, err = _run(capsys, "-u", f"{server}/text?q=seed", "--allow-private")
    assert code == 0                         # PROBABLE is a lead, not confirmed
    assert "PROBABLE" in out
    assert "q (get)" in out
    assert "reflected" in out and "context" in out and "survived" in out
    assert "run with --browser to confirm" in out
    assert "CrossInjector" in err           # banner on stderr
    assert "scanning" in err
    assert "no confirmed XSS; 1 lead" in err


def test_executed_step_honest_when_browser_already_tried(capsys):
    # when --browser ran but nothing fired, don't tell the user to add --browser
    from crossinjector import ui
    from crossinjector.contexts import Context
    from crossinjector.findings import CharMatrix, Confidence, Finding
    m = CharMatrix(status={'"': "literal", "<": "stripped"})
    f = Finding(url="http://t/x", parameter="email", vector="get",
                context=Context.ATTR_DOUBLE, confidence=Confidence.PROBABLE,
                payload='" onfocus=alert(1) x="', marker="1", char_matrix=m,
                evidence={"verify_attempted": True, "verify_tried": 4})
    ui.print_finding(f)
    out = capsys.readouterr().out
    assert "browser tried 4 payload(s)" in out
    assert "run with --browser" not in out


def test_escaped_reflection_stays_reflected(server, capsys):
    _, out, _ = _run(capsys, "-u", f"{server}/safe?q=seed", "--allow-private", "-q")
    assert "REFLECTED" in out
    assert "PROBABLE" not in out
    assert "not exploitable here" in out     # survived step fails


def test_quiet_suppresses_banner_and_progress(server, capsys):
    _, out, err = _run(capsys, "-u", f"{server}/text?q=seed", "--allow-private", "-q")
    assert "PROBABLE" in out
    assert err == ""


def test_show_matrix_adds_breakdown(server, capsys):
    _, out, _ = _run(capsys, "-u", f"{server}/safe?q=seed", "--allow-private",
                     "-q", "--show-matrix")
    assert "encoded:" in out and "stripped:" in out


def test_json_stdout_stays_clean(server, capsys):
    _, out, err = _run(capsys, "-u", f"{server}/text?q=seed", "--allow-private",
                       "--format", "json")
    data = json.loads(out)                   # banner must not pollute stdout
    assert data[0]["confidence"] == "probable"
    assert data[0]["evidence"]["source"] == "http"
    assert "scanning" in err


def test_no_findings_hint_points_at_all(server, capsys):
    code, out, err = _run(capsys, "-u", f"{server}/none", "--allow-private")
    assert code == 0
    assert out == ""
    assert "nothing proven" in err
    assert "nothing to inject into" in err   # no params, GET only
    assert "-a/--all" in err                  # the headline suggestion
    assert "not that the target is safe" in err


def test_all_flag_expands_vectors(server, capsys, monkeypatch):
    # --all must turn on every vector + discovery; don't need real browser here
    import crossinjector.browser as br
    monkeypatch.setattr(br.BrowserVerifier, "is_available", staticmethod(lambda: False))
    code, out, err = _run(capsys, "-u", f"{server}/text?q=seed", "--allow-private", "-a")
    # /text still reflects server-side -> PROBABLE lead
    assert "PROBABLE" in out
    # mining ran over the built-in wordlist (crawl+mine are part of --all)
    assert "crawl" in err


def test_no_targets_exit_2(capsys):
    assert cli.main([]) == 2


def test_cookie_and_header_flags_reach_client(server, monkeypatch):
    # -b/--cookie and -H/--header must end up on every request (authenticated scans)
    import crossinjector.cli as climod
    real, captured = climod.HttpClient, {}

    def spy(*a, **k):
        captured.update(k)
        return real(*a, **k)
    monkeypatch.setattr(climod, "HttpClient", spy)
    climod.main(["-u", f"{server}/cookie", "-b", "xss=SESSION1", "-b", "foo=bar",
                 "-H", "Authorization: Bearer T0K", "--allow-private"])
    assert captured["cookies"] == {"xss": "SESSION1", "foo": "bar"}
    assert captured["headers"]["Authorization"] == "Bearer T0K"


def test_keyboard_interrupt_exits_gracefully(server, capsys, monkeypatch):
    # Ctrl-C mid-scan must not dump a traceback; it tidies up and returns
    from crossinjector.pipeline import Scanner

    def boom(self, url):
        raise KeyboardInterrupt
    monkeypatch.setattr(Scanner, "scan_url", boom)
    code = cli.main(["-u", f"{server}/text?q=1", "--allow-private"])
    err = capsys.readouterr().err
    assert code == 0                      # clean return, no exception escaped
    assert "cancelled" in err


def test_threads_match_serial(server, capsys, tmp_path):
    lst = tmp_path / "urls.txt"
    lst.write_text("\n".join(f"{server}{p}?q=seed"
                             for p in ("/text", "/attr", "/safe")))

    def run(extra):
        cli.main(["-l", str(lst), "--allow-private", "-q", "--no-csp", *extra])
        return capsys.readouterr().out

    serial = run([])
    threaded = run(["--threads", "4"])
    # same set of verdict headers regardless of concurrency
    def verdicts(out):
        return sorted(l.split()[0] for l in out.splitlines()
                      if l.strip().startswith(("PROBABLE", "REFLECTED", "VERIFIED")))
    assert verdicts(serial) == verdicts(threaded)
    assert verdicts(threaded).count("PROBABLE") == 2   # /text, /attr
    assert verdicts(threaded).count("REFLECTED") == 1  # /safe


def test_print_finding_dom_rendered_source(capsys):
    f = Finding(url="http://x/?q=1", parameter="q", vector="get",
                context=Context.HTML_TEXT, confidence=Confidence.PROBABLE,
                payload="<svg onload=alert(1)>",
                char_matrix=CharMatrix({"<": "literal", ">": "literal"}),
                evidence={"source": "dom-rendered"})
    ui.print_finding(f)
    out = capsys.readouterr().out
    assert "PROBABLE" in out
    assert "rendered DOM" in out              # surfaces the client-side differentiator
    assert "context breakout chars survived unencoded:  <>" in out


def test_print_finding_verified_confirmed(capsys):
    f = Finding(url="http://x/?q=1", parameter="q", vector="get",
                context=Context.HTML_TEXT, confidence=Confidence.VERIFIED,
                payload="<svg onload=alert(957170)>",
                char_matrix=CharMatrix({"<": "literal"}),
                evidence={"source": "dom-rendered", "poc_url": "http://x/?q=p",
                          "sink": "dialog:alert"})
    ui.print_finding(f)
    out = capsys.readouterr().out
    assert "VERIFIED" in out and "CONFIRMED" in out
    assert "dialog:alert" in out
