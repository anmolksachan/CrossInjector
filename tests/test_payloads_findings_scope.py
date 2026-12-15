import pytest

from crossinjector.contexts import Context
from crossinjector.findings import CharMatrix, Confidence, Finding, to_json
from crossinjector.payloads import candidates_for, render_candidates
from crossinjector.reflect import SPECIALS, analyze_char_survival
from crossinjector.scope import Scope, ScopeError


# ---------- payload engine ----------

def test_candidates_filtered_by_matrix():
    full = analyze_char_survival("".join(SPECIALS))
    cands = candidates_for(Context.ATTR_DOUBLE, full)
    assert cands, "expected candidates when all chars survive"
    # when the double-quote is encoded, NO attr-double payload should remain
    noquote = analyze_char_survival("&quot;&lt;&gt;")
    assert candidates_for(Context.ATTR_DOUBLE, noquote) == []


def test_candidates_sorted_fewest_requirements_first():
    full = analyze_char_survival("".join(SPECIALS))
    cands = candidates_for(Context.ATTR_DOUBLE, full)
    reqs = [len(c.requires) for c in cands]
    assert reqs == sorted(reqs)


def test_render_inserts_mark():
    out = render_candidates(Context.SCRIPT_STRING_DOUBLE, "424242",
                            analyze_char_survival("".join(SPECIALS)))
    assert any("424242" in p for p in out)
    assert all("{MARK}" not in p for p in out)


# ---------- findings / confidence ----------

def test_confidence_confirmed_boundary():
    assert Confidence.REFLECTED.confirmed is False
    assert Confidence.PROBABLE.confirmed is False
    assert Confidence.VERIFIED.confirmed is True
    assert Confidence.STORED.confirmed is True


def test_finding_serialization_roundtrip():
    f = Finding(
        url="http://h/?q=1", parameter="q", vector="get",
        context=Context.HTML_TEXT, confidence=Confidence.PROBABLE,
        payload="<svg onload=alert(1)>", marker="cinjabcd",
        char_matrix=CharMatrix({"<": "literal", ">": "literal"}),
    )
    d = f.to_dict()
    assert d["context"] == "html_text"
    assert d["confidence"] == "probable"
    assert d["confirmed"] is False
    assert d["char_matrix"]["<"] == "literal"
    # list serialization is valid JSON
    assert to_json([f]).startswith("[")


# ---------- scope / safety ----------

def test_scope_blocks_bad_scheme():
    s = Scope(hosts={"example.com"})
    with pytest.raises(ScopeError):
        s.validate("file:///etc/passwd")
    with pytest.raises(ScopeError):
        s.validate("javascript:alert(1)")


def test_scope_blocks_private_by_default():
    s = Scope(hosts={"127.0.0.1"})
    with pytest.raises(ScopeError):
        s.validate("http://127.0.0.1/x")
    # labs can opt in
    Scope(hosts={"127.0.0.1"}, block_private=False).validate("http://127.0.0.1/x")


def test_scope_out_of_scope_rejected():
    s = Scope(hosts={"example.com"})
    with pytest.raises(ScopeError):
        s.validate("https://evil.com/x")
    s.validate("https://example.com/ok")


def test_scope_subdomains_opt_in():
    s = Scope(hosts={"example.com"}, allow_subdomains=True)
    assert s.is_in_scope("https://api.example.com/x") is True
    assert Scope(hosts={"example.com"}).is_in_scope("https://api.example.com/x") is False
