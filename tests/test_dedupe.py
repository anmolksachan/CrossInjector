"""Target deduplication: same-test URLs collapse, different tests do not."""
from crossinjector.dedupe import dedupe_urls, form_signature, signature


def test_same_path_same_params_different_values_collapse():
    a = "https://x/p?id=1&ref=a"
    b = "https://x/p?id=2&ref=b"
    assert signature(a) == signature(b)
    assert dedupe_urls([a, b]) == [a]


def test_param_order_ignored():
    assert signature("https://x/p?a=1&b=2") == signature("https://x/p?b=9&a=8")


def test_different_param_names_kept():
    a = "https://x/p?id=1"
    b = "https://x/p?id=1&extra=1"
    assert signature(a) != signature(b)
    assert dedupe_urls([a, b]) == [a, b]


def test_different_paths_kept():
    assert dedupe_urls(["https://x/a?q=1", "https://x/b?q=1"]) == \
        ["https://x/a?q=1", "https://x/b?q=1"]


def test_numeric_path_segment_folded():
    # /user/12/edit and /user/34/edit are the same templated test
    a = "https://x/user/12/edit?tab=1"
    b = "https://x/user/34/edit?tab=9"
    assert signature(a) == signature(b)
    assert dedupe_urls([a, b]) == [a]


def test_hex_id_segment_folded():
    a = "https://x/o/deadbeefcafe1234/view"
    b = "https://x/o/0123456789abcdef/view"
    assert signature(a) == signature(b)


def test_non_id_segment_not_folded():
    # short/word segments are real routes, not ids
    assert signature("https://x/api/v1/users") != signature("https://x/api/v2/users")


def test_host_and_scheme_distinguish():
    assert signature("https://a/p?q=1") != signature("https://b/p?q=1")
    assert dedupe_urls(["https://a/p?q=1", "https://b/p?q=1"]) == \
        ["https://a/p?q=1", "https://b/p?q=1"]


def test_order_preserved_first_wins():
    urls = ["https://x/p?id=7", "https://x/other?z=1", "https://x/p?id=8"]
    assert dedupe_urls(urls) == ["https://x/p?id=7", "https://x/other?z=1"]


def test_form_signature_folds_same_fields():
    s1 = form_signature("https://x/comment", "post", ["body", "author"])
    s2 = form_signature("https://x/comment", "POST", ["author", "body"])
    assert s1 == s2
