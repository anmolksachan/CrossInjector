"""Crawler and form/parameter discovery."""
from crossinjector import crawl
from crossinjector.http_client import HttpClient
from crossinjector.scope import Scope


def test_extract_links_resolves_and_filters():
    html = ('<a href="/a?x=1">a</a> <a href=\'page2\'>b</a> '
            '<a href="#frag">skip</a> <a href="javascript:void(0)">skip</a> '
            '<a href="mailto:x@y.z">skip</a>')
    links = crawl.extract_links(html, "http://h/dir/")
    assert "http://h/a?x=1" in links
    assert "http://h/dir/page2" in links
    assert all("javascript" not in u and "mailto" not in u and "#" not in u for u in links)


def test_extract_forms_fields_and_method():
    html = ('<form action="/submit" method="POST">'
            '<input name="user"><input name="comment"><textarea name="bio"></textarea>'
            '<input type="submit"></form>')
    forms = crawl.extract_forms(html, "http://h/")
    assert len(forms) == 1
    f = forms[0]
    assert f.method == "post" and f.action == "http://h/submit"
    assert f.fields == ("user", "comment", "bio")


def test_form_defaults_to_get_and_self_action():
    forms = crawl.extract_forms('<form><input name="q"></form>', "http://h/search")
    assert forms[0].method == "get"
    assert forms[0].action == "http://h/search"


def test_crawler_discovers_param_urls_and_forms(crawl_server):
    client = HttpClient(scope=Scope(hosts={"127.0.0.1"}, block_private=False), timeout=5)
    try:
        result = crawl.Crawler(client=client, depth=2, max_pages=20).crawl(
            [f"{crawl_server}/"])
    finally:
        client.close()
    assert any("q=" in u for u in result.get_urls), "should find the linked param URL"
    assert any(f.method == "post" and "comment" in f.fields for f in result.forms)
    # out-of-scope link must not be visited
    assert all("evil.example" not in u for u in result.visited)
