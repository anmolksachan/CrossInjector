"""Deeper DOM analysis: postMessage handlers, framework sinks, prototype pollution,
and client-storage sources. These are PROBABLE leads (need browser confirmation),
so the tests assert they are surfaced, not that they are confirmed."""
from crossinjector import domstatic


def _sinks(flows):
    return {f.sink for f in flows}


def test_postmessage_handler_into_innerhtml():
    js = ("window.addEventListener('message', function(e){"
          "document.getElementById('o').innerHTML = e.data;});")
    flows = domstatic.analyze_js(js)
    assert any("postMessage" in f.source for f in flows)


def test_framework_vhtml_in_markup():
    html = '<html><body><div v-html="userBio"></div></body></html>'
    flows = domstatic.analyze_html(html)
    assert any("Vue" in f.sink for f in flows)


def test_react_dangerously_set_inner_html():
    js = "return React.createElement('div',{dangerouslySetInnerHTML:{__html:bio}});"
    flows = domstatic.analyze_js(js)
    assert any("React" in f.sink for f in flows)


def test_prototype_pollution_gadget():
    js = "function merge(t,s){for(k in s){ if(k==='__proto__') t[k]=s[k]; }}"
    flows = domstatic.analyze_js(js)
    assert any("prototype-pollution" in f.sink for f in flows)


def test_localstorage_source_into_sink():
    js = "var v = localStorage.getItem('note'); el.innerHTML = v;"
    flows = domstatic.analyze_js(js)
    # taint from localStorage -> innerHTML (AST) or at least a lead is present
    assert flows, "expected a localStorage->sink flow"


def test_clean_script_has_no_flows():
    js = "var x = 1 + 2; console.log(x);"
    assert domstatic.analyze_js(js) == []
