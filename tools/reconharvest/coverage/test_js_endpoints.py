"""Unit tests for reconHarvest.extract_js_endpoints (JS call-site extraction).

Run: python -m unittest tools/reconharvest/coverage/test_js_endpoints.py
 or: python tools/reconharvest/coverage/test_js_endpoints.py
"""
import sys
import unittest
from pathlib import Path

RECON_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RECON_DIR))
_argv = sys.argv
sys.argv = [sys.argv[0]]
import reconHarvest as rh  # noqa: E402
sys.argv = _argv


def by_key(eps):
    return {(e["method"], e["path"]): e for e in eps}


class TestExtractJSEndpoints(unittest.TestCase):
    def test_fetch_post_with_stringified_body(self):
        js = 'fetch("/api/orders",{method:"POST",body:JSON.stringify({item_id:1,quantity:2,coupon:""})});'
        ep = by_key(rh.extract_js_endpoints(js, "http://h"))[("POST", "/api/orders")]
        self.assertEqual(ep["body_fields"], ["coupon", "item_id", "quantity"])
        self.assertEqual(ep["url"], "http://h/api/orders")

    def test_fetch_inline_query_is_recovered(self):
        js = 'fetch("/api/search?q=test&sort=price");'
        ep = by_key(rh.extract_js_endpoints(js, ""))[("GET", "/api/search")]
        self.assertEqual(ep["query"], ["q", "sort"])
        self.assertEqual(ep["body_fields"], [])

    def test_axios_get_and_post(self):
        js = 'axios.get("/api/profile"); axios.post("/api/cart/add",{sku:"X1",qty:1});'
        eps = by_key(rh.extract_js_endpoints(js, ""))
        self.assertIn(("GET", "/api/profile"), eps)
        self.assertEqual(eps[("POST", "/api/cart/add")]["body_fields"], ["qty", "sku"])

    def test_jquery_post_and_xhr_open(self):
        js = '$.post("/legacy/save",{name:"x",id:3}); xhr.open("DELETE","/api/users/5");'
        eps = by_key(rh.extract_js_endpoints(js, ""))
        self.assertEqual(eps[("POST", "/legacy/save")]["body_fields"], ["id", "name"])
        self.assertIn(("DELETE", "/api/users/5"), eps)

    def test_unprefixed_path_in_fetch_is_captured(self):
        # /checkout has no /api prefix — the old _RX_JS_PATH would miss it entirely
        js = 'fetch("/checkout",{method:"POST",body:{token:"t"}});'
        eps = by_key(rh.extract_js_endpoints(js, ""))
        self.assertEqual(eps[("POST", "/checkout")]["body_fields"], ["token"])

    def test_no_duplicate_get_for_callsite_path(self):
        # a POST call site should not also yield a spurious GET via the fallback
        js = 'fetch("/api/orders",{method:"POST",body:JSON.stringify({a:1})});'
        methods = {k[0] for k in by_key(rh.extract_js_endpoints(js, "")) if k[1] == "/api/orders"}
        self.assertEqual(methods, {"POST"})

    def test_empty_and_garbage(self):
        self.assertEqual(rh.extract_js_endpoints("", "http://h"), [])
        self.assertEqual(rh.extract_js_endpoints("var x = 1; foo();", "http://h"), [])


if __name__ == "__main__":
    unittest.main()
