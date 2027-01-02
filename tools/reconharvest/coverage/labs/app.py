"""Recon coverage lab (127.0.0.1:8096) — a graded, framework-faithful target whose
full surface is enumerated in ground_truth.json. Driven by reconbench.py to measure
how much of the surface reconHarvest's native discovery recovers.

Stdlib-only (http.server) so the harness runs with no dependency beyond `requests`
(already in requirements.txt) — no Flask needed in CI or a fresh checkout.

Surface shapes (easy -> hard), chosen to expose real recon gaps, NOT tuned to the
extractors:
  - links + HTML form (anon)        : classic crawlable surface
  - robots.txt / sitemap.xml        : declared paths
  - bundled JS with fetch/axios     : endpoints + POST bodies only in JS
  - OpenAPI spec (/openapi.json)    : documented API incl. request bodies
  - undocumented API endpoints      : in neither spec nor links (crawl/guess only)
  - authenticated section (cookie)  : dashboard/account/billing behind login
"""
import json
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SESSION_COOKIE = "recon_sess"
VALID_SESSION = "s3ssion-abc"

HOME = (
    "<html><body>"
    '<a href="/about">About</a> <a href="/pricing">Pricing</a> '
    '<a href="/api/status">Status</a> '
    '<form action="/login" method="post">'
    '<input name="username"><input name="password"></form>'
    '<script src="/static/app.js"></script>'
    "</body></html>"
)
APP_JS = (
    'fetch("/api/orders",{method:"POST",body:JSON.stringify({item_id:1,quantity:2,coupon:""})});\n'
    'fetch("/api/search?q=test&sort=price");\n'
    'axios.get("/api/profile");\n'
    'axios.post("/api/cart/add",{sku:"X1",qty:1});\n'
)
ROBOTS = "User-agent: *\nDisallow: /admin\nDisallow: /api/internal\n"
SITEMAP = (
    '<?xml version="1.0"?><urlset>'
    "<url><loc>http://127.0.0.1:8096/features</loc></url>"
    "<url><loc>http://127.0.0.1:8096/api/plans</loc></url>"
    "</urlset>"
)
OPENAPI = {
    "openapi": "3.0.0",
    "paths": {
        "/api/users": {
            "get": {"parameters": [{"name": "role", "in": "query"}]},
            "post": {"requestBody": {"content": {"application/json": {"schema": {"properties": {
                "name": {}, "email": {}, "role": {}}}}}}},
        },
        "/api/users/{id}": {"get": {"parameters": [{"name": "id", "in": "path"}]}},
        "/api/invoices/{id}": {"get": {"parameters": [{"name": "id", "in": "path"}]}},
    },
}
DASHBOARD = '<html><body><a href="/account">Account</a> <a href="/billing">Billing</a></body></html>'
ACCOUNT = (
    "<html><body>"
    '<form action="/account/update" method="post">'
    '<input name="display_name"><input name="email">'
    '<input type="hidden" name="role"></form>'
    "</body></html>"
)
BILLING = '<html><body><a href="/billing/invoices/1001">Invoice</a></body></html>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _authed(self):
        return f"{SESSION_COOKIE}={VALID_SESSION}" in self.headers.get("Cookie", "")

    def _send(self, code, body, ctype="text/html", location=None, set_cookie=None):
        if isinstance(body, (dict, list)):
            body = json.dumps(body)
            ctype = "application/json"
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        if location:
            self.send_header("Location", location)
        if set_cookie:
            self.send_header("Set-Cookie", set_cookie)
        self.end_headers()
        self.wfile.write(data)

    def _gate_html(self, body):
        if not self._authed():
            return self._send(302, "", location="/login")
        return self._send(200, body)

    def _gate_json(self, body):
        if not self._authed():
            return self._send(401, {"error": "unauthorized"})
        return self._send(200, body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        routes = {
            "/": HOME, "/about": "<html>about</html>", "/pricing": "<html>pricing</html>",
            "/features": "<html>features</html>",
        }
        if path in routes:
            return self._send(200, routes[path])
        if path == "/api/status":
            return self._send(200, {"status": "ok"})
        if path == "/api/plans":
            return self._send(200, {"plans": []})
        if path == "/robots.txt":
            return self._send(200, ROBOTS, "text/plain")
        if path == "/sitemap.xml":
            return self._send(200, SITEMAP, "application/xml")
        if path == "/static/app.js":
            return self._send(200, APP_JS, "application/javascript")
        if path == "/openapi.json":
            return self._send(200, OPENAPI)
        if path == "/api/metrics-internal":          # undocumented (brute-only)
            return self._send(200, {"rps": 0})
        if re.fullmatch(r"/api/users/\d+", path):
            return self._send(200, {"id": int(path.rsplit("/", 1)[1])})
        if path == "/api/users":
            return self._send(200, {"users": []})
        # auth-gated
        if path == "/admin":
            return self._gate_html("<html>admin</html>")
        if path == "/api/internal":
            return self._gate_json({"internal": True})
        if path == "/api/profile":
            return self._gate_json({"id": 1})
        if path == "/dashboard":
            return self._gate_html(DASHBOARD)
        if path == "/account":
            return self._gate_html(ACCOUNT)
        if path == "/billing":
            return self._gate_html(BILLING)
        if re.fullmatch(r"/billing/invoices/\d+", path):
            return self._gate_html(json.dumps({"id": int(path.rsplit("/", 1)[1]), "amount": "149.00"}))
        if re.fullmatch(r"/api/invoices/\d+", path):
            return self._gate_json({"id": int(path.rsplit("/", 1)[1])})
        if path == "/api/account":                   # undocumented + authed (brute-only)
            return self._gate_json({"id": 1, "email": "me@x"})
        return self._send(404, "<html>not found</html>")

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        if path == "/login":
            return self._send(302, "", location="/dashboard",
                              set_cookie=f"{SESSION_COOKIE}={VALID_SESSION}")
        if path in ("/api/orders", "/api/cart/add", "/api/users"):
            return self._send(200, {"ok": True})
        if path == "/account/update":
            return self._gate_json({"ok": True})
        return self._send(404, "<html>not found</html>")


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", 8096), Handler).serve_forever()
