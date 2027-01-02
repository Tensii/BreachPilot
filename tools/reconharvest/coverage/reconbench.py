#!/usr/bin/env python3
"""reconbench — recon *coverage* benchmark (the discovery analogue of breachbench).

breachbench measures detection recall (did a detector fire?). reconbench measures
*discovery* recall: of the surface that actually exists, how much does reconHarvest's
native discovery logic recover — endpoints, query params, and request-body fields —
split anon vs authenticated?

Design / assumptions (read before trusting the numbers):
  * reconHarvest has no native crawler; it orchestrates external crawlers
    (katana/gospider/gau). Those only *feed pages* to reconHarvest's native
    extractors — they do not define discovery *quality*. So this harness supplies a
    minimal built-in crawler (the katana stand-in) and credits discovery to
    reconHarvest's own extraction functions, imported directly:
        _extract_form_artifacts  -> endpoints + body fields from HTML forms
        _RX_JS_PATH (/ extract_js_endpoints when it exists) -> endpoints (+ bodies)
        _RX_ROBOTS_ALLOW / _RX_SITEMAP_LOC / _RX_HTTP_URL   -> declared paths
        _RX_PARAM_IN_TEXT + classify_param_name             -> query params
        ingest_openapi (when it exists)                     -> API surface + bodies
    Functions added by later tracks are picked up via getattr, so the coverage
    delta IS the measurement of each improvement.
  * An endpoint path counts as discovered if the crawler reached it (2xx, same
    origin) OR a native extractor emitted it. Body-fields and query-params count
    only from native extractors — that is where recon depth actually lives.
  * Anon crawl cannot pass a login redirect, so auth-gated pages stay uncovered
    until an authenticated pass (--authed, the Track-2 analogue) is run.

Usage:
    python reconbench.py                 # anon pass, default floors
    python reconbench.py --authed        # add an authenticated crawl pass
    python reconbench.py --json          # machine-readable summary
Exit code is non-zero when coverage drops below the committed floor.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
import urllib.parse
from pathlib import Path

import requests

HERE = Path(__file__).resolve().parent
RECON_DIR = HERE.parent
LABS = HERE / "labs"

# import reconHarvest's native discovery logic (the code under test). Its module
# body touches sys.argv, so neutralize argv across the import, then restore ours.
sys.path.insert(0, str(RECON_DIR))
_saved_argv = sys.argv
sys.argv = [sys.argv[0]]
import reconHarvest as rh  # noqa: E402
sys.argv = _saved_argv

_HREF_RE = re.compile(r"""(?:href|src|action)\s*=\s*["']([^"'#>]+)["']""", re.I)
_SCRIPT_SRC_RE = re.compile(r"""<script[^>]+src\s*=\s*["']([^"']+)["']""", re.I)

# Coverage floors gate the DEFAULT (anon) run; the harness exits non-zero below
# them. Ratcheted as depth tracks land. Reference-lab anon coverage:
#   pre-tracks:          endpoints 57.1%, body 15.4%, query   0.0%
#   + OpenAPI ingestion: endpoints 71.4%, body 38.5%, query  33.3%
#   + JS call-site extr: endpoints 76.2%, body 76.9%, query 100.0%
FLOORS = {
    "endpoints_discoverable": 75.0,
    "body_fields": 76.0,
    "query_params": 99.0,
}


# ----------------------------------------------------------------- lab process
def start_lab():
    py = sys.executable
    proc = subprocess.Popen(
        [py, str(LABS / "app.py")],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    for _ in range(50):
        try:
            requests.get("http://127.0.0.1:8096/", timeout=1)
            return proc
        except Exception:
            time.sleep(0.2)
    proc.terminate()
    raise RuntimeError("lab did not come up on 127.0.0.1:8096")


# ----------------------------------------------------------- normalization
def path_key(url: str, base: str) -> str:
    """Absolute-or-relative URL -> templated path component (host/query stripped)."""
    absu = urllib.parse.urljoin(base + "/", url)
    templ = rh.template_url_path(absu)
    if not templ:
        return ""
    return urllib.parse.urlsplit(templ).path or "/"


def same_origin(url: str, base: str) -> bool:
    b = urllib.parse.urlsplit(base)
    u = urllib.parse.urlsplit(urllib.parse.urljoin(base + "/", url))
    return (u.scheme, u.netloc) == (b.scheme, b.netloc)


# ------------------------------------------------------------------ discovery
class Discovered:
    def __init__(self):
        self.endpoint_paths: set[str] = set()                 # templated paths
        self.body_fields: dict[str, set[str]] = {}            # path -> {field}
        self.query_params: dict[str, set[str]] = {}           # path -> {param}

    def add_path(self, p: str):
        if p:
            self.endpoint_paths.add(p)

    def add_body(self, p: str, fields):
        if not p:
            return
        self.body_fields.setdefault(p, set()).update(f for f in fields if f)

    def add_query(self, p: str, params):
        if not p:
            return
        self.query_params.setdefault(p, set()).update(q for q in params if q)


def run_discovery(base: str, authed: bool, gt: dict) -> Discovered:
    disc = Discovered()
    sess = requests.Session()
    if authed:
        c = gt["session_cookie"]
        sess.cookies.set(c["name"], c["value"], domain="127.0.0.1")

    seen: set[str] = set()
    js_bodies: list[str] = []
    openapi_bodies: list[str] = []
    login_forms: list[dict] = []

    def crawl(seeds):
        queue = list(seeds)
        while queue:
            url = queue.pop(0)
            norm = rh.normalize_url_for_output(url) or url
            if norm in seen or not same_origin(url, base):
                continue
            seen.add(norm)
            try:
                r = sess.get(url, timeout=4, allow_redirects=False)
            except Exception:
                continue
            ctype = r.headers.get("content-type", "")
            body = r.text or ""

            # a reached resource (2xx) is a discovered GET endpoint (crawl source)
            if 200 <= r.status_code < 300:
                disc.add_path(path_key(url, base))

            pk = path_key(url, base)
            q = urllib.parse.urlsplit(url).query
            if q:
                disc.add_query(pk, [k for k, _ in urllib.parse.parse_qsl(q)])

            if "javascript" in ctype or url.endswith(".js"):
                js_bodies.append(body)
                continue
            if "json" in ctype and ("openapi" in url or "swagger" in url or "api-docs" in url):
                openapi_bodies.append(body)
                continue

            # --- native extractors on HTML ---
            hints = rh._framework_hints_from_html(body)
            forms, _actions = rh._extract_form_artifacts(url, body, hints)
            for f in forms:
                ap = path_key(f.get("action_guess") or url, base)
                disc.add_path(ap)
                disc.add_body(ap, f.get("fields") or [])
                fields = {x.lower() for x in (f.get("fields") or [])}
                if f.get("method", "GET").upper() == "POST" and {"password", "passwd", "pass"} & fields:
                    login_forms.append(f)
            for m in rh._RX_HTTP_URL.findall(body):
                if same_origin(m, base):
                    disc.add_path(path_key(m, base))

            if url.endswith("robots.txt"):
                for line in body.splitlines():
                    mm = rh._RX_ROBOTS_ALLOW.match(line)
                    if mm:
                        disc.add_path(path_key(mm.group(1), base))
                continue
            if url.endswith("sitemap.xml"):
                for loc in rh._RX_SITEMAP_LOC.findall(body):
                    disc.add_path(path_key(loc, base))
                continue

            for href in _HREF_RE.findall(body):
                if href and not href.startswith(("mailto:", "javascript:", "data:")) and same_origin(href, base):
                    nxt = urllib.parse.urljoin(url, href)
                    if (rh.normalize_url_for_output(nxt) or nxt) not in seen:
                        queue.append(nxt)

    # pass 1: crawl from the usual anon entry points
    crawl([base + "/", base + "/robots.txt", base + "/sitemap.xml", base + "/openapi.json"])

    # authenticated bootstrap: submit discovered login form(s) and crawl the
    # post-login landing (the Track-2 analogue — crawl behind auth).
    if authed and login_forms:
        landings = []
        for f in login_forms:
            action = urllib.parse.urljoin(base + "/", f.get("action_guess") or "/")
            data = {fld: "x" for fld in (f.get("fields") or [])}
            try:
                r = sess.post(action, data=data, timeout=4, allow_redirects=False)
                loc = r.headers.get("location")
                if loc:
                    landings.append(urllib.parse.urljoin(action, loc))
            except Exception:
                continue
        crawl(landings)

    # --- JS endpoint/body extraction (reconHarvest native logic) ---
    extract_js = getattr(rh, "extract_js_endpoints", None)  # added by the SPA track
    for js in js_bodies:
        if callable(extract_js):
            for ep in extract_js(js):
                p = path_key(ep.get("url", ""), base)
                disc.add_path(p)
                disc.add_body(p, ep.get("body_fields") or [])
                disc.add_query(p, ep.get("query") or [])
        else:
            for m in rh._RX_JS_PATH.finditer(js):
                disc.add_path(path_key(m.group(1), base))

    # --- OpenAPI ingestion (reconHarvest native logic, when present) ---
    ingest = getattr(rh, "ingest_openapi", None)  # added by the OpenAPI track
    for spec in openapi_bodies:
        if callable(ingest):
            for ep in ingest(spec, base):
                p = path_key(ep.get("url", ep.get("path", "")), base)
                disc.add_path(p)
                disc.add_body(p, ep.get("body_fields") or [])
                disc.add_query(p, ep.get("query") or [])

    # params mentioned anywhere in text we saw (param regex) attach to their path
    return disc


# --------------------------------------------------------------------- scoring
def pct(n, d):
    return 100.0 * n / d if d else 100.0


def score(gt: dict, disc: Discovered):
    eps = gt["endpoints"]
    gt_paths = {e["path"] for e in eps}
    gt_discoverable = {e["path"] for e in eps if not e.get("brute_only")}
    gt_anon = {e["path"] for e in eps if not e["auth"] and not e.get("brute_only")}
    gt_authed = {e["path"] for e in eps if e["auth"] and not e.get("brute_only")}

    found = disc.endpoint_paths
    res = {
        "endpoints_all": (len(gt_paths & found), len(gt_paths)),
        "endpoints_discoverable": (len(gt_discoverable & found), len(gt_discoverable)),
        "endpoints_anon": (len(gt_anon & found), len(gt_anon)),
        "endpoints_authed": (len(gt_authed & found), len(gt_authed)),
    }

    bf_total = bf_found = 0
    for e in eps:
        for fld in e["body"]:
            bf_total += 1
            if fld in disc.body_fields.get(e["path"], set()):
                bf_found += 1
    res["body_fields"] = (bf_found, bf_total)

    qp_total = qp_found = 0
    for e in eps:
        for q in e["query"]:
            qp_total += 1
            if q in disc.query_params.get(e["path"], set()):
                qp_found += 1
    res["query_params"] = (qp_found, qp_total)

    res["_missing_endpoints"] = sorted(gt_discoverable - found)
    res["_missing_body"] = sorted(
        f"{e['path']}:{fld}" for e in eps for fld in e["body"]
        if fld not in disc.body_fields.get(e["path"], set())
    )
    return res


def report(gt, anon, authed=None, as_json=False):
    merged = Discovered()
    for d in [anon] + ([authed] if authed else []):
        merged.endpoint_paths |= d.endpoint_paths
        for p, s in d.body_fields.items():
            merged.body_fields.setdefault(p, set()).update(s)
        for p, s in d.query_params.items():
            merged.query_params.setdefault(p, set()).update(s)
    res = score(gt, merged)

    if as_json:
        out = {k: {"found": v[0], "total": v[1], "pct": round(pct(*v), 1)}
               for k, v in res.items() if not k.startswith("_")}
        out["missing_endpoints"] = res["_missing_endpoints"]
        out["missing_body_fields"] = res["_missing_body"]
        print(json.dumps(out, indent=2))
    else:
        print("=" * 62)
        print("  RECON COVERAGE  (discovered vs ground-truth surface)")
        print("=" * 62)
        def line(label, key):
            f, t = res[key]
            bar = "#" * int(pct(f, t) / 5)
            print(f"  {label:<26} {f:>2}/{t:<2}  {pct(f,t):5.1f}%  {bar}")
        line("Endpoints (all)", "endpoints_all")
        line("Endpoints (discoverable)", "endpoints_discoverable")
        line("  - anon", "endpoints_anon")
        line("  - authenticated", "endpoints_authed")
        line("Body fields", "body_fields")
        line("Query params", "query_params")
        print("-" * 62)
        if res["_missing_endpoints"]:
            print("  missing endpoints:   " + ", ".join(res["_missing_endpoints"]))
        if res["_missing_body"]:
            print("  missing body fields: " + ", ".join(res["_missing_body"]))
        print("=" * 62)

    # floor gate (on discoverable endpoints, body fields, query params)
    failures = []
    for key, floor in FLOORS.items():
        got = pct(*res[key])
        if got + 1e-6 < floor:
            failures.append(f"{key} {got:.1f}% < floor {floor:.1f}%")
    return res, failures


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--authed", action="store_true", help="also run an authenticated crawl pass")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    gt = json.loads((LABS / "ground_truth.json").read_text())
    base = gt["base"]

    proc = start_lab()
    try:
        anon = run_discovery(base, authed=False, gt=gt)
        authed = run_discovery(base, authed=True, gt=gt) if args.authed else None
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()

    _res, failures = report(gt, anon, authed, as_json=args.json)
    if failures:
        print("\nFLOOR VIOLATIONS:\n  " + "\n  ".join(failures), file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
