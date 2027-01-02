# Recon coverage benchmark (`reconbench`)

`breachbench` measures **detection** recall — did a detector fire? `reconbench`
measures **discovery** recall — of the surface that actually exists, how much does
reconHarvest's native discovery recover (endpoints, query params, request-body
fields), split anon vs authenticated?

This exists because detection lives or dies on discovery: a detector only fires on
surface that discovery hands it (mass-assign, for one, needs the POST method + body
fields before it can do anything).

## Run

```bash
make recon-bench                 # anon pass, gated by the committed floors
make recon-bench ARGS=--authed   # add an authenticated crawl pass
make recon-bench ARGS=--json     # machine-readable summary
```

Needs `requests` + `rich` (both in `requirements.txt`). The lab is stdlib-only
(`http.server`), so no extra dependency. The harness starts/stops the lab itself.

## What it measures

`labs/app.py` is a graded, framework-faithful target on `127.0.0.1:8096`; its full
surface is hand-enumerated in `labs/ground_truth.json` (every endpoint, method,
query param, body field, and whether it needs auth). The harness supplies a minimal
crawler (stand-in for the external crawler reconHarvest orchestrates — katana/gau,
which only *feed pages*, they don't define discovery *quality*) and credits
discovery to reconHarvest's own extraction functions, imported directly:

| source | reconHarvest function |
|--------|-----------------------|
| HTML forms → endpoints + body fields | `_extract_form_artifacts` |
| JS → endpoints (+ bodies, once improved) | `_RX_JS_PATH` / `extract_js_endpoints` |
| robots / sitemap / absolute URLs | `_RX_ROBOTS_ALLOW` / `_RX_SITEMAP_LOC` / `_RX_HTTP_URL` |
| query params | `_RX_PARAM_IN_TEXT` + `classify_param_name` |
| OpenAPI spec → API surface + bodies | `ingest_openapi` (added by the OpenAPI track) |

Functions added by later tracks are picked up via `getattr`, so the **coverage
delta is the measurement of each improvement**.

## Baseline (2027-01, before any depth track)

| metric | anon | anon+authed |
|--------|------|-------------|
| endpoints (discoverable) | 57.1% | 81.0% |
| body fields | 15.4% | 38.5% |
| query params | 0% | 0% |

The residual gaps map onto the planned depth tracks:

- **OpenAPI ingestion** → `/api/users`, `/api/users/{id}`, `/api/invoices/{id}` and
  the `name/email/role` request body.
- **JS body/query extraction** → `/api/search` (its `q`,`sort`), and the `/api/orders`
  & `/api/cart/add` POST bodies. reconHarvest's `_RX_JS_PATH` can't match a path that
  carries an inline `?query`, and captures no method or body.
- **Authenticated crawl** → the whole `/dashboard` → `/account` / `/billing` panel,
  reached only once the harness submits the login form and crawls the landing.

`/api/metrics-internal` and `/api/account` are **brute-only controls** — not in the
spec, not linked, not in JS — so they are excluded from the "discoverable" figure.

## Floors

`reconbench.py` exits non-zero when the default (anon) run drops below the floors in
`FLOORS`. Ratchet them up as each depth track lands, the same way breachbench holds
20/20.
