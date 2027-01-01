package benchmark

import (
	"fmt"
	"net/http"
	"strings"
)

// This file adds the "host-level" classes: security headers, cookie flags, and
// information/secret exposure. These modules read rs.Live and probe each host
// directly (root and/or fixed paths), so each case is modeled as its own
// virtual host: when InLive is set, the harness registers base+Path in
// live_hosts.txt, and NewHandler's longest-prefix routing sends both the host
// root and any probed sub-path (e.g. "/vh-files-vuln/.env") to that case's
// handler.
//
// The safe counterparts are deliberately hard negatives: a fully-hardened host
// for the header/cookie checks, and a catch-all 200 SPA for the exposure
// checks — the single most common real-world source of exposed-file false
// positives (every path returns a friendly HTML page instead of 404).

// setSecHeaders applies a complete, hardened set of response-security headers,
// so the security-headers module stays silent on a host.
func setSecHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'self'")
	h.Set("X-Frame-Options", "DENY")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Permissions-Policy", "geolocation=(), camera=()")
}

const spaPage = "<!doctype html><html><head><title>Acme Store</title></head>" +
	"<body><main><h1>Welcome to Acme</h1><p>Browse our catalog of widgets and gadgets.</p></main></body></html>"

// exposureCases returns the security-headers, cookie-security, exposed-files and
// info-disclosure range cases.
func exposureCases() []Case {
	return []Case{
		// ---- security headers -------------------------------------------
		{
			ID: "headers-vuln", Path: "/vh-headers-vuln", InLive: true,
			Expect: Expectation{Vulnerable: true, Class: "security-headers", Modules: []string{"security-headers"}},
			// Vulnerable: serves an app with no response-security headers.
			Handler: func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				fmt.Fprint(w, spaPage)
			},
		},
		{
			ID: "headers-safe", Path: "/vh-headers-safe", InLive: true,
			Expect: Expectation{Vulnerable: false, Class: "security-headers"},
			// Safe: full hardened header set; the module must stay silent.
			Handler: func(w http.ResponseWriter, r *http.Request) {
				setSecHeaders(w)
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				fmt.Fprint(w, spaPage)
			},
		},

		// ---- cookie flags -----------------------------------------------
		{
			ID: "cookie-vuln", Path: "/vh-cookie-vuln", InLive: true,
			Expect: Expectation{Vulnerable: true, Class: "cookie-security", Modules: []string{"cookie-security"}},
			// Vulnerable: session cookie with no HttpOnly/SameSite flags.
			Handler: func(w http.ResponseWriter, r *http.Request) {
				setSecHeaders(w)
				w.Header().Add("Set-Cookie", "SESSIONID=abc123; Path=/")
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				fmt.Fprint(w, spaPage)
			},
		},
		{
			ID: "cookie-safe", Path: "/vh-cookie-safe", InLive: true,
			Expect: Expectation{Vulnerable: false, Class: "cookie-security"},
			// Safe: session cookie carries HttpOnly + SameSite (and Secure).
			Handler: func(w http.ResponseWriter, r *http.Request) {
				setSecHeaders(w)
				w.Header().Add("Set-Cookie", "SESSIONID=abc123; Path=/; HttpOnly; SameSite=Strict; Secure")
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				fmt.Fprint(w, spaPage)
			},
		},

		// ---- exposed files ----------------------------------------------
		{
			ID: "files-vuln", Path: "/vh-files-vuln", InLive: true,
			Expect: Expectation{Vulnerable: true, Class: "exposed-files", Modules: []string{"exposed-files"}},
			// Vulnerable: /.env and /.git/config are served with real content.
			Handler: exposureVulnHandler,
		},
		{
			ID: "files-safe", Path: "/vh-files-safe", InLive: true,
			Expect: Expectation{Vulnerable: false, Class: "exposed-files"},
			// Safe (hard negative): catch-all 200 SPA — every path returns a
			// friendly HTML page. The module must not mistake that for a leak.
			Handler: spaCatchAllHandler,
		},

		// ---- information disclosure -------------------------------------
		{
			ID: "infodisc-vuln", Path: "/vh-infodisc-vuln", InLive: true,
			Expect: Expectation{Vulnerable: true, Class: "info-disclosure", Modules: []string{"info-disclosure"}},
			// Vulnerable: /.git/HEAD, /.env and a real /.DS_Store are reachable.
			Handler: exposureVulnHandler,
		},
		{
			ID: "infodisc-safe", Path: "/vh-infodisc-safe", InLive: true,
			Expect: Expectation{Vulnerable: false, Class: "info-disclosure"},
			// Safe (hard negative): catch-all 200 SPA. A naive matcher fires on
			// "/.git/HEAD" (the page has a <head>) or "/.DS_Store" (any 200 body);
			// a correct one requires real git/DS_Store signatures.
			Handler: spaCatchAllHandler,
		},
	}
}

// exposureVulnHandler serves genuinely leaked artifacts on traversal/probe
// paths, and a plain home page at the root.
func exposureVulnHandler(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	switch {
	case strings.HasSuffix(p, "/.env"):
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprint(w, "APP_KEY=base64:7mG·demoKeyDoNotUse\nDB_PASSWORD=sup3rs3cret\nMAIL_HOST=smtp.internal.example\nAWS_SECRET_ACCESS_KEY=AKIADEMO\n")
	case strings.HasSuffix(p, "/.git/config"):
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprint(w, "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n[remote \"origin\"]\n\turl = git@example.com:acme/app.git\n")
	case strings.HasSuffix(p, "/.git/HEAD"):
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprint(w, "ref: refs/heads/main\n")
	case strings.HasSuffix(p, "/.DS_Store"):
		// Real .DS_Store files begin with the "Bud1" magic after a 4-byte header.
		w.Header().Set("Content-Type", "application/octet-stream")
		fmt.Fprint(w, "\x00\x00\x00\x01Bud1\x00\x00\x00\x00desktop layout metadata")
	default:
		setSecHeaders(w)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, spaPage)
	}
}

// spaCatchAllHandler returns the same 200 HTML page for every path, modeling a
// single-page-app server with a catch-all route.
func spaCatchAllHandler(w http.ResponseWriter, r *http.Request) {
	setSecHeaders(w)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprint(w, spaPage)
}
