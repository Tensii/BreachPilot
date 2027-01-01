package benchmark

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// SSRF is exercised through the engine's real out-of-band (OOB) pipeline: the
// harness starts an OOB HTTP provider, the ssrf-prober module injects a
// generated callback URL into the request, the vulnerable endpoint performs a
// server-side fetch of it, and the engine's OOB sweep correlates the callback
// into a confirmed blind-SSRF finding.
//
// The vulnerable endpoint is BLIND (it returns a fixed response and fetches
// the user-supplied URL out of band), so it can only be caught via the
// callback — exactly the high-signal path worth measuring. The safe endpoint
// is the hard negative: same SSRF shape (a "url" parameter) but it never
// fetches attacker-controlled input and returns a constant placeholder, so it
// produces no callback and no response/timing differential.

// ssrfFetch performs a bounded, fire-and-forget server-side GET, modeling a
// backend that retrieves a user-supplied URL out of band.
func ssrfFetch(raw string) {
	if !strings.HasPrefix(raw, "http://") && !strings.HasPrefix(raw, "https://") {
		return
	}
	go func(u string) {
		client := &http.Client{Timeout: 1500 * time.Millisecond}
		req, err := http.NewRequest(http.MethodGet, u, nil)
		if err != nil {
			return
		}
		if resp, err := client.Do(req); err == nil && resp != nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
		}
	}(raw)
}

func ssrfCases() []Case {
	return []Case{
		{
			ID: "ssrf-vuln", Path: "/fetch", Query: "url=https://images.example/logo.png", InURLs: true,
			Expect: Expectation{Vulnerable: true, Class: "ssrf", Modules: []string{"ssrf-prober"}},
			// Vulnerable: blindly fetches whatever `url` points at, server-side.
			Handler: func(w http.ResponseWriter, r *http.Request) {
				ssrfFetch(r.URL.Query().Get("url"))
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				fmt.Fprint(w, "<html><body>Preview queued.</body></html>")
			},
		},
		{
			ID: "ssrf-safe", Path: "/preview", Query: "url=https://cdn.trusted.example/logo.png", InURLs: true,
			Expect: Expectation{Vulnerable: false, Class: "ssrf"},
			// Safe (hard negative): validates the target against a fixed allow-list
			// and rejects anything else with a 403 — never fetching attacker
			// input. This is deliberately the realistic "validated" shape: an
			// invalid target yields a different status than the allow-listed
			// baseline, which naive SSRF side-channel logic wrongly reads as a
			// signal. A correct detector treats a 4xx rejection as the opposite
			// of SSRF.
			Handler: func(w http.ResponseWriter, r *http.Request) {
				if !allowlistedPreview(r.URL.Query().Get("url")) {
					w.Header().Set("Content-Type", "text/html; charset=utf-8")
					w.WriteHeader(http.StatusForbidden)
					fmt.Fprint(w, "<html><body>Requested preview target is not permitted.</body></html>")
					return
				}
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				fmt.Fprint(w, "<html><body>Preview of trusted asset.</body></html>")
			},
		},
	}
}

// allowlistedPreview reports whether a target is the one trusted, fixed asset
// host the safe preview endpoint is permitted to load.
func allowlistedPreview(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u == nil {
		return false
	}
	return u.Scheme == "https" && u.Host == "cdn.trusted.example"
}
