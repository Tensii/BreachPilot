package benchmark

import (
	"fmt"
	"net/http"
	"strings"
)

// HTTP method tampering (http-method-tampering) is host-level: it sends OPTIONS
// to each live host, reads the advertised Allow methods, and — when TRACE is
// advertised — issues a real TRACE and confirms Cross-Site Tracing (XST) if the
// request is echoed back in the response body.
//
// Both cases answer every non-OPTIONS/TRACE request with a hardened SPA page so
// the other host-level modules (security-headers, exposed-files, cookie, info-
// disclosure) stay silent on these virtual hosts.

func methodsCases() []Case {
	return []Case{
		{
			ID: "methods-vuln", Path: "/vh-methods-vuln", InLive: true,
			Expect: Expectation{Vulnerable: true, Class: "http-methods", Modules: []string{"http-method-tampering"}},
			// Vulnerable: OPTIONS advertises TRACE, and TRACE echoes the request
			// back (classic XST).
			Handler: func(w http.ResponseWriter, r *http.Request) {
				switch r.Method {
				case http.MethodOptions:
					setSecHeaders(w)
					w.Header().Set("Allow", "GET, POST, OPTIONS, TRACE")
					w.WriteHeader(http.StatusNoContent)
				case http.MethodTrace:
					var b strings.Builder
					fmt.Fprintf(&b, "TRACE %s HTTP/1.1\r\n", r.URL.RequestURI())
					fmt.Fprintf(&b, "Host: %s\r\n", r.Host)
					for k, vs := range r.Header {
						for _, v := range vs {
							fmt.Fprintf(&b, "%s: %s\r\n", k, v)
						}
					}
					w.Header().Set("Content-Type", "message/http")
					fmt.Fprint(w, b.String())
				default:
					spaCatchAllHandler(w, r)
				}
			},
		},
		{
			ID: "methods-safe", Path: "/vh-methods-safe", InLive: true,
			Expect: Expectation{Vulnerable: false, Class: "http-methods"},
			// Safe (hard negative): OPTIONS advertises only read/write verbs — no
			// TRACE/PUT/DELETE/CONNECT — so the module has nothing to confirm.
			Handler: func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodOptions {
					setSecHeaders(w)
					w.Header().Set("Allow", "GET, POST, HEAD, OPTIONS")
					w.WriteHeader(http.StatusNoContent)
					return
				}
				spaCatchAllHandler(w, r)
			},
		},
	}
}
