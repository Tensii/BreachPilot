package benchmark

import (
	"fmt"
	"net/http"
)

// bypass403Cases exercises bypass-poc's active path: an access-controlled
// endpoint that returns 403 to a normal request but can be reached by a naive
// trusted-IP header allowlist. bypass-poc confirms the bypass only on a genuine
// access delta (a 2xx with substantive, non-login body distinct from the denial),
// which is what keeps the safe case below false-positive-free.
//
// This validates the discovery-only path end-to-end: no precomputed BypassJSON
// is provided, so detection comes entirely from the module probing the corpus.
func bypass403Cases() []Case {
	return []Case{
		{
			ID: "bypass-vuln", Path: "/admin/ops", InURLs: true,
			Expect: Expectation{Vulnerable: true, Class: "bypass-403", Modules: []string{"bypass-poc"}},
			// Vulnerable: a trusted-internal-IP header skips the authz check.
			Handler: func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("X-Forwarded-For") == "127.0.0.1" ||
					r.Header.Get("X-Custom-IP-Authorization") == "127.0.0.1" ||
					r.Header.Get("X-Originating-IP") == "127.0.0.1" {
					w.WriteHeader(http.StatusOK)
					fmt.Fprint(w, "<html><body>Operations console: tenant list, billing records, rotate service credentials</body></html>")
					return
				}
				w.WriteHeader(http.StatusForbidden)
				fmt.Fprint(w, "Forbidden")
			},
		},
		{
			ID: "bypass-safe", Path: "/restricted/ops", InURLs: true,
			Expect: Expectation{Vulnerable: false, Class: "bypass-403"},
			// Hard negative: enforces authz on every request; no header or path
			// trick changes the verdict, so a correct detector reports nothing.
			Handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusForbidden)
				fmt.Fprint(w, "Forbidden")
			},
		},
	}
}
