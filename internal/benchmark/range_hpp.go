package benchmark

import (
	"fmt"
	"net/http"
)

// HTTP Parameter Pollution (hpp) sends duplicate / array / comma variants of a
// parameter and confirms the bug when the injected probe value is reflected in
// the response (last-value-wins semantics), or flags a status/length anomaly.

func hppCases() []Case {
	return []Case{
		{
			ID: "hpp-vuln", Path: "/profile", Query: "view=en", InURLs: true,
			Expect: Expectation{Vulnerable: true, Class: "hpp", Modules: []string{"hpp"}},
			// Vulnerable: takes the LAST occurrence of a duplicated parameter and
			// reflects it, so a polluted value wins and is echoed back.
			Handler: func(w http.ResponseWriter, r *http.Request) {
				vals := r.URL.Query()["view"]
				v := ""
				if len(vals) > 0 {
					v = vals[len(vals)-1]
				}
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				fmt.Fprintf(w, "<!doctype html><html><head><title>Profile</title></head><body>view=%s</body></html>", escapeAngles(v))
			},
		},
		{
			ID: "hpp-safe", Path: "/prefs", Query: "view=en", InURLs: true,
			Expect: Expectation{Vulnerable: false, Class: "hpp"},
			// Safe (hard negative): canonical first-value semantics, stable status
			// and body; duplicates do not change what is processed or reflected.
			Handler: func(w http.ResponseWriter, r *http.Request) {
				v := r.URL.Query().Get("view")
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				fmt.Fprintf(w, "<!doctype html><html><head><title>Prefs</title></head><body>view=%s</body></html>", escapeAngles(v))
			},
		},
	}
}
