package benchmark

import (
	"fmt"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

var crlfSplitRE = regexp.MustCompile(`[\r\n]+`)

func crlfCases() []Case {
	return []Case{
		// ---- CRLF / HTTP response splitting (header injection) ----------
		{
			ID: "crlf-vuln", Path: "/hdr", Query: "view=en", InURLs: true,
			Expect: Expectation{Vulnerable: true, Class: "crlf", Modules: []string{"crlf-injection"}},
			// Vulnerable: the parameter is copied into the response headers
			// without stripping CR/LF, so injected "Name: value" lines split
			// out as real response headers.
			Handler: func(w http.ResponseWriter, r *http.Request) {
				v := r.URL.Query().Get("view")
				// A vulnerable backend decodes the value when placing it into a
				// response header, turning %0d%0a into a real CR/LF split.
				if dec, err := url.QueryUnescape(v); err == nil {
					v = dec
				}
				if strings.ContainsAny(v, "\r\n") {
					for _, line := range crlfSplitRE.Split(v, -1) {
						name, val, ok := strings.Cut(line, ":")
						name = strings.TrimSpace(name)
						val = strings.TrimSpace(val)
						if ok && name != "" && val != "" {
							w.Header().Set(name, val)
						}
					}
				}
				w.Header().Set("Content-Language", crlfSplitRE.Split(v, 2)[0])
				fmt.Fprint(w, "ok")
			},
		},
		{
			ID: "crlf-safe", Path: "/page", Query: "view=en", InURLs: true,
			Expect: Expectation{Vulnerable: false, Class: "crlf"},
			// Safe (hard negative): CR/LF are stripped before the value is used,
			// and it is only echoed back HTML-escaped in the body. There is no
			// header injection (and no XSS) — but the marker string still appears
			// in the body, which must not be mistaken for header injection.
			Handler: func(w http.ResponseWriter, r *http.Request) {
				v := r.URL.Query().Get("view")
				safe := strings.NewReplacer("\r", "", "\n", "").Replace(v)
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				fmt.Fprintf(w, "<!doctype html><html><head><title>View</title></head><body>Viewing: %s</body></html>", html.EscapeString(safe))
			},
		},
	}
}
