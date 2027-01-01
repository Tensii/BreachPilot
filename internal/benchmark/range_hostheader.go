package benchmark

import (
	"fmt"
	"net/http"
	"strings"
)

// Host header injection (hostheader) is host-level: for each live host the
// module sends a GET with a client-controlled host header (Host,
// X-Forwarded-Host, Forwarded, ...) set to an attacker value and confirms the
// bug if that value is reflected into the response body or a response header.
//
// The vulnerable host builds page URLs from client-supplied host headers, so
// the attacker host is reflected. The safe host uses a fixed canonical host and
// ignores those headers.

func hostHeaderCases() []Case {
	return []Case{
		{
			ID: "hosthdr-vuln", Path: "/vh-hosthdr-vuln", InLive: true,
			Expect: Expectation{Vulnerable: true, Class: "host-header", Modules: []string{"hostheader"}},
			// Vulnerable: reflects client-supplied host headers into absolute URLs
			// in the page, so an injected host appears in the response.
			Handler: func(w http.ResponseWriter, r *http.Request) {
				setSecHeaders(w)
				var hostish strings.Builder
				hostish.WriteString(r.Host)
				for k, vals := range r.Header {
					lk := strings.ToLower(k)
					if strings.Contains(lk, "host") || strings.Contains(lk, "forwarded") {
						for _, v := range vals {
							hostish.WriteString(" ")
							hostish.WriteString(v)
						}
					}
				}
				eff := strings.Fields(hostish.String() + " " + r.Host)[0]
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				fmt.Fprintf(w,
					"<!doctype html><html><head><title>Acme</title>"+
						"<link rel=\"canonical\" href=\"https://%s/\"></head>"+
						"<body>seen-hosts: %s <a href=\"https://%s/login\">login</a></body></html>",
					eff, escapeAngles(hostish.String()), eff)
			},
		},
		{
			ID: "hosthdr-safe", Path: "/vh-hosthdr-safe", InLive: true,
			Expect: Expectation{Vulnerable: false, Class: "host-header"},
			// Safe (hard negative): fixed canonical host; client host headers are
			// ignored, so nothing attacker-controlled is reflected.
			Handler: spaCatchAllHandler,
		},
	}
}

// escapeAngles neutralizes angle brackets so the reflected host string can't
// become markup (the reflection itself is what hostheader looks for).
func escapeAngles(s string) string {
	return strings.NewReplacer("<", "&lt;", ">", "&gt;").Replace(s)
}
