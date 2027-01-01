package benchmark

import (
	"fmt"
	"io"
	"net/http"
	"regexp"
)

// Command injection and XXE are confirmed through the same OOB pipeline as
// blind SSRF: the module injects a payload carrying a generated callback URL,
// the vulnerable endpoint "executes"/"parses" it and performs the callback,
// and the engine's OOB sweep correlates the hit into a CONFIRMED finding.
//
// Each vulnerable handler triggers the callback ONLY for its own module's
// probe shape (shell metacharacters for cmdinject, an XML external entity for
// XXE), so a callback is always attributed to the right module.

// embeddedURLRE extracts the first http(s) URL embedded in a larger string
// (e.g. a shell payload or an XML entity declaration).
var embeddedURLRE = regexp.MustCompile(`https?://[^\s"'<>)#]+`)

// shellMetaRE recognizes the shell break-out forms the cmdinject OOB variants
// use to chain a callback command.
var shellMetaRE = regexp.MustCompile("[;|&$`]|\\bcurl\\b|\\bwget\\b|\\bnslookup\\b|powershell|certutil")

// safeHostRE matches a plain, non-injectable host/IP token.
var safeHostRE = regexp.MustCompile(`^[A-Za-z0-9.\-:]+$`)

// fetchEmbeddedURL pulls the first http(s) URL out of s and fetches it,
// modeling a backend command/parser that reaches the attacker's callback.
func fetchEmbeddedURL(s string) {
	if m := embeddedURLRE.FindString(s); m != "" {
		ssrfFetch(m)
	}
}

func injectionCases() []Case {
	return []Case{
		// ---- OS command injection (OOB-confirmed) -----------------------
		{
			ID: "cmdi-vuln", Path: "/diag", Query: "host=127.0.0.1", InURLs: true,
			Expect: Expectation{Vulnerable: true, Class: "cmdi", Modules: []string{"cmdinject"}},
			// Vulnerable: the host parameter is concatenated into a shell command,
			// so shell metacharacters break out and the chained callback runs.
			Handler: func(w http.ResponseWriter, r *http.Request) {
				host := r.URL.Query().Get("host")
				if shellMetaRE.MatchString(host) {
					fetchEmbeddedURL(host)
				}
				w.Header().Set("Content-Type", "text/plain; charset=utf-8")
				fmt.Fprint(w, "PING request accepted\n")
			},
		},
		{
			ID: "cmdi-safe", Path: "/ping", Query: "host=127.0.0.1", InURLs: true,
			Expect: Expectation{Vulnerable: false, Class: "cmdi"},
			// Safe (hard negative): the host is strictly validated and passed to a
			// library call with no shell — injection payloads are rejected and
			// never executed, so there is no callback and no timing/indicator leak.
			Handler: func(w http.ResponseWriter, r *http.Request) {
				host := r.URL.Query().Get("host")
				if !safeHostRE.MatchString(host) {
					w.WriteHeader(http.StatusBadRequest)
					fmt.Fprint(w, "invalid host parameter\n")
					return
				}
				w.Header().Set("Content-Type", "text/plain; charset=utf-8")
				fmt.Fprint(w, "PING request accepted\n")
			},
		},

		// ---- XXE (OOB-confirmed) ----------------------------------------
		{
			ID: "xxe-vuln", Path: "/xml/parse", InURLs: true,
			Expect: Expectation{Vulnerable: true, Class: "xxe", Modules: []string{"xxeinjection"}},
			// Vulnerable: the XML parser resolves external entities, so a SYSTEM
			// entity pointing at the callback URL is fetched server-side.
			Handler: func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
				_ = r.Body.Close()
				fetchEmbeddedURL(string(body))
				w.Header().Set("Content-Type", "application/xml")
				fmt.Fprint(w, "<response>ok</response>")
			},
		},
		{
			ID: "xxe-safe", Path: "/xml/strict", InURLs: true,
			Expect: Expectation{Vulnerable: false, Class: "xxe"},
			// Safe (hard negative): the parser is hardened (DOCTYPE/external
			// entities disabled), so nothing is resolved or fetched.
			Handler: func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 1<<20))
				_ = r.Body.Close()
				w.Header().Set("Content-Type", "application/xml")
				fmt.Fprint(w, "<response>ok</response>")
			},
		},
	}
}
