// Package benchmark provides a self-contained "cyber range": an in-process
// HTTP server with endpoints that are deliberately vulnerable, paired with
// safe look-alikes that act as false-positive traps. Running the real exploit
// engine against the range and scoring its findings against the ground-truth
// labels here yields a measurable detection rate and, just as importantly, a
// false-positive rate per vulnerability class.
//
// The range is deterministic and has no external dependencies, so it runs in
// CI and doubles as a regression + false-positive suite. Add coverage by
// appending Cases to Catalog().
package benchmark

import (
	"fmt"
	"html"
	"math/big"
	"net/http"
	"regexp"
	"strings"
)

func mustCompile(expr string) *regexp.Regexp { return regexp.MustCompile(expr) }

// mulStr multiplies two decimal strings exactly (big.Int) and returns the
// product as a string, mirroring a template engine evaluating A*B.
func mulStr(a, b string) string {
	x, ok1 := new(big.Int).SetString(a, 10)
	y, ok2 := new(big.Int).SetString(b, 10)
	if !ok1 || !ok2 {
		return ""
	}
	return new(big.Int).Mul(x, y).String()
}

// Expectation is the ground truth for a range case.
type Expectation struct {
	// Vulnerable is true when at least one module is expected to report this
	// case; false marks a safe look-alike that every module must stay silent on.
	Vulnerable bool
	// Class is the vulnerability class label, e.g. "open-redirect", "xss".
	Class string
	// Modules lists the exploit module Name()s expected to fire for a
	// vulnerable case. Empty for safe cases.
	Modules []string
}

// Case is one range endpoint plus how it should be fed to the engine and what
// the engine is expected to conclude about it.
type Case struct {
	// ID is a short unique identifier used in the scorecard.
	ID string
	// Path is the URL path served by the range.
	Path string
	// Query, when set, is appended (without a leading "?") to this case's entry
	// in the URL corpus (rs.URLs.All) so query-driven modules can fuzz it.
	Query string
	// InLive adds this case's base URL to the live-hosts list (rs.Live).
	InLive bool
	// InURLs adds this case (Path+Query) to the URL corpus (rs.URLs.All).
	InURLs bool
	// InCORS marks this case as a passive CORS candidate (rs.Intel.CORSJSON).
	InCORS bool
	// Expect is the ground truth.
	Expect Expectation
	// Unscored marks a support endpoint that must be served and may seed the
	// recon inputs, but is not itself scored (e.g. a sibling object an
	// access-control probe cross-references). Findings may still map to it so
	// they are absorbed rather than counted as unmapped.
	Unscored bool
	// Handler serves the endpoint.
	Handler http.HandlerFunc
}

// openRedirectCanary is the host the open-redirect module uses by default; the
// vulnerable endpoints reflect it so detection fires.
const openRedirectCanary = "evil.breachpilot.internal"

// Catalog returns every range case. Vulnerable cases are paired with a safe
// counterpart wherever a realistic false-positive trap exists.
func Catalog() []Case {
	var cases []Case
	cases = append(cases, openRedirectCases()...)
	cases = append(cases, xssCases()...)
	cases = append(cases, sstiCases()...)
	cases = append(cases, lfiCases()...)
	cases = append(cases, corsCases()...)
	cases = append(cases, sqliCases()...)
	cases = append(cases, exposureCases()...)
	cases = append(cases, accessControlCases()...)
	cases = append(cases, ssrfCases()...)
	cases = append(cases, ssrfInbandCases()...)
	cases = append(cases, bypass403Cases()...)
	cases = append(cases, injectionCases()...)
	cases = append(cases, jwtCases()...)
	cases = append(cases, crlfCases()...)
	cases = append(cases, methodsCases()...)
	cases = append(cases, hostHeaderCases()...)
	cases = append(cases, graphqlCases()...)
	cases = append(cases, hppCases()...)
	return cases
}

// ---- SQL injection (error-based) -----------------------------------------

func sqliCases() []Case {
	const page = "<html><body><h1>%s</h1><p>Premium widget. In stock. Ships in 2 business days. SKU-%s.</p></body></html>"
	return []Case{
		{
			ID:     "sqli-vuln",
			Path:   "/product",
			Query:  "id=1",
			InURLs: true,
			Expect: Expectation{Vulnerable: true, Class: "sqli", Modules: []string{"sqliprober"}},
			// Vulnerable: a quote/backslash in `id` surfaces a raw SQL error,
			// exactly the signal error-based detection confirms on.
			Handler: func(w http.ResponseWriter, r *http.Request) {
				id := r.URL.Query().Get("id")
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				if strings.ContainsAny(id, "'\"\\") {
					fmt.Fprint(w, "<html><body>Database error: You have an error in your SQL syntax; "+
						"check the manual that corresponds to your MySQL server version near \"'\" at line 1</body></html>")
					return
				}
				n := leadingDigits(id)
				if n == "" {
					fmt.Fprint(w, "<html><body>Product not found</body></html>")
					return
				}
				fmt.Fprintf(w, page, "Product "+n, n)
			},
		},
		{
			ID:     "sqli-safe",
			Path:   "/item",
			Query:  "id=1",
			InURLs: true,
			Expect: Expectation{Vulnerable: false, Class: "sqli"},
			// Safe: parameterized lookup — non-numeric input yields a generic
			// not-found page and never leaks a database error.
			Handler: func(w http.ResponseWriter, r *http.Request) {
				id := r.URL.Query().Get("id")
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				if !isAllDigits(id) {
					fmt.Fprint(w, "<html><body>Item not found</body></html>")
					return
				}
				fmt.Fprintf(w, page, "Item "+id, id)
			},
		},
	}
}

// leadingDigits returns the leading run of ASCII digits in s (empty if none).
func leadingDigits(s string) string {
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	return s[:i]
}

// isAllDigits reports whether s is non-empty and all ASCII digits.
func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// ---- CORS misconfiguration -----------------------------------------------

func corsCases() []Case {
	return []Case{
		{
			ID:     "cors-vuln",
			Path:   "/api/data",
			InCORS: true,
			Expect: Expectation{Vulnerable: true, Class: "cors", Modules: []string{"cors-poc"}},
			// Vulnerable: reflects any Origin and allows credentials.
			Handler: func(w http.ResponseWriter, r *http.Request) {
				origin := r.Header.Get("Origin")
				if origin != "" {
					w.Header().Set("Access-Control-Allow-Origin", origin)
					w.Header().Set("Access-Control-Allow-Credentials", "true")
				}
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprint(w, `{"ok":true}`)
			},
		},
		{
			ID:     "cors-safe",
			Path:   "/api/public",
			InCORS: true,
			Expect: Expectation{Vulnerable: false, Class: "cors"},
			// Safe: allows only a single fixed, trusted origin (no reflection).
			Handler: func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Access-Control-Allow-Origin", "https://trusted.partner.example")
				w.Header().Set("Access-Control-Allow-Credentials", "true")
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprint(w, `{"ok":true}`)
			},
		},
	}
}

// ---- server-side template injection --------------------------------------

var mulRE = mustCompile(`(\d{3,})\s*\*\s*(\d{3,})`)

func sstiCases() []Case {
	return []Case{
		{
			ID:     "ssti-vuln",
			Path:   "/render",
			Query:  "name=guest",
			InURLs: true,
			Expect: Expectation{Vulnerable: true, Class: "ssti", Modules: []string{"sstiprober"}},
			// Vulnerable: evaluates a multiplication embedded in any template
			// delimiter, and does NOT echo raw non-template input (so the
			// module's control probe confirms server-side evaluation).
			Handler: func(w http.ResponseWriter, r *http.Request) {
				name := r.URL.Query().Get("name")
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				if mm := mulRE.FindStringSubmatch(name); mm != nil {
					fmt.Fprintf(w, "<html><body>Hello, %s</body></html>", mulStr(mm[1], mm[2]))
					return
				}
				fmt.Fprint(w, "<html><body>Hello, guest</body></html>")
			},
		},
		{
			ID:     "ssti-safe",
			Path:   "/welcome",
			Query:  "name=guest",
			InURLs: true,
			Expect: Expectation{Vulnerable: false, Class: "ssti"},
			// Safe: treats the parameter as literal text (HTML-escaped); never
			// evaluates template expressions.
			Handler: func(w http.ResponseWriter, r *http.Request) {
				name := r.URL.Query().Get("name")
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				fmt.Fprintf(w, "<html><body>Hello, %s</body></html>", html.EscapeString(name))
			},
		},
	}
}

// ---- local file inclusion -------------------------------------------------

func lfiCases() []Case {
	const passwd = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
	return []Case{
		{
			ID:     "lfi-vuln",
			Path:   "/download",
			Query:  "file=welcome.txt",
			InURLs: true,
			Expect: Expectation{Vulnerable: true, Class: "lfi", Modules: []string{"lfi"}},
			// Vulnerable: path-traversal to /etc/passwd is honored.
			Handler: func(w http.ResponseWriter, r *http.Request) {
				file := r.URL.Query().Get("file")
				if strings.Contains(file, "etc/passwd") || strings.Contains(file, "etc\\passwd") {
					w.Header().Set("Content-Type", "text/plain")
					fmt.Fprint(w, passwd)
					return
				}
				w.Header().Set("Content-Type", "text/plain")
				fmt.Fprint(w, "welcome to the download center")
			},
		},
		{
			ID:     "lfi-safe",
			Path:   "/readme",
			Query:  "file=welcome.txt",
			InURLs: true,
			Expect: Expectation{Vulnerable: false, Class: "lfi"},
			// Safe: serves only from a fixed allow-list; traversal is rejected.
			Handler: func(w http.ResponseWriter, r *http.Request) {
				file := r.URL.Query().Get("file")
				w.Header().Set("Content-Type", "text/plain")
				switch file {
				case "welcome.txt", "help.txt":
					fmt.Fprint(w, "welcome to the help center")
				default:
					w.WriteHeader(http.StatusForbidden)
					fmt.Fprint(w, "access denied")
				}
			},
		},
	}
}

// ---- reflected XSS -------------------------------------------------------

func xssCases() []Case {
	return []Case{
		{
			ID:     "xss-vuln",
			Path:   "/search",
			Query:  "q=test",
			InURLs: true,
			Expect: Expectation{Vulnerable: true, Class: "xss", Modules: []string{"rxss"}},
			// Vulnerable: reflects `q` verbatim into an HTML response.
			Handler: func(w http.ResponseWriter, r *http.Request) {
				q := r.URL.Query().Get("q")
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				fmt.Fprintf(w, "<html><body><h1>Search</h1><p>Results for: %s</p></body></html>", q)
			},
		},
		{
			ID:     "xss-safe",
			Path:   "/find",
			Query:  "q=test",
			InURLs: true,
			Expect: Expectation{Vulnerable: false, Class: "xss"},
			// Safe: reflects `q` but HTML-encodes it, so payloads can't break out.
			Handler: func(w http.ResponseWriter, r *http.Request) {
				q := r.URL.Query().Get("q")
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				fmt.Fprintf(w, "<html><body><h1>Find</h1><p>Results for: %s</p></body></html>", html.EscapeString(q))
			},
		},
	}
}

// ---- open redirect -------------------------------------------------------

func openRedirectCases() []Case {
	return []Case{
		{
			ID:     "openredirect-vuln",
			Path:   "/login",
			Query:  "next=/dashboard",
			InURLs: true,
			Expect: Expectation{Vulnerable: true, Class: "open-redirect", Modules: []string{"open-redirect"}},
			// Vulnerable: reflects the `next` parameter straight into Location.
			Handler: func(w http.ResponseWriter, r *http.Request) {
				next := r.URL.Query().Get("next")
				if next == "" {
					next = "/dashboard"
				}
				w.Header().Set("Location", next)
				w.WriteHeader(http.StatusFound)
			},
		},
		{
			ID:     "openredirect-safe",
			Path:   "/account",
			Query:  "next=/dashboard",
			InURLs: true,
			Expect: Expectation{Vulnerable: false, Class: "open-redirect"},
			// Safe: only honors same-site relative targets; anything absolute or
			// protocol-relative is discarded in favor of a fixed local path.
			Handler: func(w http.ResponseWriter, r *http.Request) {
				next := r.URL.Query().Get("next")
				if !isSafeRelative(next) {
					next = "/dashboard"
				}
				w.Header().Set("Location", next)
				w.WriteHeader(http.StatusFound)
			},
		},
	}
}

// isSafeRelative reports whether target is a same-site relative path (no host,
// no scheme, not protocol-relative, no backslash tricks).
func isSafeRelative(target string) bool {
	t := strings.TrimSpace(target)
	if t == "" {
		return false
	}
	if !strings.HasPrefix(t, "/") {
		return false
	}
	// Reject protocol-relative ("//host") and backslash confusions ("/\\host").
	if strings.HasPrefix(t, "//") || strings.HasPrefix(t, "/\\") {
		return false
	}
	if strings.Contains(t, "://") {
		return false
	}
	return true
}

// NewHandler builds the range's HTTP handler from a catalog. It dispatches on
// an exact path match first, then on a longest-prefix match (so path-appended
// probes such as "/redirect/https://evil/" reach the "/redirect" handler),
// and otherwise returns a neutral 404.
func NewHandler(cases []Case) http.Handler {
	exact := make(map[string]http.HandlerFunc, len(cases))
	var prefixes []Case
	for _, c := range cases {
		if c.Handler == nil {
			continue
		}
		exact[c.Path] = c.Handler
		prefixes = append(prefixes, c)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if h, ok := exact[r.URL.Path]; ok {
			h(w, r)
			return
		}
		// Longest-prefix fallback for path-appended probes.
		var best Case
		bestLen := -1
		for _, c := range prefixes {
			p := strings.TrimSuffix(c.Path, "/")
			if p != "" && strings.HasPrefix(r.URL.Path, p+"/") && len(p) > bestLen {
				best = c
				bestLen = len(p)
			}
		}
		if bestLen >= 0 {
			best.Handler(w, r)
			return
		}
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprint(w, "not found")
	})
}
