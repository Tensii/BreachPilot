package benchmark

import (
	"fmt"
	"net/http"
	"strings"
)

// Access-control classes (IDOR) are driven through the real dual-user auth
// contexts the engine supports: the harness supplies a "user" and an "admin"
// session cookie, and the idor-size module compares how an object responds
// across anon/user/admin roles.
//
// Auth model for the range:
//   - no session cookie        -> anonymous
//   - Cookie: session=user-alice  -> authenticated low-priv user "alice"
//   - Cookie: session=admin-root  -> authenticated admin
//
// The cookie values are also exported for the harness to wire into
// exploit.Options (AuthUserCookie / AuthAdminCookie).

const (
	benchUserCookie  = "session=user-alice"
	benchAdminCookie = "session=admin-root"
)

// acRole classifies a request by its session cookie.
func acRole(r *http.Request) string {
	if c, err := r.Cookie("session"); err == nil {
		switch strings.TrimSpace(c.Value) {
		case "user-alice":
			return "user"
		case "admin-root":
			return "admin"
		}
	}
	return "anon"
}

// lastPathSeg returns the final non-empty path segment (the object id).
func lastPathSeg(p string) string {
	p = strings.Trim(p, "/")
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		return p[i+1:]
	}
	return p
}

// orderBodies holds distinct per-object payloads so a cross-object read is
// clearly a different record (drives the module's body-differential).
var orderBodies = map[string]string{
	"1001": `{"order_id":"1001","owner":"alice","email":"alice@example.com","total":42.50,"items":["keyboard","mouse"],"ship_to":"123 Maple St"}`,
	"1002": `{"order_id":"1002","owner":"bob","email":"bob@example.com","total":1999.00,"items":["laptop","dock","usb-c cable","sleeve","warranty"],"ship_to":"987 Oak Ave"}`,
	"2001": `{"order_id":"2001","owner":"alice","email":"alice@example.com","total":19.99,"items":["notebook"],"ship_to":"123 Maple St"}`,
	"9999": `{"order_id":"9999","owner":"carol","email":"carol@example.com","total":5000.00,"items":["server","rack","ups"],"ship_to":"1 Corp Plaza"}`,
}

func writeOrder(w http.ResponseWriter, id string) {
	body, ok := orderBodies[id]
	if !ok {
		body = fmt.Sprintf(`{"order_id":%q,"owner":"unknown","total":0,"items":[]}`, id)
	}
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprint(w, body)
}

// accessControlCases returns the IDOR range cases.
func accessControlCases() []Case {
	// Ownership map for the safe endpoint: alice owns ONLY 2001. Every other id
	// (including the order ids from the vulnerable endpoint) belongs to someone
	// else, so a cross-object read as "user" must be refused.
	ownerOf := map[string]string{"2001": "alice"}

	return []Case{
		{
			ID: "idor-vuln-1001", Path: "/api/orders/1001", InURLs: true,
			Expect: Expectation{Vulnerable: true, Class: "idor", Modules: []string{"idor-size"}},
			// Vulnerable: authenticated users may read ANY order id — no
			// ownership check. Anonymous access is blocked (so anon != user),
			// and a low-priv user sees the same victim record as an admin:
			// a textbook confirmed IDOR.
			Handler: func(w http.ResponseWriter, r *http.Request) {
				if acRole(r) == "anon" {
					w.WriteHeader(http.StatusUnauthorized)
					fmt.Fprint(w, `{"error":"authentication required"}`)
					return
				}
				writeOrder(w, lastPathSeg(r.URL.Path))
			},
		},
		{
			// Second object so the engine's object graph has a sibling id to
			// cross-reference (user reads 1002 while authenticated as 1001's owner).
			// Unscored: it only needs to be served and discoverable.
			ID: "idor-vuln-1002", Path: "/api/orders/1002", InURLs: true, Unscored: true,
			Expect: Expectation{Class: "idor"},
			Handler: func(w http.ResponseWriter, r *http.Request) {
				if acRole(r) == "anon" {
					w.WriteHeader(http.StatusUnauthorized)
					fmt.Fprint(w, `{"error":"authentication required"}`)
					return
				}
				writeOrder(w, lastPathSeg(r.URL.Path))
			},
		},
		{
			ID: "idor-safe", Path: "/api/myorders/2001", InURLs: true,
			Expect: Expectation{Vulnerable: false, Class: "idor"},
			// Safe (hard negative): IDOR-shaped (numeric id, auth-gated) but the
			// server enforces ownership — a low-priv user may read only their own
			// records; any other id returns 403. The differential must NOT flag it.
			Handler: func(w http.ResponseWriter, r *http.Request) {
				role := acRole(r)
				if role == "anon" {
					w.WriteHeader(http.StatusUnauthorized)
					fmt.Fprint(w, `{"error":"authentication required"}`)
					return
				}
				id := lastPathSeg(r.URL.Path)
				if role == "user" && ownerOf[id] != "alice" {
					w.WriteHeader(http.StatusForbidden)
					fmt.Fprint(w, `{"error":"forbidden: not your resource"}`)
					return
				}
				writeOrder(w, id)
			},
		},
	}
}
