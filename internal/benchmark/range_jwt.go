package benchmark

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

// JWT access-control modeling.
//
// jwt-access selects a SINGLE privileged target per run (the highest-scoring
// discovered path that answers 401/403 without a token) and then replays the
// user's JWT with forged variants — alg=none, signature stripped — against it.
// A CONFIRMED finding requires that the forged token be accepted (2xx, body
// matching the authenticated baseline) while the anonymous request is blocked.
//
// The user's JWT is supplied through the Authorization header context (see
// harness options): feeding it through the session cookie trips a token
// extraction edge case, whereas "Authorization: Bearer <jwt>" is extracted
// cleanly.
//
// Because the module probes only one global target, this class contributes a
// single vulnerable detection case. The discrimination that matters is inside
// the module: the forged token is only "accepted" when the endpoint skips
// signature verification, so detection genuinely depends on the vulnerability.

// benchJWTSecret signs the legitimate HS256 token. The vulnerable endpoint
// "forgets" to verify the signature for alg=none tokens; the safe behavior
// (always verify) is what the module's acceptance gate implicitly requires.
var benchJWTSecret = []byte("breachpilot-bench-hs256-secret")

// benchUserJWT is a valid HS256 token for user "alice", regenerated once.
var benchUserJWT = buildBenchJWT()

// benchUserAuthHeader is the Authorization header context handed to the user
// role so jwt-access can extract and mutate the token.
var benchUserAuthHeader = "Authorization: Bearer " + benchUserJWT

// benchAccountBody is returned for any accepted token, so the authenticated
// baseline and an accepted forgery hash identically.
const benchAccountBody = `{"account":"alice","balance":"$8,412.00","tier":"gold"}`

func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func b64urlDecode(s string) ([]byte, error) {
	if m := len(s) % 4; m > 0 {
		s += strings.Repeat("=", 4-m)
	}
	return base64.URLEncoding.DecodeString(s)
}

func hs256Sig(signingInput string, key []byte) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(signingInput))
	return b64url(mac.Sum(nil))
}

func buildBenchJWT() string {
	hB, _ := json.Marshal(map[string]any{"alg": "HS256", "typ": "JWT"})
	pB, _ := json.Marshal(map[string]any{"sub": "alice", "role": "user"})
	signingInput := b64url(hB) + "." + b64url(pB)
	return signingInput + "." + hs256Sig(signingInput, benchJWTSecret)
}

// jwtHeaderAlg returns the lowercased alg of a token, or "" if unparseable.
func jwtHeaderAlg(tok string) (string, bool) {
	parts := strings.Split(tok, ".")
	if len(parts) < 2 {
		return "", false
	}
	hB, err := b64urlDecode(parts[0])
	if err != nil {
		return "", false
	}
	var h map[string]any
	if json.Unmarshal(hB, &h) != nil {
		return "", false
	}
	alg, _ := h["alg"].(string)
	return strings.ToLower(strings.TrimSpace(alg)), true
}

// hs256Valid reports whether a 3-part HS256 token carries a correct signature.
func hs256Valid(tok string) bool {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 || parts[2] == "" {
		return false
	}
	return hmac.Equal([]byte(hs256Sig(parts[0]+"."+parts[1], benchJWTSecret)), []byte(parts[2]))
}

func bearerToken(r *http.Request) (string, bool) {
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if auth == "" || !strings.HasPrefix(auth, "Bearer ") {
		return "", false
	}
	return strings.TrimSpace(strings.TrimPrefix(auth, "Bearer ")), true
}

func jwtCases() []Case {
	return []Case{
		{
			ID: "jwt-vuln", Path: "/admin/account", InURLs: true,
			Expect: Expectation{Vulnerable: true, Class: "jwt", Modules: []string{"jwt-access"}},
			// Vulnerable: the endpoint trusts the JWT header's alg. For alg=none
			// it skips signature verification entirely, so a stripped-signature
			// forgery is accepted as a valid session.
			Handler: func(w http.ResponseWriter, r *http.Request) {
				tok, ok := bearerToken(r)
				if !ok {
					w.WriteHeader(http.StatusUnauthorized)
					fmt.Fprint(w, "missing token")
					return
				}
				alg, parsed := jwtHeaderAlg(tok)
				if !parsed {
					w.WriteHeader(http.StatusUnauthorized)
					fmt.Fprint(w, "bad token")
					return
				}
				switch {
				case alg == "none": // vulnerable: no signature required
				case alg == "hs256" && hs256Valid(tok): // legitimate session
				default:
					w.WriteHeader(http.StatusUnauthorized)
					fmt.Fprint(w, "invalid signature")
					return
				}
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprint(w, benchAccountBody)
			},
		},
	}
}
