// File: internal/scoring/cvss.go
package riskscoring

import (
	"fmt"
	"math"
	"strings"
)

// CVSS 3.1 metric enumerations

type AttackVector string
type AttackComplexity string
type PrivilegesRequired string
type UserInteraction string
type Scope string
type Impact string

const (
	AVNetwork         AttackVector = "N"
	AVAdjacentNetwork AttackVector = "A"
	AVLocal           AttackVector = "L"
	AVPhysical        AttackVector = "P"

	ACLow  AttackComplexity = "L"
	ACHigh AttackComplexity = "H"

	PRNone PrivilegesRequired = "N"
	PRLow  PrivilegesRequired = "L"
	PRHigh PrivilegesRequired = "H"

	UINone     UserInteraction = "N"
	UIRequired UserInteraction = "R"

	ScopeUnchanged Scope = "U"
	ScopeChanged   Scope = "C"

	ImpactNone Impact = "N"
	ImpactLow  Impact = "L"
	ImpactHigh Impact = "H"
)

// CVSSVector holds the eight CVSS 3.1 base metrics.
type CVSSVector struct {
	AttackVector          AttackVector
	AttackComplexity      AttackComplexity
	PrivilegesRequired    PrivilegesRequired
	UserInteraction       UserInteraction
	Scope                 Scope
	ConfidentialityImpact Impact
	IntegrityImpact       Impact
	AvailabilityImpact    Impact
}

// moduleDefaultVectors defines the representative CVSS 3.1 base vector for each
// BreachPilot module, keyed by the module's Name(). Used when a finding does
// not carry its own explicit vector. Tuned to the typical real-world severity
// of each vulnerability class so the reported CVSS is defensible on HackerOne
// and Bugcrowd. A module not listed here falls back to a severity-derived
// vector (see severityVector), so coverage never silently collapses to one
// generic score.
//
// Field order is positional: AV, AC, PR, UI, Scope, C, I, A.
var moduleDefaultVectors = map[string]CVSSVector{
	// --- injection / RCE (critical-to-high) ---
	"cmdinject":          {AVNetwork, ACLow, PRNone, UINone, ScopeChanged, ImpactHigh, ImpactHigh, ImpactHigh},   // ~10.0 OS command execution
	"deserialization":    {AVNetwork, ACHigh, PRNone, UINone, ScopeChanged, ImpactHigh, ImpactHigh, ImpactHigh},  // ~9.0 insecure deserialization -> RCE
	"upload-abuse":       {AVNetwork, ACLow, PRLow, UINone, ScopeChanged, ImpactHigh, ImpactHigh, ImpactHigh},    // ~9.9 webshell upload
	"sstiprober":         {AVNetwork, ACLow, PRNone, UINone, ScopeUnchanged, ImpactHigh, ImpactHigh, ImpactHigh}, // ~9.8 SSTI -> RCE
	"sqliprober":         {AVNetwork, ACLow, PRNone, UINone, ScopeUnchanged, ImpactHigh, ImpactHigh, ImpactNone}, // ~9.1 SQLi
	"rsql-injection":     {AVNetwork, ACLow, PRNone, UINone, ScopeUnchanged, ImpactHigh, ImpactHigh, ImpactNone}, // ~9.1
	"advanced-injection": {AVNetwork, ACLow, PRNone, UINone, ScopeUnchanged, ImpactHigh, ImpactHigh, ImpactNone}, // ~9.1
	"ldapinject":         {AVNetwork, ACLow, PRNone, UINone, ScopeUnchanged, ImpactHigh, ImpactLow, ImpactNone},  // ~8.2
	"xxeinjection":       {AVNetwork, ACLow, PRNone, UINone, ScopeUnchanged, ImpactHigh, ImpactLow, ImpactLow},   // ~8.6 file read / SSRF
	"smuggling":          {AVNetwork, ACHigh, PRNone, UINone, ScopeChanged, ImpactHigh, ImpactHigh, ImpactLow},   // ~9.0 request smuggling
	"lfi":                {AVNetwork, ACLow, PRNone, UINone, ScopeUnchanged, ImpactHigh, ImpactLow, ImpactNone},  // ~8.2 local file inclusion
	"graphql-abuse":      {AVNetwork, ACLow, PRNone, UINone, ScopeUnchanged, ImpactHigh, ImpactLow, ImpactNone},  // ~8.2

	// --- XSS (client-side) ---
	"rxss":    {AVNetwork, ACLow, PRNone, UIRequired, ScopeChanged, ImpactLow, ImpactLow, ImpactNone}, // ~6.1 reflected XSS
	"dom-xss": {AVNetwork, ACLow, PRNone, UIRequired, ScopeChanged, ImpactLow, ImpactLow, ImpactNone}, // ~6.1 DOM XSS

	// --- access control / auth ---
	"auth-bypass":    {AVNetwork, ACLow, PRNone, UINone, ScopeUnchanged, ImpactHigh, ImpactHigh, ImpactNone}, // ~9.1 authn/authz bypass
	"jwt-access":     {AVNetwork, ACLow, PRNone, UINone, ScopeUnchanged, ImpactHigh, ImpactHigh, ImpactNone}, // ~9.1 JWT forgery
	"mass-assign":    {AVNetwork, ACLow, PRLow, UINone, ScopeUnchanged, ImpactHigh, ImpactHigh, ImpactNone},  // ~8.1 mass assignment
	"privilege-path": {AVNetwork, ACLow, PRLow, UINone, ScopeUnchanged, ImpactHigh, ImpactHigh, ImpactNone},  // ~8.1 privilege escalation
	"idor-size":      {AVNetwork, ACLow, PRLow, UINone, ScopeUnchanged, ImpactHigh, ImpactLow, ImpactNone},   // ~7.1 IDOR
	"idor-playbook":  {AVNetwork, ACLow, PRLow, UINone, ScopeUnchanged, ImpactHigh, ImpactLow, ImpactNone},   // ~7.1 IDOR
	"businesslogic":  {AVNetwork, ACLow, PRLow, UINone, ScopeUnchanged, ImpactLow, ImpactHigh, ImpactNone},   // ~6.5 business logic abuse
	"session-abuse":  {AVNetwork, ACHigh, PRNone, UIRequired, ScopeUnchanged, ImpactHigh, ImpactLow, ImpactNone}, // ~5.9 session fixation
	"race-condition": {AVNetwork, ACHigh, PRLow, UINone, ScopeUnchanged, ImpactLow, ImpactHigh, ImpactNone},  // ~5.9 TOCTOU
	"authpolicy":     {AVNetwork, ACLow, PRNone, UINone, ScopeUnchanged, ImpactLow, ImpactNone, ImpactNone},  // ~5.3 weak policy / user enum
	"saml-probe":     {AVNetwork, ACHigh, PRNone, UINone, ScopeUnchanged, ImpactHigh, ImpactLow, ImpactNone}, // ~7.1

	// --- SSRF / redirect / CORS / host / header ---
	"ssrf-prober":           {AVNetwork, ACLow, PRNone, UINone, ScopeChanged, ImpactHigh, ImpactLow, ImpactNone},   // ~9.3 SSRF
	"open-redirect":         {AVNetwork, ACLow, PRNone, UIRequired, ScopeUnchanged, ImpactLow, ImpactNone, ImpactNone}, // ~4.3
	"cors-poc":              {AVNetwork, ACLow, PRNone, UIRequired, ScopeChanged, ImpactHigh, ImpactNone, ImpactNone},  // ~6.8 credentialed cross-origin read
	"hostheader":            {AVNetwork, ACLow, PRNone, UIRequired, ScopeUnchanged, ImpactLow, ImpactLow, ImpactNone}, // ~6.1 host header / reset poisoning
	"crlf-injection":        {AVNetwork, ACLow, PRNone, UIRequired, ScopeUnchanged, ImpactLow, ImpactLow, ImpactNone}, // ~6.1
	"hpp":                   {AVNetwork, ACLow, PRNone, UINone, ScopeUnchanged, ImpactLow, ImpactNone, ImpactNone},    // ~5.3 param pollution
	"http-method-tampering": {AVNetwork, ACLow, PRLow, UINone, ScopeUnchanged, ImpactLow, ImpactLow, ImpactNone},     // ~5.4
	"security-headers":      {AVNetwork, ACHigh, PRNone, UIRequired, ScopeUnchanged, ImpactLow, ImpactNone, ImpactNone}, // ~3.1
	"csp-audit":             {AVNetwork, ACHigh, PRNone, UIRequired, ScopeUnchanged, ImpactLow, ImpactNone, ImpactNone}, // ~3.1
	"cookie-security":       {AVNetwork, ACHigh, PRNone, UIRequired, ScopeUnchanged, ImpactLow, ImpactLow, ImpactNone}, // ~3.7
	"tls-audit":             {AVNetwork, ACHigh, PRNone, UINone, ScopeUnchanged, ImpactLow, ImpactNone, ImpactNone},  // ~3.7
	"cryptoaudit":           {AVNetwork, ACHigh, PRNone, UINone, ScopeUnchanged, ImpactLow, ImpactNone, ImpactNone},  // ~3.7

	// --- info disclosure / secrets ---
	"secrets-validator": {AVNetwork, ACLow, PRNone, UINone, ScopeUnchanged, ImpactHigh, ImpactNone, ImpactNone}, // ~7.5 live secret
	"exposed-files":     {AVNetwork, ACLow, PRNone, UINone, ScopeUnchanged, ImpactHigh, ImpactNone, ImpactNone}, // ~7.5 .git/.env exposure
	"token-leakage":     {AVNetwork, ACLow, PRNone, UIRequired, ScopeUnchanged, ImpactHigh, ImpactNone, ImpactNone}, // ~6.5
	"info-disclosure":   {AVNetwork, ACLow, PRNone, UINone, ScopeUnchanged, ImpactLow, ImpactNone, ImpactNone},  // ~5.3
	"js-endpoints":      {AVNetwork, ACLow, PRNone, UINone, ScopeUnchanged, ImpactLow, ImpactNone, ImpactNone},  // ~5.3
	"api-surface":       {AVNetwork, ACLow, PRNone, UINone, ScopeUnchanged, ImpactLow, ImpactNone, ImpactNone},  // ~5.3
	"admin-surface":     {AVNetwork, ACLow, PRNone, UINone, ScopeUnchanged, ImpactLow, ImpactNone, ImpactNone},  // ~5.3 (refined by overrides)
	"http-response":     {AVNetwork, ACLow, PRNone, UINone, ScopeUnchanged, ImpactLow, ImpactNone, ImpactNone},  // ~5.3

	// --- takeover / infra ---
	"subdomain-takeover": {AVNetwork, ACLow, PRNone, UINone, ScopeChanged, ImpactHigh, ImpactHigh, ImpactNone}, // ~9.1
	"ratelimit":          {AVNetwork, ACLow, PRNone, UINone, ScopeUnchanged, ImpactNone, ImpactNone, ImpactLow}, // ~5.3 missing rate limit
	"port-service":       {AVNetwork, ACLow, PRNone, UINone, ScopeUnchanged, ImpactLow, ImpactNone, ImpactNone}, // ~5.3

	// Fallback for unknown modules (also see severityVector).
	"_default": {
		AVNetwork, ACLow, PRNone, UINone, ScopeUnchanged,
		ImpactLow, ImpactNone, ImpactNone,
	},
}

// severityVector returns a canonical CVSS 3.1 base vector anchored to a
// module's self-reported severity. It is used for modules without an explicit
// entry in moduleDefaultVectors (e.g. nuclei-triage, whose severity comes from
// the matched template), so their CVSS tracks the reported severity instead of
// collapsing to one generic score.
func severityVector(rawSeverity string) (CVSSVector, bool) {
	switch strings.ToUpper(strings.TrimSpace(rawSeverity)) {
	case "CRITICAL":
		return CVSSVector{AVNetwork, ACLow, PRNone, UINone, ScopeUnchanged, ImpactHigh, ImpactHigh, ImpactNone}, true // ~9.1
	case "HIGH":
		return CVSSVector{AVNetwork, ACLow, PRNone, UINone, ScopeUnchanged, ImpactHigh, ImpactNone, ImpactNone}, true // ~7.5
	case "MEDIUM":
		return CVSSVector{AVNetwork, ACLow, PRNone, UINone, ScopeUnchanged, ImpactLow, ImpactNone, ImpactNone}, true // ~5.3
	case "LOW":
		return CVSSVector{AVNetwork, ACHigh, PRNone, UIRequired, ScopeUnchanged, ImpactLow, ImpactNone, ImpactNone}, true // ~3.1
	case "INFO", "INFORMATIONAL", "NONE":
		return CVSSVector{AVNetwork, ACLow, PRNone, UINone, ScopeUnchanged, ImpactNone, ImpactNone, ImpactNone}, true // 0.0
	}
	return CVSSVector{}, false
}

// resolveVector returns the CVSSVector for a ScoreInput, merging explicit
// per-finding fields over the module defaults. Zero-value fields are treated
// as "use module default".
func resolveVector(input ScoreInput) CVSSVector {
	base, ok := moduleDefaultVectors[input.Module]
	if !ok {
		// Unknown module: anchor to the self-reported severity when present,
		// otherwise fall back to the generic default.
		if sv, sok := severityVector(input.RawSeverity); sok {
			base = sv
		} else {
			base = moduleDefaultVectors["_default"]
		}
	}

	// Override with explicit per-finding values when non-zero
	if input.AttackVector != "" {
		base.AttackVector = input.AttackVector
	}
	if input.AttackComplexity != "" {
		base.AttackComplexity = input.AttackComplexity
	}
	if input.PrivilegesRequired != "" {
		base.PrivilegesRequired = input.PrivilegesRequired
	}
	if input.UserInteraction != "" {
		base.UserInteraction = input.UserInteraction
	}
	if input.Scope != "" {
		base.Scope = input.Scope
	}
	if input.ConfidentialityImpact != "" {
		base.ConfidentialityImpact = input.ConfidentialityImpact
	}
	if input.IntegrityImpact != "" {
		base.IntegrityImpact = input.IntegrityImpact
	}
	if input.AvailabilityImpact != "" {
		base.AvailabilityImpact = input.AvailabilityImpact
	}

	return base
}

// computeCVSS implements the CVSS 3.1 base score formula as specified by FIRST.
// Reference: https://www.first.org/cvss/v3.1/specification-document
func computeCVSS(v CVSSVector) float64 {
	// Impact sub-score coefficients
	iscBase := 1 - (1-impactScore(v.ConfidentialityImpact))*
		(1-impactScore(v.IntegrityImpact))*
		(1-impactScore(v.AvailabilityImpact))

	var isc float64
	if v.Scope == ScopeUnchanged {
		isc = 6.42 * iscBase
	} else {
		isc = 7.52*(iscBase-0.029) - 3.25*math.Pow(iscBase-0.02, 15)
	}

	// Exploitability sub-score
	esc := 8.22 *
		avScore(v.AttackVector) *
		acScore(v.AttackComplexity) *
		prScore(v.PrivilegesRequired, v.Scope) *
		uiScore(v.UserInteraction)

	// Base score
	if isc <= 0 {
		return 0.0
	}

	var raw float64
	if v.Scope == ScopeUnchanged {
		raw = math.Min(isc+esc, 10)
	} else {
		raw = math.Min(1.08*(isc+esc), 10)
	}

	// Round up to nearest 0.1 per CVSS spec
	return roundUp(raw)
}

// roundUp rounds to the nearest 0.1, always rounding up (CVSS 3.1 spec requirement).
func roundUp(v float64) float64 {
	return math.Ceil(v*10) / 10
}

// Metric numeric coefficients per CVSS 3.1 spec

func avScore(av AttackVector) float64 {
	switch av {
	case AVNetwork:
		return 0.85
	case AVAdjacentNetwork:
		return 0.62
	case AVLocal:
		return 0.55
	case AVPhysical:
		return 0.20
	default:
		return 0.85
	}
}

func acScore(ac AttackComplexity) float64 {
	switch ac {
	case ACLow:
		return 0.77
	case ACHigh:
		return 0.44
	default:
		return 0.77
	}
}

func prScore(pr PrivilegesRequired, scope Scope) float64 {
	// PR coefficients differ depending on whether scope is changed
	if scope == ScopeChanged {
		switch pr {
		case PRNone:
			return 0.85
		case PRLow:
			return 0.68
		case PRHigh:
			return 0.50
		}
	}
	switch pr {
	case PRNone:
		return 0.85
	case PRLow:
		return 0.62
	case PRHigh:
		return 0.27
	default:
		return 0.85
	}
}

func uiScore(ui UserInteraction) float64 {
	switch ui {
	case UINone:
		return 0.85
	case UIRequired:
		return 0.62
	default:
		return 0.85
	}
}

func impactScore(i Impact) float64 {
	switch i {
	case ImpactNone:
		return 0.00
	case ImpactLow:
		return 0.22
	case ImpactHigh:
		return 0.56
	default:
		return 0.00
	}
}

// VectorString renders a CVSSVector as the canonical CVSS 3.1 base-metric
// string, e.g. "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N".
func VectorString(v CVSSVector) string {
	return fmt.Sprintf("CVSS:3.1/AV:%s/AC:%s/PR:%s/UI:%s/S:%s/C:%s/I:%s/A:%s",
		v.AttackVector, v.AttackComplexity, v.PrivilegesRequired, v.UserInteraction,
		v.Scope, v.ConfidentialityImpact, v.IntegrityImpact, v.AvailabilityImpact)
}

// SeverityRating maps a CVSS 3.1 base score to its qualitative rating, per the
// FIRST specification.
func SeverityRating(score float64) string {
	switch {
	case score <= 0.0:
		return "None"
	case score < 4.0:
		return "Low"
	case score < 7.0:
		return "Medium"
	case score < 9.0:
		return "High"
	default:
		return "Critical"
	}
}

// CVSS is a computed CVSS 3.1 base result for a finding.
type CVSS struct {
	BaseScore float64 `json:"base_score"`
	Vector    string  `json:"vector"`
	Rating    string  `json:"rating"`
}

// CVSSForFinding computes a representative CVSS 3.1 base score, canonical vector
// string, and qualitative rating for a finding, resolving the module's default
// vector (or a severity anchor for unknown modules) and applying the same
// title/validation overrides the risk scorer uses. It is deterministic and
// depends only on its inputs, so report renderers can call it regardless of
// whether the engine already scored the finding.
func CVSSForFinding(module, rawSeverity, title, validation string) CVSS {
	in := ScoreInput{Module: module, RawSeverity: rawSeverity}
	in = ApplyFindingOverrides(in, title, validation)
	vec := resolveVector(in)
	score := computeCVSS(vec)
	return CVSS{BaseScore: score, Vector: VectorString(vec), Rating: SeverityRating(score)}
}
