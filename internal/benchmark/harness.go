package benchmark

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"breachpilot/internal/exploit"
	"breachpilot/internal/exploit/oob"
	"breachpilot/internal/models"
)

// newBenchOOBProvider starts a local out-of-band HTTP callback provider on an
// ephemeral port and wraps it for correlation tracking, so the ssrf-prober
// module's blind-SSRF callbacks can be confirmed in-process.
func newBenchOOBProvider() (oob.Provider, func(), error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, nil, err
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	base, err := oob.NewHTTPProvider(addr, "http://"+addr)
	if err != nil {
		return nil, nil, err
	}
	return oob.NewTrackingProvider(base), func() { _ = base.Close() }, nil
}

// corsProbeOrigin mirrors ReconHarvest's CORS discovery probe origin.
const corsProbeOrigin = "https://breachpilot-cors-probe.example"

// corsCandidate replicates ReconHarvest's passive CORS classification against a
// live endpoint: it returns a candidate row only when the endpoint reflects an
// arbitrary Origin, allows "null", or allows "*" with credentials. Modeling the
// recon classifier here means the benchmark measures the real two-stage CORS
// pipeline (recon candidate -> module active verification), including whether
// the classifier resists false positives on safe, fixed-origin endpoints.
func corsCandidate(fullURL string) (map[string]any, bool) {
	client := &http.Client{Timeout: 6 * time.Second}
	req, err := http.NewRequest(http.MethodGet, fullURL, nil)
	if err != nil {
		return nil, false
	}
	req.Header.Set("Origin", corsProbeOrigin)
	resp, err := client.Do(req)
	if err != nil || resp == nil {
		return nil, false
	}
	defer resp.Body.Close()
	acao := strings.TrimSpace(resp.Header.Get("Access-Control-Allow-Origin"))
	acac := strings.TrimSpace(resp.Header.Get("Access-Control-Allow-Credentials"))
	sev := classifyCORS(corsProbeOrigin, acao, acac)
	if sev == "" {
		return nil, false
	}
	return map[string]any{"host": fullURL, "acao": acao, "acac": acac, "severity": sev}, true
}

// classifyCORS mirrors the Python classify_cors helper in ReconHarvest.
func classifyCORS(sentOrigin, acao, acac string) string {
	acao = strings.TrimSpace(acao)
	if acao == "" {
		return ""
	}
	creds := strings.EqualFold(strings.TrimSpace(acac), "true")
	switch {
	case acao == sentOrigin:
		if creds {
			return "HIGH"
		}
		return "MEDIUM"
	case strings.EqualFold(acao, "null"):
		if creds {
			return "HIGH"
		}
		return "MEDIUM"
	case acao == "*":
		if creds {
			return "MEDIUM"
		}
		return ""
	}
	return ""
}

// Inputs is the set of recon artifact paths the harness synthesizes and points
// a ReconSummary at.
type Inputs struct {
	Dir        string
	LivePath   string
	URLsPath   string
	RankedPath string
	CORSPath   string
}

// writeInputs materializes the recon files a module set reads, derived from the
// catalog and the live range server URL. It writes:
//   - live_hosts.txt       (one base URL per line)        -> rs.Live
//   - urls/all.txt         (one full URL per line)        -> rs.URLs.All
//   - intel/endpoints_ranked.json (bare array of {url})   -> rs.Intel.EndpointsRankedJSON
//   - intel/cors_findings.json    ({"items":[...]})       -> rs.Intel.CORSJSON
//
// endpoints_ranked.json is a bare array because the open-redirect module reads
// it that way; cors_findings.json is wrapped exactly as ReconHarvest's
// write_json emits lists, which also exercises exploit.UnmarshalRows.
func writeInputs(dir, serverURL string, cases []Case, corsRows []map[string]any) (Inputs, error) {
	in := Inputs{Dir: dir}
	if err := os.MkdirAll(filepath.Join(dir, "urls"), 0o755); err != nil {
		return in, err
	}
	if err := os.MkdirAll(filepath.Join(dir, "intel"), 0o755); err != nil {
		return in, err
	}

	base := strings.TrimRight(serverURL, "/")
	liveSeen := map[string]bool{}
	var liveLines []string
	var urlLines []string
	var ranked []map[string]any

	for _, c := range cases {
		full := base + c.Path
		if c.Query != "" {
			full += "?" + c.Query
		}
		// InLive registers this case as its own virtual host at base+Path, so
		// host-level modules (security-headers, cookie-security, exposed-files,
		// info-disclosure) probe each case independently on the shared server.
		if c.InLive {
			liveURL := base + c.Path
			if !liveSeen[liveURL] {
				liveSeen[liveURL] = true
				liveLines = append(liveLines, liveURL)
			}
		}
		if c.InURLs {
			urlLines = append(urlLines, full)
			ranked = append(ranked, map[string]any{"url": full})
		}
	}

	in.LivePath = filepath.Join(dir, "live_hosts.txt")
	if err := os.WriteFile(in.LivePath, []byte(strings.Join(liveLines, "\n")+"\n"), 0o644); err != nil {
		return in, err
	}
	in.URLsPath = filepath.Join(dir, "urls", "all.txt")
	if err := os.WriteFile(in.URLsPath, []byte(strings.Join(urlLines, "\n")+"\n"), 0o644); err != nil {
		return in, err
	}
	in.RankedPath = filepath.Join(dir, "intel", "endpoints_ranked.json")
	rankedBytes, _ := json.MarshalIndent(ranked, "", "  ")
	if err := os.WriteFile(in.RankedPath, rankedBytes, 0o644); err != nil {
		return in, err
	}
	in.CORSPath = filepath.Join(dir, "intel", "cors_findings.json")
	corsBytes, _ := json.MarshalIndent(map[string]any{"schema_version": 1, "items": corsRows}, "", "  ")
	if err := os.WriteFile(in.CORSPath, corsBytes, 0o644); err != nil {
		return in, err
	}
	return in, nil
}

// Run executes the module set against the range and returns the raw findings.
func Run(ctx context.Context, serverURL string, cases []Case, mods []exploit.Module) ([]models.ExploitFinding, error) {
	dir, err := os.MkdirTemp("", "breachbench-*")
	if err != nil {
		return nil, err
	}
	// Emulate ReconHarvest's CORS discovery: probe each InCORS case live and
	// keep only those the classifier would flag (the safe fixed-origin cases
	// are correctly dropped here, never reaching the module).
	base := strings.TrimRight(serverURL, "/")
	var corsRows []map[string]any
	for _, c := range cases {
		if !c.InCORS {
			continue
		}
		full := base + c.Path
		if c.Query != "" {
			full += "?" + c.Query
		}
		if row, ok := corsCandidate(full); ok {
			corsRows = append(corsRows, row)
		}
	}

	in, err := writeInputs(dir, serverURL, cases, corsRows)
	if err != nil {
		return nil, err
	}

	host := ""
	if u, err := url.Parse(serverURL); err == nil {
		host = u.Host
	}

	rs := &models.ReconSummary{}
	rs.Target = host
	rs.Live = in.LivePath
	rs.URLs.All = in.URLsPath
	rs.Intel.EndpointsRankedJSON = in.RankedPath
	rs.Intel.CORSJSON = in.CORSPath

	opt := exploit.Options{
		ArtifactsRoot:    dir,
		SafeMode:         false,
		Aggressive:       true,
		MaxParallel:      4,
		ModuleTimeoutSec: 30,
		// Dual-user auth contexts for access-control modules (idor-size et al.).
		AuthUserCookie:  benchUserCookie,
		AuthAdminCookie: benchAdminCookie,
		// User-role JWT for jwt-access (extracted from the Bearer header).
		AuthUserHeaders: benchUserAuthHeader,
	}

	// Out-of-band provider for blind-SSRF confirmation. RunModules runs the OOB
	// sweep internally, so a callback from the vulnerable endpoint is correlated
	// into a confirmed finding without any extra plumbing here.
	if prov, closeProv, err := newBenchOOBProvider(); err == nil && prov != nil {
		opt.OOBProvider = prov
		opt.OOBSweepWaitSec = 6
		defer closeProv()
	}

	job := &models.Job{ID: "breachbench", Target: host}
	findings, _ := exploit.RunModules(ctx, job, rs, opt, mods)
	return findings, nil
}

// findingURLs returns the URL-bearing strings of a finding for case matching.
func findingURLs(f models.ExploitFinding) []string {
	out := make([]string, 0, 2)
	if strings.TrimSpace(f.Target) != "" {
		out = append(out, f.Target)
	}
	if strings.TrimSpace(f.PoCHint) != "" {
		out = append(out, f.PoCHint)
	}
	return out
}

// pathOf extracts the path component of a URL-ish string, tolerating raw paths.
func pathOf(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if u, err := url.Parse(s); err == nil && u.Path != "" {
		return u.Path
	}
	// Fall back to the substring up to the first '?'.
	if i := strings.IndexByte(s, '?'); i >= 0 {
		return s[:i]
	}
	return s
}
