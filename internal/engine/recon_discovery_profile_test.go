package engine

import (
	"strings"
	"testing"

	configpkg "breachpilot/internal/config"
)

// helpWithAllSkips is a synthetic --help blob advertising every flag the
// discovery-only profile composes, plus the core execution flags.
const helpWithAllSkips = `usage: reconHarvest.py [options] target
  --run
  -o OUTPUT, --output OUTPUT
  --resume DIR
  --overwrite
  --skip-nuclei
  --skip-xss
  --skip-bypass-403
  --skip-graphql
  --skip-cors
  --skip-param-discovery
  --skip-content-discovery
  --skip-portscan
  --skip-dns-bruteforce
  --skip-secrets
  --skip-takeover
  --skip-screenshots
  --skip-vhost
  --skip-github-dork
  --skip-osint
  --arjun-threads N
  --vhost-threads N
`

func argsContain(args []string, flag string) bool {
	for _, a := range args {
		if a == flag {
			return true
		}
	}
	return false
}

// discoveryOnlySkipSet mirrors the active-scan stages the default profile turns
// off. Kept local to the test so a drift in the production list is caught.
var discoveryOnlySkipSet = []string{
	"--skip-xss", "--skip-bypass-403", "--skip-graphql", "--skip-cors",
	"--skip-param-discovery", "--skip-content-discovery", "--skip-portscan",
	"--skip-dns-bruteforce", "--skip-secrets", "--skip-takeover",
	"--skip-screenshots", "--skip-vhost", "--skip-github-dork", "--skip-osint",
}

func TestReconArgsDiscoveryOnlyByDefault(t *testing.T) {
	caps := configpkg.CapabilitiesFromHelp(helpWithAllSkips)
	args := buildReconHarvestExecutionArgs("example.com", "summary.json", "", false /*partial*/, false /*deep*/, caps)

	for _, f := range discoveryOnlySkipSet {
		if !argsContain(args, f) {
			t.Errorf("default (discovery-only) run is missing expected skip flag %q; args=%v", f, args)
		}
	}
	// Discovery stages must still run: the positional target and core flags remain.
	if !argsContain(args, "--run") || args[0] != "example.com" {
		t.Errorf("expected target positional + --run, got %v", args)
	}
}

func TestReconArgsDeepRestoresFullPipeline(t *testing.T) {
	caps := configpkg.CapabilitiesFromHelp(helpWithAllSkips)
	args := buildReconHarvestExecutionArgs("example.com", "summary.json", "", false /*partial*/, true /*deep*/, caps)

	for _, f := range discoveryOnlySkipSet {
		if argsContain(args, f) {
			t.Errorf("--deep run must NOT skip active stages, but emitted %q; args=%v", f, args)
		}
	}
	// Nuclei stays opt-in regardless of depth (unchanged legacy behavior).
	if !argsContain(args, "--skip-nuclei") {
		t.Errorf("--skip-nuclei expected in all modes; args=%v", args)
	}
}

// An older reconHarvest that does not advertise the newer skip flags must not be
// handed flags it cannot parse — only advertised flags are emitted.
func TestReconArgsOmitsUnsupportedSkips(t *testing.T) {
	const minimalHelp = `usage: reconHarvest.py target
  --run
  -o OUTPUT
  --resume DIR
  --skip-nuclei
`
	caps := configpkg.CapabilitiesFromHelp(minimalHelp)
	args := buildReconHarvestExecutionArgs("example.com", "summary.json", "", false, false, caps)

	for _, f := range discoveryOnlySkipSet {
		if argsContain(args, f) {
			t.Errorf("must not emit unsupported flag %q for an older recon command; args=%v", f, args)
		}
	}
	if !argsContain(args, "--skip-nuclei") {
		t.Errorf("--skip-nuclei is advertised and should be emitted; args=%v", args)
	}
}

func TestCapabilitiesFromHelpRecognizesNewSkips(t *testing.T) {
	caps := configpkg.CapabilitiesFromHelp(helpWithAllSkips)
	for _, f := range append([]string{"--skip-content-discovery", "--skip-cors"}, discoveryOnlySkipSet...) {
		if !caps.Supports(f) {
			t.Errorf("capability probe should recognize %q from help", f)
		}
	}
	if strings.Contains(helpWithAllSkips, "--skip-nonexistent") {
		t.Fatal("test fixture sanity")
	}
	if caps.Supports("--skip-nonexistent") {
		t.Error("probe should not report support for a flag absent from help")
	}
}
