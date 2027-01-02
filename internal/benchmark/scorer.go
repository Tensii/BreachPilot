package benchmark

import (
	"fmt"
	"sort"
	"strings"

	"breachpilot/internal/models"
)

// ClassModules maps a vulnerability class to the exploit module Name()s that
// detect it. It is used so a safe look-alike is only counted as a false
// positive when a module of its own class misfires (an unrelated true signal,
// e.g. a missing header on a redirect endpoint, is not held against the
// redirect detector).
func ClassModules() map[string][]string {
	return map[string][]string{
		"open-redirect": {"open-redirect"},
		"bypass-403":    {"bypass-poc"},
		"xss":           {"rxss"},
		"ssti":          {"sstiprober"},
		"lfi":           {"lfi"},
		"cors":          {"cors-poc"},
		"sqli":          {"sqliprober"},

		"security-headers": {"security-headers"},
		"cookie-security":  {"cookie-security"},
		"exposed-files":    {"exposed-files"},
		"info-disclosure":  {"info-disclosure"},
		"idor":             {"idor-size"},
		"ssrf":             {"ssrf-prober"},
		"cmdi":             {"cmdinject"},
		"xxe":              {"xxeinjection"},
		"jwt":              {"jwt-access"},
		"crlf":             {"crlf-injection"},
		"http-methods":     {"http-method-tampering"},
		"host-header":      {"hostheader"},
		"graphql":          {"graphql-abuse"},
		"hpp":              {"hpp"},
	}
}

// CaseResult is the per-case outcome.
type CaseResult struct {
	Case          Case
	Detected      bool                    // vulnerable case: an expected module fired
	FalsePositive bool                    // safe case: a same-class module fired
	Matched       []models.ExploitFinding // findings mapped to this case
}

// ClassScore aggregates detection and false-positive counts for one class.
type ClassScore struct {
	Class     string
	VulnTotal int
	Detected  int
	SafeTotal int
	FalsePos  int
}

// Recall is the detection rate for the class (0..1).
func (c ClassScore) Recall() float64 {
	if c.VulnTotal == 0 {
		return 0
	}
	return float64(c.Detected) / float64(c.VulnTotal)
}

// FalsePositiveRate is FP / safe cases for the class (0..1).
func (c ClassScore) FalsePositiveRate() float64 {
	if c.SafeTotal == 0 {
		return 0
	}
	return float64(c.FalsePos) / float64(c.SafeTotal)
}

// Scorecard is the full benchmark result.
type Scorecard struct {
	Cases    []CaseResult
	Unmapped []models.ExploitFinding
	ByClass  map[string]*ClassScore
	TP       int
	FN       int
	FP       int
}

// Score maps findings to cases and computes the scorecard.
func Score(cases []Case, findings []models.ExploitFinding) Scorecard {
	classMods := ClassModules()
	sc := Scorecard{ByClass: map[string]*ClassScore{}}

	// Index cases by path for matching.
	results := make([]*CaseResult, len(cases))
	byPath := map[string]*CaseResult{}
	for i := range cases {
		results[i] = &CaseResult{Case: cases[i]}
		byPath[cases[i].Path] = results[i]
		if cases[i].Unscored {
			// Support endpoint: still matchable (so findings are absorbed), but
			// not part of the scorecard.
			continue
		}
		cls := cases[i].Expect.Class
		if _, ok := sc.ByClass[cls]; !ok {
			sc.ByClass[cls] = &ClassScore{Class: cls}
		}
		if cases[i].Expect.Vulnerable {
			sc.ByClass[cls].VulnTotal++
		} else {
			sc.ByClass[cls].SafeTotal++
		}
	}

	matchCase := func(f models.ExploitFinding) *CaseResult {
		var best *CaseResult
		bestLen := -1
		for _, u := range findingURLs(f) {
			p := pathOf(u)
			for i := range results {
				cp := results[i].Case.Path
				if cp == "" {
					continue
				}
				if p == cp || strings.HasPrefix(p, strings.TrimRight(cp, "/")+"/") {
					if len(cp) > bestLen {
						best = results[i]
						bestLen = len(cp)
					}
				}
			}
		}
		return best
	}

	for _, f := range findings {
		cr := matchCase(f)
		if cr == nil {
			sc.Unmapped = append(sc.Unmapped, f)
			continue
		}
		cr.Matched = append(cr.Matched, f)
	}

	// Evaluate each case.
	for _, cr := range results {
		if cr.Case.Unscored {
			continue
		}
		cls := cr.Case.Expect.Class
		modsForClass := classMods[cls]
		if cr.Case.Expect.Vulnerable {
			for _, f := range cr.Matched {
				if moduleExpected(f.Module, cr.Case.Expect.Modules) {
					cr.Detected = true
					break
				}
			}
			if cr.Detected {
				sc.ByClass[cls].Detected++
				sc.TP++
			} else {
				sc.FN++
			}
		} else {
			for _, f := range cr.Matched {
				if moduleInClass(f.Module, modsForClass) {
					cr.FalsePositive = true
					break
				}
			}
			if cr.FalsePositive {
				sc.ByClass[cls].FalsePos++
				sc.FP++
			}
		}
	}
	for _, cr := range results {
		sc.Cases = append(sc.Cases, *cr)
	}
	return sc
}

func moduleExpected(mod string, expected []string) bool {
	for _, e := range expected {
		if strings.EqualFold(strings.TrimSpace(mod), strings.TrimSpace(e)) {
			return true
		}
	}
	return false
}

func moduleInClass(mod string, classMods []string) bool {
	for _, e := range classMods {
		if strings.EqualFold(strings.TrimSpace(mod), strings.TrimSpace(e)) {
			return true
		}
	}
	return false
}

// Render produces a human-readable scorecard.
func (s Scorecard) Render() string {
	var sb strings.Builder
	sb.WriteString("BreachPilot reliability scorecard\n")
	sb.WriteString("=================================\n\n")

	classes := make([]string, 0, len(s.ByClass))
	for c := range s.ByClass {
		classes = append(classes, c)
	}
	sort.Strings(classes)

	sb.WriteString(fmt.Sprintf("%-18s %8s %8s %10s %8s %10s\n", "CLASS", "VULN", "DETECT", "RECALL", "SAFE", "FP-RATE"))
	sb.WriteString(strings.Repeat("-", 66) + "\n")
	for _, c := range classes {
		cs := s.ByClass[c]
		sb.WriteString(fmt.Sprintf("%-18s %8d %8d %9.0f%% %8d %9.0f%%\n",
			c, cs.VulnTotal, cs.Detected, cs.Recall()*100, cs.SafeTotal, cs.FalsePositiveRate()*100))
	}
	sb.WriteString(strings.Repeat("-", 66) + "\n")

	totalVuln := s.TP + s.FN
	recall := 0.0
	if totalVuln > 0 {
		recall = float64(s.TP) / float64(totalVuln) * 100
	}
	precisionDenom := s.TP + s.FP
	precision := 0.0
	if precisionDenom > 0 {
		precision = float64(s.TP) / float64(precisionDenom) * 100
	}
	sb.WriteString(fmt.Sprintf("\nTrue positives : %d / %d detected (%.0f%% recall)\n", s.TP, totalVuln, recall))
	sb.WriteString(fmt.Sprintf("False positives: %d (on safe look-alikes)\n", s.FP))
	sb.WriteString(fmt.Sprintf("Precision      : %.0f%%\n", precision))
	if len(s.Unmapped) > 0 {
		sb.WriteString(fmt.Sprintf("Unmapped findings (targeting no known case): %d\n", len(s.Unmapped)))
		for _, f := range s.Unmapped {
			sb.WriteString(fmt.Sprintf("  - [%s] %s -> %s\n", f.Module, f.Severity, f.Target))
		}
	}

	// Per-case misses and false positives, to make failures actionable.
	var misses, fps []string
	for _, cr := range s.Cases {
		if cr.Case.Expect.Vulnerable && !cr.Detected {
			misses = append(misses, fmt.Sprintf("  - MISS  %-22s (%s) expected %v", cr.Case.ID, cr.Case.Expect.Class, cr.Case.Expect.Modules))
		}
		if !cr.Case.Expect.Vulnerable && cr.FalsePositive {
			mods := map[string]bool{}
			for _, f := range cr.Matched {
				mods[f.Module] = true
			}
			fps = append(fps, fmt.Sprintf("  - FP    %-22s (%s) fired by %v", cr.Case.ID, cr.Case.Expect.Class, keys(mods)))
		}
	}
	if len(misses) > 0 {
		sb.WriteString("\nMissed detections:\n" + strings.Join(misses, "\n") + "\n")
	}
	if len(fps) > 0 {
		sb.WriteString("\nFalse positives:\n" + strings.Join(fps, "\n") + "\n")
	}
	return sb.String()
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
