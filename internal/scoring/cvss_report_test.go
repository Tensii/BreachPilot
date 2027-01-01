package riskscoring

import "testing"

func TestSeverityRating(t *testing.T) {
	cases := []struct {
		score float64
		want  string
	}{
		{0.0, "None"}, {3.9, "Low"}, {4.0, "Medium"}, {6.9, "Medium"},
		{7.0, "High"}, {8.9, "High"}, {9.0, "Critical"}, {10.0, "Critical"},
	}
	for _, c := range cases {
		if got := SeverityRating(c.score); got != c.want {
			t.Errorf("SeverityRating(%.1f) = %s, want %s", c.score, got, c.want)
		}
	}
}

func TestVectorStringRoundTrip(t *testing.T) {
	v := CVSSVector{AVNetwork, ACLow, PRNone, UINone, ScopeUnchanged, ImpactHigh, ImpactHigh, ImpactNone}
	want := "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"
	if got := VectorString(v); got != want {
		t.Errorf("VectorString = %q, want %q", got, want)
	}
}

func TestCVSSForFindingVariesByClass(t *testing.T) {
	rce := CVSSForFinding("cmdinject", "CRITICAL", "OS command injection", "confirmed")
	hdr := CVSSForFinding("security-headers", "LOW", "Missing security header", "verified")
	if rce.BaseScore <= hdr.BaseScore {
		t.Fatalf("RCE (%.1f) should outrank a header finding (%.1f)", rce.BaseScore, hdr.BaseScore)
	}
	if rce.Rating != "Critical" {
		t.Errorf("cmdinject rating = %s, want Critical", rce.Rating)
	}
	if rce.Vector == "" {
		t.Error("expected a non-empty CVSS vector")
	}
}

func TestCVSSUnknownModuleTracksSeverity(t *testing.T) {
	// nuclei-triage has no static vector; it must follow the template severity.
	crit := CVSSForFinding("nuclei-triage", "CRITICAL", "", "confirmed")
	low := CVSSForFinding("nuclei-triage", "LOW", "", "verified")
	if crit.BaseScore <= low.BaseScore {
		t.Fatalf("critical nuclei finding (%.1f) should outrank a low one (%.1f)", crit.BaseScore, low.BaseScore)
	}
}
