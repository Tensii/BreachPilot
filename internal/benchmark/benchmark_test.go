package benchmark

import (
	"context"
	"net/http/httptest"
	"testing"
)

// TestRangeScorecard runs the real exploit modules against the in-process
// range and prints the scorecard. It asserts modest regression thresholds so a
// drop in detection or a new false positive fails CI.
func TestRangeScorecard(t *testing.T) {
	cases := Catalog()
	srv := httptest.NewServer(NewHandler(cases))
	defer srv.Close()

	findings, err := Run(context.Background(), srv.URL, cases, DefaultModules())
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	sc := Score(cases, findings)
	t.Logf("\n%s", sc.Render())

	// Every vulnerable case must be detected, and no safe look-alike may fire.
	for _, cr := range sc.Cases {
		if cr.Case.Expect.Vulnerable && !cr.Detected {
			t.Errorf("missed detection: %s (%s), expected %v", cr.Case.ID, cr.Case.Expect.Class, cr.Case.Expect.Modules)
		}
		if !cr.Case.Expect.Vulnerable && cr.FalsePositive {
			t.Errorf("false positive on safe case: %s (%s)", cr.Case.ID, cr.Case.Expect.Class)
		}
	}
}
