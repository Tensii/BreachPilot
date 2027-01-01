// Command breachbench runs BreachPilot's exploit engine against the built-in
// cyber range and prints a reliability scorecard: detection rate and
// false-positive rate per vulnerability class. It exits non-zero if any
// vulnerable case is missed or any safe look-alike triggers a false positive,
// so it doubles as a CI gate.
//
// Usage:
//
//	breachbench            # run the full range, print the scorecard
//	breachbench -v         # also list every finding
package main

import (
	"context"
	"flag"
	"fmt"
	"net/http/httptest"
	"os"
	"sort"

	"breachpilot/internal/benchmark"
)

func main() {
	verbose := flag.Bool("v", false, "list every raw finding")
	flag.Parse()

	cases := benchmark.Catalog()
	srv := httptest.NewServer(benchmark.NewHandler(cases))
	defer srv.Close()

	findings, err := benchmark.Run(context.Background(), srv.URL, cases, benchmark.DefaultModules())
	if err != nil {
		fmt.Fprintln(os.Stderr, "benchmark run failed:", err)
		os.Exit(2)
	}

	sc := benchmark.Score(cases, findings)
	fmt.Print(sc.Render())

	if *verbose {
		fmt.Println("\nAll findings:")
		sort.Slice(findings, func(i, j int) bool { return findings[i].Module < findings[j].Module })
		for _, f := range findings {
			fmt.Printf("  [%s] %-8s %-10s %s\n", f.Module, f.Severity, f.Validation, f.Target)
		}
	}

	// Fail the process on any missed detection or false positive.
	failed := false
	for _, cr := range sc.Cases {
		if cr.Case.Expect.Vulnerable && !cr.Detected {
			failed = true
		}
		if !cr.Case.Expect.Vulnerable && cr.FalsePositive {
			failed = true
		}
	}
	if failed {
		fmt.Fprintln(os.Stderr, "\nREGRESSION: missed detections or false positives present")
		os.Exit(1)
	}
}
