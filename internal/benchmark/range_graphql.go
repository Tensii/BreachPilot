package benchmark

import (
	"fmt"
	"net/http"
)

// GraphQL abuse (graphql-abuse) discovers GraphQL surfaces and, under
// aggressive mode, probes them for unauthenticated introspection, alias/depth
// amplification and mutation acceptance. A permissive endpoint that answers
// introspection and mutation probes with valid data is confirmed.
//
// The module emits at least an informational "endpoint exposed" signal for any
// GraphQL surface (non-reportable under the confirmed/verified tier), so there
// is no zero-finding "safe" GraphQL endpoint to pair it with; this class
// contributes a single confirmed detection case.

func graphqlCases() []Case {
	return []Case{
		{
			ID: "graphql-vuln", Path: "/graphql", InURLs: true,
			Expect: Expectation{Vulnerable: true, Class: "graphql", Modules: []string{"graphql-abuse"}},
			// Vulnerable: introspection and mutations are open to anyone; every
			// query is answered with data and no errors.
			Handler: func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost {
					w.WriteHeader(http.StatusBadRequest)
					fmt.Fprint(w, `{"errors":[{"message":"POST required"}]}`)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprint(w, `{"data":{"__typename":"Query"}}`)
			},
		},
	}
}
