package benchmark

import (
	"breachpilot/internal/exploit"
	"breachpilot/internal/exploit/modules/bypasspoc"
	"breachpilot/internal/exploit/modules/cmdinject"
	"breachpilot/internal/exploit/modules/cookiesecurity"
	"breachpilot/internal/exploit/modules/cors"
	"breachpilot/internal/exploit/modules/crlfinjection"
	"breachpilot/internal/exploit/modules/exposedfiles"
	"breachpilot/internal/exploit/modules/graphqlabuse"
	"breachpilot/internal/exploit/modules/headers"
	"breachpilot/internal/exploit/modules/hostheader"
	"breachpilot/internal/exploit/modules/hpp"
	"breachpilot/internal/exploit/modules/httpmethods"
	"breachpilot/internal/exploit/modules/idorsize"
	"breachpilot/internal/exploit/modules/infodisclosure"
	"breachpilot/internal/exploit/modules/jwtaccess"
	"breachpilot/internal/exploit/modules/lfi"
	"breachpilot/internal/exploit/modules/openredirect"
	"breachpilot/internal/exploit/modules/rxss"
	"breachpilot/internal/exploit/modules/sqliprober"
	"breachpilot/internal/exploit/modules/ssrfprober"
	"breachpilot/internal/exploit/modules/sstiprober"
	"breachpilot/internal/exploit/modules/xxeinjection"
)

// DefaultModules returns the exploit modules currently covered by the range.
// Keep this in step with Catalog() and ClassModules() as classes are added.
func DefaultModules() []exploit.Module {
	return []exploit.Module{
		openredirect.New(),
		bypasspoc.New(),
		cors.New(),
		rxss.New(),
		sstiprober.New(),
		lfi.New(),
		sqliprober.New(),
		headers.New(),
		cookiesecurity.New(),
		exposedfiles.New(),
		infodisclosure.New(),
		idorsize.New(),
		ssrfprober.New(),
		crlfinjection.New(),
		httpmethods.New(),
		hostheader.New(),
		graphqlabuse.New(),
		hpp.New(),
		cmdinject.New(),
		xxeinjection.New(),
		jwtaccess.New(),
	}
}
