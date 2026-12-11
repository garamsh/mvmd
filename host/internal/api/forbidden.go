package api

import (
	"fmt"
	"net/http"
	"net/netip"

	"github.com/garamsh/mvmd/host/internal/mvmd"
	"github.com/garamsh/mvmd/lib/hostapi"
)

// refuseForbidden answers 422 egress-forbidden, naming the rule's field, its prefix and the
// forbidden prefix, and returns true when an egress rule of a request that passed its checks
// overlaps a prefix the host forbids every microVM (ADR 0088). A rule that holds a forbidden
// prefix, as 0.0.0.0/0 holds every IPv4 one, is refused as much as one inside it: the host's
// firewall would drop the packets it admits all the same, so the request is refused where the
// caller sees why.
func (s *Server) refuseForbidden(w http.ResponseWriter, rules []mvmd.Rule) bool {
	for i, r := range rules {
		p, err := netip.ParsePrefix(r.Prefix)
		if err != nil {
			continue
		}
		for _, f := range s.deps.ForbiddenPrefixes {
			if p.Overlaps(f) {
				field := fmt.Sprintf("networkPolicy.egress[%d]", i)
				writeJSON(w, http.StatusUnprocessableEntity, hostapi.ErrorBody{
					Error:  fmt.Sprintf("%s: the prefix %s overlaps %s, which no microVM of this host reaches", field, p, f),
					Fields: []string{field}, Code: hostapi.CodeEgressForbidden,
				})
				return true
			}
		}
	}
	return false
}

// forbiddenStrings is the forbidden prefixes as GET /v1/host reports them, nil for none.
func forbiddenStrings(ps []netip.Prefix) []string {
	var out []string
	for _, p := range ps {
		out = append(out, p.String())
	}
	return out
}
