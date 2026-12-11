package hostapi

import "time"

// RoutesAnswer is what PUT /v1/routes answers: the revision of the table the host's proxy has
// loaded, 0 before its first, which may be below the one just taken until the proxy loads it.
type RoutesAnswer struct {
	Loaded int64 `json:"loaded"`
}

// MaxRouteSkew is the most two of the fleet's clocks may differ by, orch members' and hosts' (each
// keeps time from spec.time, naru ADR 0021), and MaxRouteDelay the most a push may take, after which
// orch abandons it. A host refuses a table whose sentAt is more than RouteAllowance behind its own
// clock (naru ADR 0112 item 5, widened by the skew as naru ADR 0085 widens its deadlines).
//
// RouteRelease is how long past a proxy's max age orch waits, from a time at or after a table was
// sent, before no proxy holds that table: the host takes it up to RouteAllowance after sentAt by its
// own clock, which may run MaxRouteSkew behind the sender's, and the member that releases an address
// may run MaxRouteSkew behind the one that recorded the time it waits from (naru ADR 0112 item 6).
const (
	MaxRouteSkew   = 2 * time.Second
	MaxRouteDelay  = 2 * time.Second
	RouteAllowance = MaxRouteDelay + MaxRouteSkew
	RouteRelease   = RouteAllowance + 2*MaxRouteSkew
)

// CodeStaleTable is the Code of the 409 the host answers to a table of a lower revision than one it
// took, and CodeLateTable the Code of the 409 to a table sent more than RouteAllowance before it
// arrived by the host's clock, whose message reports the difference seen.
const (
	CodeStaleTable = "stale-table"
	CodeLateTable  = "late-table"
)
