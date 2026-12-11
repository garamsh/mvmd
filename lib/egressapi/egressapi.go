// Package egressapi is the control API of the egress gateway, mvm-egress: the table mvm-hostd
// sets on it over the unix socket wire.EgressControlSocket, the rules a table that checks becomes,
// and a client (ADR 0081, ADR 0083). It is the one API of this repository the gateway imports, so
// it imports none of them.
package egressapi

import (
	"fmt"
	"net/netip"
)

// The paths of the control API.
const (
	// TablePath takes a Table by PUT and answers 204 when the gateway took it.
	TablePath = "/v1/table"
	// HealthPath answers the gateway's Health by GET.
	HealthPath = "/v1/health"
)

// Table is everything the gateway answers from, set whole: the address it listens on, the host's
// machine gateway (hostd's --machine-gateway), the prefixes no destination may resolve into (the
// host's Machine prefixes, the management prefix and the mesh pool), and every workspace.
type Table struct {
	Listen     netip.Addr     `json:"listen"`
	Forbidden  []netip.Prefix `json:"forbidden"`
	Workspaces []Workspace    `json:"workspaces"`
}

// Workspace is one workspace the gateway carries connections for: its id (a Machine's id in
// mvmd), the source address its connections come from, and the destination hosts it may reach,
// each as ParseDestination takes it.
type Workspace struct {
	ID     string     `json:"id"`
	Source netip.Addr `json:"source"`
	Hosts  []string   `json:"hosts"`
}

// Health is what the gateway answers at HealthPath: whether it holds a table, the address it
// listens on when it does, and how many workspaces the table holds.
type Health struct {
	Table      bool           `json:"table"`
	Listen     netip.AddrPort `json:"listen,omitzero"`
	Workspaces int            `json:"workspaces"`
}

// ErrorAnswer is the body of a refusal or failure the control API answers.
type ErrorAnswer struct {
	Message string `json:"message"`
}

// Rules is a table that checked, in the form the gateway answers connections from.
type Rules struct {
	listen    netip.Addr
	forbidden []netip.Prefix
	bySource  map[netip.Addr]Allowed
}

// Allowed is what one workspace may reach: its id and its destinations.
type Allowed struct {
	ID           string
	Destinations []Destination
}

// Check returns the rules of t, or refuses t whole: a listen address that is not IPv4 or is
// unspecified, multicast or the broadcast address; a prefix that is not in its masked form; a
// workspace whose id is not a DNS label, whose source address is not IPv4 or IPv6 in its own form
// or is unspecified or multicast, or whose hosts are more than MaxHosts or one of them not a
// destination; and two workspaces of one id or one source address.
func (t Table) Check() (Rules, error) {
	switch {
	case !t.Listen.Is4():
		return Rules{}, fmt.Errorf("the listen address %v is not IPv4", t.Listen)
	case t.Listen.IsUnspecified(), t.Listen.IsMulticast(), t.Listen == netip.AddrFrom4([4]byte{255, 255, 255, 255}):
		return Rules{}, fmt.Errorf("the listen address %v is not one address of the host", t.Listen)
	}
	for i, p := range t.Forbidden {
		if !p.IsValid() || p != p.Masked() {
			return Rules{}, fmt.Errorf("forbidden[%d] %v is not a prefix in its masked form", i, p)
		}
	}
	r := Rules{listen: t.Listen, forbidden: t.Forbidden, bySource: make(map[netip.Addr]Allowed, len(t.Workspaces))}
	ids := make(map[string]bool, len(t.Workspaces))
	for i, w := range t.Workspaces {
		switch {
		case !label.MatchString(w.ID):
			return Rules{}, fmt.Errorf("workspaces[%d]: the id %q is not a DNS label", i, w.ID)
		case ids[w.ID]:
			return Rules{}, fmt.Errorf("workspaces[%d]: the id %q is another workspace's", i, w.ID)
		case !w.Source.IsValid() || w.Source.Is4In6() || w.Source.Zone() != "" || w.Source.IsUnspecified() || w.Source.IsMulticast():
			return Rules{}, fmt.Errorf("workspaces[%d]: the source %v is not one address", i, w.Source)
		case len(w.Hosts) > MaxHosts:
			return Rules{}, fmt.Errorf("workspaces[%d]: names more than %d hosts", i, MaxHosts)
		}
		if _, taken := r.bySource[w.Source]; taken {
			return Rules{}, fmt.Errorf("workspaces[%d]: the source %v is another workspace's", i, w.Source)
		}
		a := Allowed{ID: w.ID, Destinations: make([]Destination, 0, len(w.Hosts))}
		for j, h := range w.Hosts {
			d, err := ParseDestination(h)
			if err != nil {
				return Rules{}, fmt.Errorf("workspaces[%d].hosts[%d]: %w", i, j, err)
			}
			a.Destinations = append(a.Destinations, d)
		}
		ids[w.ID] = true
		r.bySource[w.Source] = a
	}
	return r, nil
}

// Listen returns the address the gateway listens on.
func (r Rules) Listen() netip.Addr { return r.listen }

// Forbidden returns the prefixes no destination may resolve into.
func (r Rules) Forbidden() []netip.Prefix { return r.forbidden }

// Workspaces returns how many workspaces the rules hold.
func (r Rules) Workspaces() int { return len(r.bySource) }

// Lookup returns the workspace whose source address is src, and false when none is.
func (r Rules) Lookup(src netip.Addr) (Allowed, bool) {
	a, ok := r.bySource[src]
	return a, ok
}

// Permits reports whether one of a's destinations matches host and port.
func (a Allowed) Permits(host string, port uint16) bool {
	for _, d := range a.Destinations {
		if d.Matches(host, port) {
			return true
		}
	}
	return false
}
