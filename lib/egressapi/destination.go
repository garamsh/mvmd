package egressapi

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// DefaultPort is the port of a destination host that names none (ADR 0081 item 3).
const DefaultPort uint16 = 443

// MaxHosts is the most destination hosts a workspace names, as many as a Machine's gatewayHosts
// may hold.
const MaxHosts = 256

// label is a DNS label as the Machine API takes one: lowercase letters, digits and inner hyphens.
var label = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// Destination is one destination host of a workspace, parsed: a name, whether a leading "*."
// widened it to every name one or more labels below it, and its port.
type Destination struct {
	name     string
	wildcard bool
	port     uint16
}

// ParseDestination takes a destination host as the Machine API's gatewayHosts hold one: a
// lowercase DNS name of 253 characters at most whose last label is not all digits, so that it is
// no address, optionally led by "*." and followed by ":<port>", 1 to 65535 without a leading
// zero. A host without a port is DefaultPort. This is the grammar of machineapi.CheckGatewayHost,
// stated again here because the gateway imports no API but this one.
func ParseDestination(s string) (Destination, error) {
	name, port, hasPort := strings.Cut(s, ":")
	d := Destination{port: DefaultPort}
	if hasPort {
		p, err := strconv.ParseUint(port, 10, 16)
		if err != nil || p == 0 || strconv.FormatUint(p, 10) != port {
			return Destination{}, fmt.Errorf("%q has no port of 1 to 65535", s)
		}
		d.port = uint16(p)
	}
	d.name, d.wildcard = strings.CutPrefix(name, "*.")
	if !isName(d.name) {
		return Destination{}, fmt.Errorf("%q is not a lowercase DNS name of 253 characters at most, optionally led by \"*.\"", s)
	}
	if strings.Trim(d.name[strings.LastIndexByte(d.name, '.')+1:], "0123456789") == "" {
		return Destination{}, fmt.Errorf("%q ends in a label of digits alone, as an address does", s)
	}
	return d, nil
}

// Matches reports whether a request for host and port goes to d: the port is d's, and host is a
// lowercase DNS name that is d's name or, for a wildcard, a name one or more labels below it. A
// caller lowercases the name it was sent, since DNS names are compared without case.
func (d Destination) Matches(host string, port uint16) bool {
	if port != d.port || !isName(host) {
		return false
	}
	if !d.wildcard {
		return host == d.name
	}
	below, ok := strings.CutSuffix(host, "."+d.name)
	return ok && below != ""
}

// Name returns d's name, without the "*." of a wildcard.
func (d Destination) Name() string { return d.name }

// Wildcard reports whether d matches the names below its name rather than its name.
func (d Destination) Wildcard() bool { return d.wildcard }

// Port returns d's port.
func (d Destination) Port() uint16 { return d.port }

// String returns d as ParseDestination takes it, its port always named.
func (d Destination) String() string {
	s := d.name + ":" + strconv.FormatUint(uint64(d.port), 10)
	if d.wildcard {
		return "*." + s
	}
	return s
}

// below reports whether the name a is one or more labels below the name b.
func below(a, b string) bool {
	under, ok := strings.CutSuffix(a, "."+b)
	return ok && under != ""
}

// overlap returns what d and o both match, which is one of them since a destination is one name or
// every name below one, and false when they match nothing in common.
func (d Destination) overlap(o Destination) (Destination, bool) {
	switch {
	case d.port != o.port:
		return Destination{}, false
	case d.wildcard == o.wildcard && d.name == o.name:
		return d, true
	case o.wildcard && below(d.name, o.name):
		return d, true
	case d.wildcard && below(o.name, d.name):
		return o, true
	}
	return Destination{}, false
}

// intersect returns what both a destination of as and one of bs match, each once.
func intersect(as, bs []Destination) []Destination {
	var out []Destination
	for _, a := range as {
		for _, b := range bs {
			if d, ok := a.overlap(b); ok && !slices.Contains(out, d) {
				out = append(out, d)
			}
		}
	}
	return out
}

// isName reports whether s is a lowercase DNS name of 253 characters at most.
func isName(s string) bool {
	if len(s) > 253 {
		return false
	}
	for l := range strings.SplitSeq(s, ".") {
		if !label.MatchString(l) {
			return false
		}
	}
	return true
}
