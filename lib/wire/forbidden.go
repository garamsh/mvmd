package wire

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// ForbiddenPrefixes are the repeated --forbidden-prefix of mvm-hostd and mvm-orchd: the prefixes
// no Machine reaches, IPv4 and IPv6, such as the hosts' LAN (ADR 0088). It is a flag.Value, so the
// two daemons take the flag in the one spelling.
type ForbiddenPrefixes []netip.Prefix

func (f *ForbiddenPrefixes) String() string {
	if f == nil {
		return ""
	}
	s := make([]string, 0, len(*f))
	for _, p := range *f {
		s = append(s, p.String())
	}
	return strings.Join(s, ",")
}

// Set takes one prefix, refusing one that is not masked: 192.168.0.1/24 names an address, not a
// LAN, and a mistyped address must not forbid other than what was meant. A prefix given twice is
// kept once, in the place it was first given.
func (f *ForbiddenPrefixes) Set(v string) error {
	p, err := netip.ParsePrefix(v)
	if err != nil {
		return fmt.Errorf("%q is not a prefix: %w", v, err)
	}
	if p != p.Masked() {
		return fmt.Errorf("%q is not masked: write %s", v, p.Masked())
	}
	if !slices.Contains(*f, p) {
		*f = append(*f, p)
	}
	return nil
}
