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
	// An IPv4-mapped IPv6 prefix contains no IPv4 address, so it would forbid nothing a Machine
	// reaches over IPv4.
	if p.Addr().Is4In6() {
		if p.Bits() < 96 {
			return fmt.Errorf("%q holds IPv4-mapped addresses and others: write the IPv4 and IPv6 prefixes apart", v)
		}
		return fmt.Errorf("%q is an IPv4 prefix in IPv6 form: write %s", v, netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96))
	}
	if !slices.Contains(*f, p) {
		*f = append(*f, p)
	}
	return nil
}
