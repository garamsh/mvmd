package identity

import (
	"net/netip"
	"regexp"
)

// dnsName is a DNS name of letters, digits and hyphens, each label 1 to 63 long, neither
// beginning nor ending with a hyphen, with no wildcard.
var dnsName = regexp.MustCompile(`^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$`)

// IsNodeName reports whether name may be a name of the host certificate a signer issues its own
// Node (naru ADR 0125): an IP address, or a DNS name of at most 253 characters with no wildcard, which
// a client's hostname check matches as written.
func IsNodeName(name string) bool {
	if _, err := netip.ParseAddr(name); err == nil {
		return true
	}
	return len(name) <= 253 && dnsName.MatchString(name)
}
