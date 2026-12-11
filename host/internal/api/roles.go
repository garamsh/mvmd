package api

import (
	"crypto/x509"
	"net/http"

	"github.com/garamsh/mvmd/lib/identity"
)

// clientCertificate returns the verified certificate of the request's client. The listener
// requires one, so a request without it has no role.
func clientCertificate(r *http.Request) *x509.Certificate {
	if r.TLS != nil && len(r.TLS.VerifiedChains) > 0 && len(r.TLS.VerifiedChains[0]) > 0 {
		return r.TLS.VerifiedChains[0][0]
	}
	return &x509.Certificate{}
}

// Role is what a client may do, taken from its certificate's Organization, or from its
// OrganizationalUnit when that is orch's role.
type Role int

const (
	// None may do nothing: the certificate is trusted but names no role.
	None Role = iota
	// Reader may read.
	Reader
	// Provisioner may read, create and destroy microVMs.
	Provisioner
)

// The Organizations that grant a role, on a client certificate of an authority the host trusts
// beside the signer's (mvmctl writes no such certificate, naru ADR 0125 item 8).
const (
	ProvisionerOrganization = "naru:host-provisioner"
	ReaderOrganization      = "naru:host-reader"
)

// roleOf returns the highest role among those cert carries. A certificate with lib/identity's
// orch role, as mvm-signer issues to orch, is a provisioner: orch creates, stops, starts and
// deletes microVMs and sets networks and peers on every host it admitted. The roles the signer
// issues to people and tools, whose certificates chain to the operator authority a seed-joined
// host trusts, take their role from it (naru ADR 0080): root and operator are provisioners, reader and
// automation are readers, and a host's own certificate is no role here.
func roleOf(cert *x509.Certificate) Role {
	role := None
	if isOrch(cert) {
		role = Provisioner
	}
	switch identity.PersonAccess(cert) {
	case identity.AccessWrite:
		role = max(role, Provisioner)
	case identity.AccessRead:
		role = max(role, Reader)
	}
	for _, o := range cert.Subject.Organization {
		switch o {
		case ProvisionerOrganization:
			role = max(role, Provisioner)
		case ReaderOrganization:
			role = max(role, Reader)
		}
	}
	return role
}

// isOrch reports whether cert carries lib/identity's orch role.
func isOrch(cert *x509.Certificate) bool {
	r, err := identity.RoleOf(cert)
	return err == nil && r == identity.RoleOrch
}
