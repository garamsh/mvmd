package orchtest

import (
	"cmp"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/garamsh/mvmd/lib/identity"
	"github.com/garamsh/mvmd/orch/internal/inventory"
	"github.com/garamsh/mvmd/orch/internal/signer"
)

// Signer stands in for mvm-signer. It does what the signer does with a statement: verifies it
// with lib/identity against the authority and the revocation list, and signs the certificate
// request only for the key the operator named.
type Signer struct {
	CA *CA
	// HostCA, when set, is the host authority: it issues and verifies the hosts' certificates in
	// CA's place, as mvm-signer's host authority does.
	HostCA *CA
	mu     sync.Mutex
	// calls counts IssueHost calls, so a test can tell a refusal at orch from one at the signer.
	calls int
	// fail, when set, is what IssueHost answers instead of signing.
	fail error
	// tokens are the callers' registration tokens not yet spent, by token, each the caller's name.
	tokens map[string]string
	// renewed are the serials of the caller certificates that have renewed, each once.
	renewed map[string]bool
	// revokedHosts are the hosts RevokeHost revoked, in order, and failRevoke what it answers
	// instead while it is set.
	revokedHosts []string
	failRevoke   error
	// retired are the serials that signed a RetireHost, in order, and failRenew what RenewHost and
	// RenewPerson answer instead while it is set.
	retired    []string
	failRenew  error
	failRetire error
}

// FailRetire makes RetireHost answer err from now on; nil makes it retire again.
func (s *Signer) FailRetire(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failRetire = err
}

// FailRenew makes RenewHost and RenewPerson answer err from now on; nil makes them issue again.
func (s *Signer) FailRenew(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failRenew = err
}

// hosts is the authority of the hosts' certificates.
func (s *Signer) hosts() *CA { return cmp.Or(s.HostCA, s.CA) }

// verifyHost verifies a request a host signed for action, as the signer does.
func (s *Signer) verifyHost(signed []byte, action string) (identity.Identity, []byte, error) {
	data, err := s.CA.CRL()
	if err != nil {
		return identity.Identity{}, nil, err
	}
	crl, err := identity.VerifyCRL(s.CA.RevocationKey(), data)
	if err != nil {
		return identity.Identity{}, nil, err
	}
	who, raw, err := identity.VerifyRequest(signed, action, s.hosts().Pool(), crl, time.Now())
	if err != nil || who.Role != identity.RoleHost {
		return identity.Identity{}, nil, fmt.Errorf("%w: not a host's %s: %v", inventory.ErrSignerRefused, action, err)
	}
	return who, raw, nil
}

// RenewHost issues a host certificate for a renewal the host signed, under its own key, as
// mvm-signer's POST /v1/host-renew does. A test's certificates live hours, so every one is due.
func (s *Signer) RenewHost(_ context.Context, signed []byte) (identity.Issued, error) {
	s.mu.Lock()
	fail := s.failRenew
	s.mu.Unlock()
	if fail != nil {
		return identity.Issued{}, fail
	}
	who, raw, err := s.verifyHost(signed, identity.ActionRenewHost)
	if err != nil {
		return identity.Issued{}, err
	}
	var req identity.HostRenewal
	if err := json.Unmarshal(raw, &req); err != nil {
		return identity.Issued{}, err
	}
	csr, err := x509.ParseCertificateRequest(req.CSR)
	if err != nil {
		return identity.Issued{}, fmt.Errorf("%w: %v", signer.ErrInvalid, err)
	}
	if k, ok := csr.PublicKey.(interface{ Equal(crypto.PublicKey) bool }); !ok || !k.Equal(who.PublicKey) {
		return identity.Issued{}, fmt.Errorf("%w: a host renews under its own key", signer.ErrInvalid)
	}
	cert, der, err := s.hosts().sign(who.Subject, string(identity.RoleHost), csr.PublicKey, who.IPAddresses)
	if err != nil {
		return identity.Issued{}, err
	}
	return identity.Issued{Certificate: der, Serial: identity.SerialOf(cert), NotAfter: cert.NotAfter}, nil
}

// RenewPerson issues a person a certificate for a renewal it signed, for a new key, as mvm-signer's
// POST /v1/person-renew does. A test's certificates live hours, so every one is due.
func (s *Signer) RenewPerson(_ context.Context, signed []byte) (identity.Issued, error) {
	s.mu.Lock()
	fail := s.failRenew
	s.mu.Unlock()
	if fail != nil {
		return identity.Issued{}, fail
	}
	data, err := s.CA.CRL()
	if err != nil {
		return identity.Issued{}, err
	}
	crl, err := identity.VerifyCRL(s.CA.RevocationKey(), data)
	if err != nil {
		return identity.Issued{}, err
	}
	who, raw, err := identity.VerifyRequest(signed, identity.ActionRenewPerson, s.CA.Pool(), crl, time.Now())
	if err != nil || !identity.IsPersonRole(who.Role) {
		return identity.Issued{}, fmt.Errorf("%w: not a person's renewal: %v", inventory.ErrSignerRefused, err)
	}
	var req identity.PersonRenewal
	if err := json.Unmarshal(raw, &req); err != nil {
		return identity.Issued{}, err
	}
	csr, err := x509.ParseCertificateRequest(req.CSR)
	if err != nil {
		return identity.Issued{}, fmt.Errorf("%w: %v", signer.ErrInvalid, err)
	}
	if k, ok := csr.PublicKey.(interface{ Equal(crypto.PublicKey) bool }); !ok || k.Equal(who.PublicKey) {
		return identity.Issued{}, fmt.Errorf("%w: a person renews for a new key", signer.ErrInvalid)
	}
	cert, der, err := s.CA.sign(who.Subject, string(who.Role), csr.PublicKey, nil)
	if err != nil {
		return identity.Issued{}, err
	}
	return identity.Issued{Certificate: der, Serial: identity.SerialOf(cert), NotAfter: cert.NotAfter}, nil
}

// RetireHost records the serial that signed a host's retire, as mvm-signer's POST
// /v1/host-retire revokes every other.
func (s *Signer) RetireHost(_ context.Context, signed []byte) error {
	who, _, err := s.verifyHost(signed, identity.ActionRetireOwnHost)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failRetire != nil {
		return s.failRetire
	}
	s.retired = append(s.retired, who.Serial)
	return nil
}

// Retired returns the serials that signed a RetireHost, in order.
func (s *Signer) Retired() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.retired)
}

// Authorities answers CA as the operator and orch authorities and the hosts' as the host authority.
func (s *Signer) Authorities(context.Context) (identity.Authorities, error) {
	raw := s.CA.cert.Raw
	return identity.Authorities{Host: s.hosts().cert.Raw, Operator: raw, Orch: raw, RevocationKey: s.CA.RevocationKey()}, nil
}

// FailRevoke makes RevokeHost answer err from now on; nil makes it revoke again.
func (s *Signer) FailRevoke(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failRevoke = err
}

// RevokedHosts returns the hosts RevokeHost revoked, in order.
func (s *Signer) RevokedHosts() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.revokedHosts)
}

// RevokeHost implements inventory.Signer: it verifies the request as the signer does, root's or an
// operator's, and answers one revoked serial for the host.
func (s *Signer) RevokeHost(_ context.Context, signed []byte) (identity.HostSerials, error) {
	s.mu.Lock()
	fail := s.failRevoke
	s.mu.Unlock()
	if fail != nil {
		return identity.HostSerials{}, fail
	}
	id, body, err := identity.VerifyRequest(signed, identity.ActionRevokeHost, s.CA.Pool(), nil, time.Now())
	if err != nil || (id.Role != identity.RoleOperator && id.Role != identity.RoleRoot) {
		return identity.HostSerials{}, fmt.Errorf("%w: %v (role %q)", inventory.ErrSignerRefused, err, id.Role)
	}
	var req identity.HostSerialsRequest
	if err := json.Unmarshal(body, &req); err != nil {
		return identity.HostSerials{}, err
	}
	s.mu.Lock()
	s.revokedHosts = append(s.revokedHosts, req.HostID)
	s.mu.Unlock()
	return identity.HostSerials{HostID: req.HostID, Serials: []identity.HostSerial{{Serial: "0a" + req.HostID, Revoked: true}}}, nil
}

// Fail makes IssueHost answer err from now on; nil makes it sign again.
func (s *Signer) Fail(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fail = err
}

var _ inventory.Signer = (*Signer)(nil)

// Statement is the admission statement operator signs for the host holding the public key pub.
func Statement(t testing.TB, operator Identity, hostID string, pub []byte) []byte {
	t.Helper()
	sum := sha256.Sum256(pub)
	stmt, err := identity.SignAdmission(identity.Admission{
		HostID: hostID, HostKeySHA256: hex.EncodeToString(sum[:]), Region: "kr-seoul", ExpiresAt: time.Now().Add(time.Hour),
	}, operator.TLS.PrivateKey.(crypto.Signer), operator.Cert)
	if err != nil {
		t.Fatal(err)
	}
	return stmt
}

// Calls reports how many times IssueHost was called.
func (s *Signer) Calls() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

// IssueHost implements inventory.Signer.
func (s *Signer) IssueHost(_ context.Context, statement, csr []byte) ([]byte, error) {
	s.mu.Lock()
	s.calls++
	fail := s.fail
	s.mu.Unlock()
	if fail != nil {
		return nil, fail
	}
	data, err := s.CA.CRL()
	if err != nil {
		return nil, err
	}
	crl, err := identity.VerifyCRL(s.CA.RevocationKey(), data)
	if err != nil {
		return nil, err
	}
	_, adm, err := identity.VerifyAdmission(statement, s.CA.Pool(), crl, time.Now())
	if err != nil {
		return nil, fmt.Errorf("%w: %v", inventory.ErrSignerRefused, err)
	}
	c, err := x509.ParseCertificateRequest(csr)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKIXPublicKey(c.PublicKey)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(der)
	if hex.EncodeToString(sum[:]) != adm.HostKeySHA256 {
		return nil, fmt.Errorf("%w: the statement names another key", inventory.ErrSignerRefused)
	}
	return s.hosts().SignCSR(csr, adm.HostID, identity.RoleHost)
}

// CRL implements inventory.Signer.
func (s *Signer) CRL(context.Context) ([]byte, error) { return s.CA.CRL() }

// CRLReplica stands in for one mvm-signer replica's revocation list: it takes lists with
// PushCRL and merges them the way the signer does, serials and reissue nonces both, and Revoke adds
// a serial to its own.
type CRLReplica struct {
	ca     *CA
	mu     sync.Mutex
	seq    uint64
	set    map[string]struct{}
	nonces map[string]time.Time
	cur    []byte
}

// NewCRLReplica starts a replica holding the empty list at sequence 1.
func NewCRLReplica(t testing.TB, ca *CA) *CRLReplica {
	r := &CRLReplica{ca: ca, seq: 1, set: map[string]struct{}{}, nonces: map[string]time.Time{}}
	if err := r.sign(); err != nil {
		t.Fatal(err)
	}
	return r
}

func (r *CRLReplica) sign() error {
	crl := identity.CRL{Seq: r.seq, IssuedAt: time.Now(), Nonces: maps.Clone(r.nonces)}
	for s := range r.set {
		crl.Serials = append(crl.Serials, s)
	}
	sort.Strings(crl.Serials)
	b, err := r.ca.SignCRL(crl)
	r.cur = b
	return err
}

// Revoke adds the identity's serial and signs the next sequence.
func (r *CRLReplica) Revoke(id Identity) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.set[identity.SerialOf(id.Cert)] = struct{}{}
	r.seq++
	return r.sign()
}

// UseNonce records a reissue nonce, live until expiresAt, and signs the next sequence.
func (r *CRLReplica) UseNonce(nonce string, expiresAt time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.nonces[nonce] = expiresAt
	r.seq++
	return r.sign()
}

// CRL returns the list the replica holds.
func (r *CRLReplica) CRL(context.Context) ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.cur, nil
}

// PushCRL takes a list and returns the one held: the same with nothing new, the pushed one when it
// is newer and holds everything held, and otherwise the union signed at the higher sequence plus one.
func (r *CRLReplica) PushCRL(_ context.Context, data []byte) ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	in, err := identity.VerifyCRL(r.ca.RevocationKey(), data)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", inventory.ErrSignerRefused, err)
	}
	now := time.Now()
	ownSerials, ownNonces := len(r.set), len(r.nonces)
	for _, s := range in.Serials {
		r.set[s] = struct{}{}
	}
	for n, exp := range in.Nonces {
		if exp.After(now) {
			r.nonces[n] = exp
		}
	}
	if len(r.set) == ownSerials && len(r.nonces) == ownNonces {
		return r.cur, nil
	}
	if len(r.set) == len(in.Serials) && len(r.nonces) == len(in.Nonces) && in.Seq > r.seq {
		r.seq, r.cur = in.Seq, data
		return r.cur, nil
	}
	r.seq = max(r.seq, in.Seq) + 1
	return r.cur, r.sign()
}

// HasNonce reports whether the replica holds the reissue nonce.
func (r *CRLReplica) HasNonce(nonce string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, ok := r.nonces[nonce]
	return ok
}

// Has reports whether the replica holds the serial.
func (r *CRLReplica) Has(id Identity) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, ok := r.set[identity.SerialOf(id.Cert)]
	return ok
}

// Clock is a clock a test moves.
type Clock struct {
	mu  sync.Mutex
	now time.Time
}

// NewClock starts at the current time.
func NewClock() *Clock { return &Clock{now: time.Now()} }

// Now returns the clock's time.
func (c *Clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

// Advance moves the clock.
func (c *Clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// CallerToken is a registration token for the caller name, as root asks mvm-signer for one. It is
// taken once.
func (s *Signer) CallerToken(name string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tokens == nil {
		s.tokens = map[string]string{}
	}
	token := "naru-ct-" + rand.Text()
	s.tokens[token] = name
	return token
}

// RegisterCaller spends a token CallerToken gave for a caller certificate of 90 days, as
// mvm-signer's POST /v1/caller-register does.
func (s *Signer) RegisterCaller(_ context.Context, token string, csr []byte) (identity.Issued, error) {
	s.mu.Lock()
	name, ok := s.tokens[token]
	delete(s.tokens, token)
	s.mu.Unlock()
	if !ok {
		return identity.Issued{}, fmt.Errorf("%w: the registration token is not valid, or was spent or has expired", inventory.ErrSignerRefused)
	}
	return s.issueCaller(name, csr)
}

// RenewCaller issues a further caller certificate for a renewal signed in the last 30 days of the
// signing certificate, for a new key, once per certificate, as mvm-signer's POST /v1/caller-renew
// does.
func (s *Signer) RenewCaller(_ context.Context, signed []byte) (identity.Issued, error) {
	data, err := s.CA.CRL()
	if err != nil {
		return identity.Issued{}, err
	}
	crl, err := identity.VerifyCRL(s.CA.RevocationKey(), data)
	if err != nil {
		return identity.Issued{}, err
	}
	who, raw, err := identity.VerifyRequest(signed, identity.ActionRenewCaller, s.CA.Pool(), crl, time.Now())
	if err != nil || who.Role != identity.RoleCaller {
		return identity.Issued{}, fmt.Errorf("%w: not a caller's renewal: %v", inventory.ErrSignerRefused, err)
	}
	if time.Now().Before(who.NotAfter.Add(-identity.CallerRenewWindow)) {
		return identity.Issued{}, identity.ErrCallerNotDue
	}
	var req identity.CallerRenewal
	if err := json.Unmarshal(raw, &req); err != nil {
		return identity.Issued{}, err
	}
	if csr, err := x509.ParseCertificateRequest(req.CSR); err == nil {
		if k, ok := csr.PublicKey.(interface{ Equal(crypto.PublicKey) bool }); ok && k.Equal(who.PublicKey) {
			return identity.Issued{}, fmt.Errorf("%w: a renewal is for a new key", signer.ErrInvalid)
		}
	}
	s.mu.Lock()
	if s.renewed == nil {
		s.renewed = map[string]bool{}
	}
	renewed := s.renewed[who.Serial]
	s.renewed[who.Serial] = true
	s.mu.Unlock()
	if renewed {
		return identity.Issued{}, fmt.Errorf("%w: the certificate has renewed already", inventory.ErrSignerRefused)
	}
	return s.issueCaller(who.Subject, req.CSR)
}

func (s *Signer) issueCaller(name string, csrDER []byte) (identity.Issued, error) {
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return identity.Issued{}, fmt.Errorf("%w: %v", signer.ErrInvalid, err)
	}
	cert, der, err := s.CA.signUntil(name, string(identity.RoleCaller), csr.PublicKey, nil, time.Now().AddDate(0, 0, identity.MaxCallerDays), []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	if err != nil {
		return identity.Issued{}, err
	}
	return identity.Issued{Certificate: der, Serial: identity.SerialOf(cert), NotAfter: cert.NotAfter}, nil
}
