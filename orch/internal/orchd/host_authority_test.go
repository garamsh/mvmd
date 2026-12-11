package orchd_test

import (
	"context"
	"crypto/x509"
	"errors"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/garamsh/mvmd/lib/identity"
	"github.com/garamsh/mvmd/lib/orchapi"
	"github.com/garamsh/mvmd/orch/internal/orchtest"
)

// authorities stands in for the signer's GET /v1/ca, with an answer a test changes while orch runs.
type authorities struct {
	mu    sync.Mutex
	a     identity.Authorities
	err   error
	calls int
}

func (s *authorities) Authorities(context.Context) (identity.Authorities, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	return s.a, s.err
}

// answer makes the stand-in answer a, or err when it is set.
func (s *authorities) answer(a identity.Authorities, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.a, s.err = a, err
}

func (s *authorities) called() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

func offer(t *testing.T, key, hosts *orchtest.CA) identity.Authorities {
	t.Helper()
	a, err := key.Authorities(hosts)
	require.NoError(t, err)
	return a
}

var errSignerDown = errors.New("dial unix /run/mvm-signer/signer.sock: connect: no such file or directory")

// heartbeat is the status orch answers the heartbeat of id, 0 for success, and the message of a
// refusal.
func heartbeat(t *testing.T, o *one, id orchtest.Identity) (int, string) {
	t.Helper()
	err := o.c.Client(t, 0, &id).Heartbeat(t.Context())
	var refusal *orchapi.Error
	if errors.As(err, &refusal) {
		return refusal.Status, refusal.Message
	}
	require.NoError(t, err)
	return 0, ""
}

// joinedHost starts a member whose --ca holds clientCA, which takes the host authority from src
// when it is set, and admits a host the signer's host authority hosts issues a certificate.
func joinedHost(t *testing.T, ca, hosts *orchtest.CA, src *authorities, clientCA ...*orchtest.CA) (*one, orchtest.Identity) {
	t.Helper()
	opts := orchtest.Options{CA: ca, HostCA: hosts, ClientCA: clientCA}
	if src != nil {
		opts.Authorities = src
	}
	o := startOne(t, opts)
	id := o.admitted(t, newHost(t, "host-a"))
	_, err := id.Cert.Verify(x509.VerifyOptions{Roots: hosts.Pool(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	require.NoError(t, err, "setup: the host authority issued the host's certificate")
	_, err = id.Cert.Verify(x509.VerifyOptions{Roots: ca.Pool(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	require.Error(t, err, "setup: the host's certificate does not chain to orch's and the operators' authority")
	return o, id
}

// lastSeen is when orch last took a heartbeat of the one host it holds.
func lastSeen(t *testing.T, o *one) time.Time {
	t.Helper()
	hosts, err := o.op.Hosts(t.Context())
	require.NoError(t, err)
	require.Len(t, hosts, 1)
	return hosts[0].LastSeen
}

// A joined host's certificate chains to the signer's host authority, which spec.orch.ca need not
// hold: orch takes it from its signer (ADR 0097, #932). Without it the host's LAST SEEN stays never
// (#873).
func TestAJoinedHostReportsWithTheSignersHostAuthorityWhenOrchsCALacksIt(t *testing.T) {
	ca, hosts := orchtest.NewCA(t), orchtest.NewCANamed(t, "naru-signer-host-ca")

	o, id := joinedHost(t, ca, hosts, nil, ca)
	code, msg := heartbeat(t, o, id)
	require.Zero(t, code, msg)
	require.False(t, lastSeen(t, o).IsZero(), "the host was seen")

	// Control: the same member whose signer does not answer takes no host authority.
	down := &authorities{err: errSignerDown}
	o, id = joinedHost(t, ca, hosts, down, ca)
	code, msg = heartbeat(t, o, id)
	require.Equal(t, http.StatusUnauthorized, code)
	require.Equal(t, "a client certificate is required", msg)
	require.True(t, lastSeen(t, o).IsZero(), "the host was never seen")
}

func TestOrchTakesNoHostAuthorityTheRevocationKeyDidNotSign(t *testing.T) {
	ca, hosts := orchtest.NewCA(t), orchtest.NewCANamed(t, "naru-signer-host-ca")
	unsigned := offer(t, ca, hosts)
	unsigned.HostSignature = nil
	tests := []struct {
		name    string
		offered identity.Authorities
		code    int
	}{
		{"control: signed by the revocation key orch holds", offer(t, ca, hosts), 0},
		{"signed by another revocation key", offer(t, orchtest.NewCA(t), hosts), http.StatusUnauthorized},
		{"no signature, as a signer before naru ADR 0136 answers", unsigned, http.StatusUnauthorized},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			o, id := joinedHost(t, ca, hosts, &authorities{a: tt.offered}, ca)
			code, msg := heartbeat(t, o, id)
			require.Equal(t, tt.code, code, msg)
		})
	}
}

func TestAHostAuthorityListedInOrchsCAVerifiesAHostWhileTheSignerDoesNotAnswer(t *testing.T) {
	ca, hosts := orchtest.NewCA(t), orchtest.NewCANamed(t, "naru-signer-host-ca")

	o, id := joinedHost(t, ca, hosts, &authorities{err: errSignerDown}, ca, hosts)
	code, msg := heartbeat(t, o, id)
	require.Zero(t, code, msg)

	// Control: without it in spec.orch.ca the same host is refused.
	o, id = joinedHost(t, ca, hosts, &authorities{err: errSignerDown}, ca)
	code, _ = heartbeat(t, o, id)
	require.Equal(t, http.StatusUnauthorized, code)
}

// A signer that does not answer at start leaves the member without the host authority until it
// does; once taken, the authority outlasts the signer's next failure.
func TestOrchTakesTheHostAuthorityOnceTheSignerAnswersAndKeepsItWhenTheSignerFails(t *testing.T) {
	ca, hosts := orchtest.NewCA(t), orchtest.NewCANamed(t, "naru-signer-host-ca")
	src := &authorities{err: errSignerDown}
	o, id := joinedHost(t, ca, hosts, src, ca)
	code, _ := heartbeat(t, o, id)
	require.Equal(t, http.StatusUnauthorized, code, "before the signer answers")

	src.answer(offer(t, ca, hosts), nil)
	require.Eventually(t, func() bool {
		code, _ := heartbeat(t, o, id)
		return code == 0
	}, 10*time.Second, 50*time.Millisecond, "the member takes the host authority once the signer answers")

	src.answer(identity.Authorities{}, errSignerDown)
	after := src.called()
	require.Eventually(t, func() bool { return src.called() >= after+2 }, 10*time.Second, 50*time.Millisecond,
		"setup: the member read the signer that fails at least once")
	code, msg := heartbeat(t, o, id)
	require.Zero(t, code, msg)
}

// A host authority the signer replaces, for another key, replaces the one the member took: the
// member trusts the signer's current authority and not the one before it.
func TestARotatedHostAuthorityReplacesTheOneOrchTook(t *testing.T) {
	ca, hosts := orchtest.NewCA(t), orchtest.NewCANamed(t, "naru-signer-host-ca")
	src := &authorities{a: offer(t, ca, hosts)}
	o, old := joinedHost(t, ca, hosts, src, ca)
	code, msg := heartbeat(t, o, old)
	require.Zero(t, code, msg, "control: the host authority before the rotation")

	rotated := orchtest.NewCANamed(t, "naru-signer-host-ca-2")
	renewed := rotated.Issue(t, old.Cert.Subject.CommonName, identity.RoleHost)
	src.answer(offer(t, ca, rotated), nil)
	require.Eventually(t, func() bool {
		code, _ := heartbeat(t, o, renewed)
		return code == 0
	}, 10*time.Second, 50*time.Millisecond, "the member takes the rotated host authority")

	code, _ = heartbeat(t, o, old)
	require.Equal(t, http.StatusUnauthorized, code, "the authority the signer no longer answers")
}
