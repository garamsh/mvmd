package command_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/naru/lib/identity"
)

// signerThroughNode is a fake signer on a socket and a fake Node whose API forwards /v1/signer to it.
func signerThroughNode(t *testing.T) (*fakeSigner, *fakeNode, string) {
	t.Helper()
	dep := newDeployment(t)
	apiAuthority(t, dep)
	pool := x509.NewCertPool()
	pool.AddCert(caOf(t).cert)
	signer := startFakeSigner(t, pool)
	node := newFakeNode(t, dep)
	node.signerSocket = signer.socket
	return signer, node, node.clientFile(t, dep, "admin")
}

func TestSignerCommands_ThroughANodesAPIReachTheSignerAtItsOwnPath(t *testing.T) {
	signer, node, config := signerThroughNode(t)
	admin, pass := adminFile(t, identity.RoleRoot, "pw")
	csr, _ := csrFile(t)
	out := filepath.Join(t.TempDir(), "alice.crt")

	text, err := run(t, "operator", "add", "--admin", admin, "--passphrase-file", pass, "--csr", csr,
		"--name", "alice", "--role", "reader", "--config", config, "--endpoint", node.addr(), "--out", out)
	require.NoError(t, err, text)

	assert.Contains(t, node.requests, "POST /v1/signer/operator", "the request went to the Node API")
	assert.Equal(t, identity.RoleRoot, signer.who["/v1/operator"].Role, "and reached the signer at /v1/operator with the admin file's signature")
	_, err = os.Stat(out)
	require.NoError(t, err, "the certificate the signer issued came back")

	text, err = run(t, "operator", "revoke", "--admin", admin, "--passphrase-file", pass, "--serial", "ABCD", "--config", config)
	require.NoError(t, err, text)
	var req identity.RevokeRequest
	require.NoError(t, json.Unmarshal(signer.got["/v1/revoke"], &req))
	assert.Equal(t, "abcd", req.Serial)
}

func TestSignerCommands_AReaderClientFileIsRefusedByTheNodeAndTheSignerHearsNothing(t *testing.T) {
	signer, _, _ := signerThroughNode(t)
	admin, pass := adminFile(t, identity.RoleRoot, "pw")

	// The fake Node lets a reader GET and refuses anything else; revoke is a POST.
	dep := newDeployment(t)
	apiAuthority(t, dep)
	other := newFakeNode(t, dep)
	other.signerSocket = signer.socket
	reader := other.clientFile(t, dep, "reader")

	text, err := run(t, "operator", "revoke", "--admin", admin, "--passphrase-file", pass, "--serial", "AB", "--config", reader)
	require.Error(t, err)
	assert.Contains(t, text, "refused")
	assert.Contains(t, text, "403")
	assert.Empty(t, signer.got, "nothing reached the signer")
}

func TestSignerCommands_TakeExactlyOneOfSocketAndConfigAndEndpointOnlyWithConfig(t *testing.T) {
	signer, _, config := signerThroughNode(t)
	admin, pass := adminFile(t, identity.RoleRoot, "pw")
	base := []string{"operator", "revoke", "--admin", admin, "--passphrase-file", pass, "--serial", "AB"}
	with := func(extra ...string) []string { return append(append([]string{}, base...), extra...) }

	text, err := run(t, with("--socket", signer.socket, "--config", config)...)
	require.Error(t, err)
	assert.Contains(t, text, "--socket and --config")

	text, err = run(t, with()...)
	require.Error(t, err)
	assert.Contains(t, text, "--socket, --config or --host-ca is required")

	text, err = run(t, with("--socket", signer.socket, "--endpoint", "10.0.0.1")...)
	require.Error(t, err)
	assert.Contains(t, text, "--endpoint")
	assert.Empty(t, signer.got, "every refusal came before a request")

	text, err = run(t, with("--socket", signer.socket)...)
	require.NoError(t, err, text)
	assert.NotEmpty(t, signer.got)
}

func TestSignerCommands_EachOfTheSixTakesConfig(t *testing.T) {
	_, _, config := signerThroughNode(t)
	for _, args := range [][]string{
		{"operator", "add"}, {"operator", "revoke"}, {"signer", "bundle"}, {"signer", "restore"}, {"signer", "reissue-root"}, {"orch", "issue"},
	} {
		t.Run(args[0]+" "+args[1], func(t *testing.T) {
			text, err := run(t, append(args, "--config", config, "--socket", "x")...)
			require.Error(t, err)
			assert.Contains(t, text, "--socket and --config", "the flag is known, and the pair is refused")
		})
	}
}

// signerNode is a Node whose API serves the host authority's pair, as one whose signer issues it
// its certificate does, verifies its clients against the operator authority the signer issues
// people's certificates from, and forwards /v1/signer to the signer's socket. It returns its
// address and the role of each certificate it forwarded for.
func signerNode(t *testing.T, dep deployment, socket string) (string, *[]string) {
	t.Helper()
	pool := x509.NewCertPool()
	pool.AddCert(caOf(t).cert)
	var mu sync.Mutex
	var roles []string
	proxy := &httputil.ReverseProxy{
		Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		}},
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme, pr.Out.URL.Host, pr.Out.URL.Path = "http", "naru-signer", "/v1"+strings.TrimPrefix(pr.In.URL.Path, "/v1/signer")
		},
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		role, err := identity.RoleOf(r.TLS.VerifiedChains[0][0])
		if err != nil || !strings.HasPrefix(r.URL.Path, "/v1/signer/") {
			http.Error(w, "refused", http.StatusForbidden)
			return
		}
		mu.Lock()
		roles = append(roles, string(role))
		mu.Unlock()
		proxy.ServeHTTP(w, r)
	}))
	srv.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, MinVersion: tls.VersionTLS13,
		Certificates: []tls.Certificate{servingPair(t, dep, net.ParseIP("127.0.0.1"))}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv.Listener.Addr().String(), &roles
}

func TestSignerCommands_ReachTheSignerThroughANodesAPIAsTheirPersonWithTheHostAuthority(t *testing.T) {
	dep := newDeployment(t)
	mustRun(t, "gen", "host-ca", "--ca-dir", dep.ca)
	hostCA := filepath.Join(dep.ca, "host", "ca.pem")
	pool := x509.NewCertPool()
	pool.AddCert(caOf(t).cert)
	signer := startFakeSigner(t, pool)
	addr, roles := signerNode(t, dep, signer.socket)
	root, pass := adminFile(t, identity.RoleRoot, "pw")

	text, err := run(t, "operator", "revoke", "--admin", root, "--passphrase-file", pass, "--serial", "ABCD", "--host-ca", hostCA, "--endpoint", addr)
	require.NoError(t, err, text)
	assert.Equal(t, []string{"root"}, *roles, "the Node saw --admin's certificate")
	assert.Equal(t, identity.RoleRoot, signer.who["/v1/revoke"].Role, "and the signer --admin's signature")

	signer.authorities = identity.Authorities{Orch: authorityCert(t, "orch").Raw, Operator: authorityCert(t, "operator").Raw, Host: authorityCert(t, "host").Raw}
	text, err = run(t, "signer", "ca", "--identity", root, "--passphrase-file", pass, "--host-ca", hostCA, "--endpoint", addr)
	require.NoError(t, err, text)
	assert.Contains(t, text, "# host authority", "signer ca, which signs nothing, names its person with --identity")

	other, otherRoles := signerNode(t, dep, signer.socket)
	text, err = run(t, "signer", "revoke-host", "--admin", root, "--passphrase-file", pass, "--host-id", "h-1", "--host-ca", hostCA, "--endpoint", addr, "--endpoint", other)
	require.NoError(t, err, text)
	assert.Len(t, *otherRoles, 1, "revoke-host asks the signer of every --endpoint as --admin")

	foreign, foreignPass := foreignPerson(t, t.TempDir())
	_, err = run(t, "operator", "revoke", "--admin", foreign, "--passphrase-file", foreignPass, "--serial", "AB", "--host-ca", hostCA, "--endpoint", addr)
	assert.Error(t, err, "control: a person of an authority the Node does not trust is refused at the handshake")

	for name, c := range map[string]struct {
		args []string
		want string
	}{
		"no endpoint":       {[]string{"operator", "revoke", "--admin", root, "--passphrase-file", pass, "--serial", "AB", "--host-ca", hostCA}, "--endpoint is required"},
		"with a socket too": {[]string{"operator", "revoke", "--admin", root, "--passphrase-file", pass, "--serial", "AB", "--host-ca", hostCA, "--endpoint", addr, "--socket", signer.socket}, "--socket and --host-ca"},
		"no person":         {[]string{"signer", "ca", "--host-ca", hostCA, "--endpoint", addr}, "--identity is required"},
		"reissue-root":      {[]string{"signer", "reissue-root", "--host-ca", hostCA}, "unknown flag: --host-ca"},
	} {
		t.Run(name, func(t *testing.T) {
			text, err := run(t, c.args...)
			require.Error(t, err)
			assert.Contains(t, text, c.want)
		})
	}
}
