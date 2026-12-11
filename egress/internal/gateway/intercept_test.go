package gateway_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/mvmd/lib/egressapi"
)

var github = egressapi.SecretRef{Caller: "alice", Name: "github"}

// boundTable is table(hosts...) whose workspace binds one secret, allowed for secretHosts.
func boundTable(hosts []string, secretHosts ...string) egressapi.Table {
	t := table(hosts...)
	t.Workspaces[0].Bindings = []egressapi.Binding{{Placeholder: "GH_TOKEN", Secret: github}}
	t.Secrets = []egressapi.Secret{{SecretRef: github, Hosts: secretHosts}}
	return t
}

// issuer is a root of the tests' own and its key, standing for a public CA a destination's
// certificate chains to.
type issuer struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newIssuer(t *testing.T) issuer {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return issuer{cert: cert, key: key}
}

// serveTLS starts a TLS server whose certificate the issuer signs for name, and points the
// fixture's dialer at it. It answers each request with its host, path and protocol.
func (f *fixture) serveTLS(is issuer, name string) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(f.t, err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, is.cert, &key.PublicKey, is.key)
	require.NoError(f.t, err)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.Host+r.URL.Path+" "+r.Proto)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	srv.EnableHTTP2 = true
	srv.StartTLS()
	f.t.Cleanup(srv.Close)
	f.mu.Lock()
	f.target = srv.Listener.Addr().String()
	f.mu.Unlock()
}

// client returns an HTTP client whose proxy is the gateway and that trusts only the workspace's CA.
func (f *fixture) client() *http.Client {
	pem, ok := f.gw.Authority(workspaceID)
	require.True(f.t, ok, "the gateway holds no CA for the workspace")
	pool := x509.NewCertPool()
	require.True(f.t, pool.AppendCertsFromPEM(pem))
	proxy := &url.URL{Scheme: "http", Host: f.gatewayAddr()}
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		Proxy: http.ProxyURL(proxy), TLSClientConfig: &tls.Config{RootCAs: pool}, ForceAttemptHTTP2: true}}
}

func TestGateway_InterceptsAConnectToAHostABoundSecretGoesTo(t *testing.T) {
	f := newFixture(t)
	is := newIssuer(t)
	f.roots.AddCert(is.cert)
	f.names["api.github.com"] = []netip.Addr{publicAddr}
	f.serveTLS(is, "api.github.com")
	require.NoError(t, f.gw.SetTable(boundTable([]string{"*.github.com"}, "api.github.com")))

	cl := f.client()
	resp, err := cl.Get("https://api.github.com/repos")
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "HTTP/1.1", resp.Proto, "the gateway offers HTTP/1.1 alone, to a client that asks for HTTP/2")
	assert.Equal(t, "api.github.com/repos HTTP/1.1", body(t, resp), "the request reached the destination unchanged, over HTTP/1.1")
	require.NotEmpty(t, resp.TLS.PeerCertificates)
	assert.Equal(t, "mvm-egress workspace "+workspaceID, resp.TLS.PeerCertificates[0].Issuer.CommonName,
		"the workspace's TLS ended at the gateway, with a leaf of the workspace's CA")

	cl.CloseIdleConnections() // the tunnel is recorded when it ends
	line := f.waitLine("egress tunnel")
	assert.Equal(t, "intercepted", line["outcome"])
	assert.Equal(t, "api.github.com", line["host"])
	assert.Equal(t, []netip.AddrPort{netip.AddrPortFrom(publicAddr, 443)}, f.dials(), "the gateway dials the address it checked")
}

func TestGateway_RefusesAnInterceptedDestinationWhoseCertificateDoesNotVerify(t *testing.T) {
	trusted, untrusted := newIssuer(t), newIssuer(t)
	tests := []struct {
		name   string
		issuer issuer
		cn     string
	}{
		{"a certificate the trust store refuses", untrusted, "api.github.com"},
		{"a certificate for another name", trusted, "other.github.com"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t)
			f.roots.AddCert(trusted.cert)
			f.names["api.github.com"] = []netip.Addr{publicAddr}
			require.NoError(t, f.gw.SetTable(boundTable([]string{"api.github.com"}, "api.github.com")))

			f.serveTLS(trusted, "api.github.com")
			resp, _, _ := f.send(connectTo("api.github.com:443"))
			require.Equal(t, http.StatusOK, resp.StatusCode, "control: a certificate of a trusted issuer for the host is taken")

			f.serveTLS(tt.issuer, tt.cn)
			resp, _, _ = f.send(connectTo("api.github.com:443"))
			assert.Equal(t, http.StatusBadGateway, resp.StatusCode)
			assert.Contains(t, body(t, resp), "did not verify")
			line := f.waitLine("egress refused")
			assert.Equal(t, "the destination's certificate did not verify for its host", line["reason"])
			assert.Equal(t, "api.github.com", line["host"])
		})
	}
}

func TestGateway_TunnelsAnAllowedHostNoBoundSecretGoesTo(t *testing.T) {
	f := newFixture(t)
	f.names["plain.example.net"] = []netip.Addr{publicAddr}
	require.NoError(t, f.gw.SetTable(boundTable([]string{"api.github.com", "plain.example.net"}, "api.github.com")))
	_, ok := f.gw.Authority(workspaceID)
	require.True(t, ok, "control: the workspace has a CA")

	resp, c, br := f.send(connectTo("plain.example.net:443"))
	require.Equal(t, http.StatusOK, resp.StatusCode)
	_, err := io.WriteString(c, "ping")
	require.NoError(t, err)
	got := make([]byte, 4)
	_, err = io.ReadFull(br, got)
	require.NoError(t, err)
	assert.Equal(t, "ping", string(got), "the bytes reached the destination as they were sent, with no TLS opened")
	require.NoError(t, c.(*net.TCPConn).CloseWrite())
	_, err = io.ReadAll(br)
	require.NoError(t, err)
	assert.Equal(t, "carried", f.waitLine("egress tunnel")["outcome"])
}

func TestGateway_KeepsACAsHostsFixedFromWhenItWasMade(t *testing.T) {
	f := newFixture(t)
	f.names["new.github.com"] = []netip.Addr{publicAddr}
	require.NoError(t, f.gw.SetTable(boundTable([]string{"*.github.com"}, "api.github.com")))
	before, ok := f.gw.Authority(workspaceID)
	require.True(t, ok)

	require.NoError(t, f.gw.SetTable(boundTable([]string{"*.github.com"}, "api.github.com", "new.github.com")))
	after, ok := f.gw.Authority(workspaceID)
	require.True(t, ok)
	assert.Equal(t, before, after, "a secret's widened hosts do not make a new CA")

	resp, c, br := f.send(connectTo("new.github.com:443"))
	require.Equal(t, http.StatusOK, resp.StatusCode)
	_, err := io.WriteString(c, "ping")
	require.NoError(t, err)
	got := make([]byte, 4)
	_, err = io.ReadFull(br, got)
	require.NoError(t, err)
	assert.Equal(t, "ping", string(got), "a host added after the CA was made is tunnelled")
}

func TestGateway_KeepsTheCAAcrossARestartAndRemovesItWithTheWorkspace(t *testing.T) {
	state := t.TempDir()
	first := newFixtureIn(t, state)
	require.NoError(t, first.gw.SetTable(boundTable([]string{"api.github.com"}, "api.github.com")))
	before, ok := first.gw.Authority(workspaceID)
	require.True(t, ok)
	require.NoError(t, first.gw.Close())

	again := newFixtureIn(t, state)
	require.NoError(t, again.gw.SetTable(boundTable([]string{"api.github.com"}, "api.github.com")))
	after, ok := again.gw.Authority(workspaceID)
	require.True(t, ok)
	assert.Equal(t, before, after, "a restart keeps the CA the guest trusts")

	empty := table()
	empty.Workspaces = nil
	require.NoError(t, again.gw.SetTable(empty))
	_, ok = again.gw.Authority(workspaceID)
	assert.False(t, ok, "a table without the workspace drops its CA")
	_, err := os.Stat(filepath.Join(state, workspaceID+".json"))
	assert.ErrorIs(t, err, os.ErrNotExist, "and removes its file")

	require.NoError(t, again.gw.SetTable(boundTable([]string{"api.github.com"}, "api.github.com")))
	made, ok := again.gw.Authority(workspaceID)
	require.True(t, ok)
	assert.NotEqual(t, before, made, "a workspace created again gets a new CA")
}

func TestGateway_RemovesAtItsFirstTableACAWhoseWorkspaceIsGone(t *testing.T) {
	state := t.TempDir()
	first := newFixtureIn(t, state)
	require.NoError(t, first.gw.SetTable(boundTable([]string{"api.github.com"}, "api.github.com")))
	require.NoError(t, first.gw.Close())
	_, err := os.Stat(filepath.Join(state, workspaceID+".json"))
	require.NoError(t, err, "control: the CA's file is kept when the gateway stops")

	again := newFixtureIn(t, state)
	empty := table()
	empty.Workspaces = nil
	require.NoError(t, again.gw.SetTable(empty))
	_, err = os.Stat(filepath.Join(state, workspaceID+".json"))
	assert.ErrorIs(t, err, os.ErrNotExist, "the first table holds no such workspace: its CA is removed")
}
