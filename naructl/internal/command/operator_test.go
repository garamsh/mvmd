package command_test

import (
	"cmp"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/naru/lib/identity"
	"github.com/garamsh/naru/naructl/internal/command"
)

// fakeSigner serves one unix socket the way naru-signer does and records what it was asked.
type fakeSigner struct {
	socket string
	roots  *x509.CertPool
	got    map[string]json.RawMessage
	who    map[string]identity.Identity
	status int
	// onCall, when set, is told each path the fake answers.
	onCall func(path string)
	// authorities is what GET /v1/ca answers, which needs no signature.
	authorities identity.Authorities
	// hostSerials is what the lookup and the revocation of a host answer, and orchSerials what the
	// revocation of an orch member does.
	hostSerials identity.HostSerials
	orchSerials identity.OrchSerials
	// refusal, when set, is the message of an answer that is not 200.
	refusal string
	// otherKey makes a person's renewal answer a certificate for another key than the one asked for,
	// and otherName one under another name.
	otherKey, otherName bool
}

func startFakeSigner(t *testing.T, roots *x509.CertPool) *fakeSigner {
	t.Helper()
	f := &fakeSigner{socket: shortSocketPath(t), roots: roots, got: map[string]json.RawMessage{}, who: map[string]identity.Identity{}, status: http.StatusOK}
	l, err := net.Listen("unix", f.socket)
	require.NoError(t, err)
	actions := map[string]string{"/v1/operator": identity.ActionIssueOperator, "/v1/caller-issue": identity.ActionIssueCaller, "/v1/caller-token": identity.ActionIssueCallerToken, "/v1/revoke": identity.ActionRevoke,
		"/v1/reissue-host": identity.ActionReissueHost, "/v1/register-host": identity.ActionRegisterHost, "/v1/retire-host": identity.ActionRetireHost,
		"/v1/lookup-host": identity.ActionLookupHost, "/v1/revoke-host": identity.ActionRevokeHost, "/v1/revoke-caller": identity.ActionRevokeCaller,
		"/v1/revoke-orch": identity.ActionRevokeOrch, "/v1/person-renew": identity.ActionRenewPerson, "/v1/revoke-person": identity.ActionRevokePerson}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/v1/ca" {
			_ = json.NewEncoder(w).Encode(f.authorities)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		who, body, err := identity.VerifyRequest(raw, actions[r.URL.Path], f.roots, &identity.CRL{}, time.Now())
		if err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		f.got[r.URL.Path], f.who[r.URL.Path] = body, who
		if f.onCall != nil {
			f.onCall(r.URL.Path)
		}
		if f.status != http.StatusOK {
			refusal := f.refusal
			if refusal == "" {
				refusal = "refused by the fake"
			}
			http.Error(w, refusal, f.status)
			return
		}
		if r.URL.Path == "/v1/revoke" || r.URL.Path == "/v1/register-host" || r.URL.Path == "/v1/retire-host" {
			_, _ = w.Write([]byte("crl"))
			return
		}
		if r.URL.Path == "/v1/person-renew" {
			var req identity.PersonRenewal
			_ = json.Unmarshal(body, &req)
			csr, _ := x509.ParseCertificateRequest(req.CSR)
			pub := csr.PublicKey
			if f.otherKey {
				other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				pub = &other.PublicKey
			}
			name := who.Subject
			if f.otherName {
				name = "mallory"
			}
			cert := issueFrom(t, caOf(t), name, who.Role, pub)
			_ = json.NewEncoder(w).Encode(identity.Issued{Certificate: cert.Raw, Serial: cert.SerialNumber.Text(16), NotAfter: cert.NotAfter})
			return
		}
		if r.URL.Path == "/v1/revoke-person" {
			var req identity.PersonRevokeRequest
			_ = json.Unmarshal(body, &req)
			_ = json.NewEncoder(w).Encode(identity.PersonRevocation{Name: req.Name, RevokedAt: time.Date(2026, 11, 28, 3, 0, 0, 0, time.UTC)})
			return
		}
		if r.URL.Path == "/v1/revoke-orch" {
			_ = json.NewEncoder(w).Encode(f.orchSerials)
			return
		}
		if r.URL.Path == "/v1/lookup-host" || r.URL.Path == "/v1/revoke-host" {
			_ = json.NewEncoder(w).Encode(f.hostSerials)
			return
		}
		if r.URL.Path == "/v1/reissue-host" {
			var rot identity.ReissueHostRequest
			_ = json.Unmarshal(body, &rot)
			csr, _ := x509.ParseCertificateRequest(rot.CSR)
			cert := issueFrom(t, caOf(t), rot.HostID, identity.RoleHost, csr.PublicKey)
			_ = json.NewEncoder(w).Encode(identity.Issued{Certificate: cert.Raw, Serial: cert.SerialNumber.Text(16), NotAfter: cert.NotAfter})
			return
		}
		if r.URL.Path == "/v1/revoke-caller" {
			var c identity.CallerRevokeRequest
			_ = json.Unmarshal(body, &c)
			_ = json.NewEncoder(w).Encode(identity.CallerRevocation{Name: c.Name, RevokedAt: time.Date(2026, 11, 25, 3, 0, 0, 0, time.UTC),
				Serials: []identity.CallerSerial{{Serial: "a1", Revoked: true}, {Serial: "b2", Parent: "a1", Revoked: true}}})
			return
		}
		if r.URL.Path == "/v1/caller-token" {
			var c identity.CallerTokenRequest
			_ = json.Unmarshal(body, &c)
			_ = json.NewEncoder(w).Encode(identity.CallerToken{Token: "naru-ct-for-" + c.Name, ExpiresAt: time.Now().Add(time.Duration(c.TTLSeconds) * time.Second)})
			return
		}
		if r.URL.Path == "/v1/caller-issue" {
			var c identity.CallerRequest
			_ = json.Unmarshal(body, &c)
			csr, _ := x509.ParseCertificateRequest(c.CSR)
			cert := issueFrom(t, caOf(t), c.Name, identity.RoleCaller, csr.PublicKey)
			_ = json.NewEncoder(w).Encode(identity.Issued{Certificate: cert.Raw, Serial: cert.SerialNumber.Text(16), NotAfter: cert.NotAfter})
			return
		}
		var req identity.IssueRequest
		_ = json.Unmarshal(body, &req)
		csr, _ := x509.ParseCertificateRequest(req.CSR)
		cert := issueFrom(t, caOf(t), req.Name, req.Role, csr.PublicKey)
		_ = json.NewEncoder(w).Encode(identity.Issued{Certificate: cert.Raw, Serial: cert.SerialNumber.Text(16), NotAfter: cert.NotAfter})
	})}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })
	return f
}

var testCA *person

type person struct {
	key  *ecdsa.PrivateKey
	cert *x509.Certificate
}

func caOf(t *testing.T) person {
	t.Helper()
	if testCA != nil {
		return *testCA
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-operator-ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	testCA = &person{key: key, cert: cert}
	return *testCA
}

func issueFrom(t *testing.T, ca person, cn string, role identity.Role, pub any) *x509.Certificate {
	t.Helper()
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: serial.Add(serial, big.NewInt(2)),
		Subject:      pkix.Name{CommonName: cn, OrganizationalUnit: []string{string(role)}},
		NotBefore:    time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, pub, ca.key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}

// adminFile writes an encrypted person file of role and returns it with a passphrase file.
func adminFile(t *testing.T, role identity.Role, passphrase string) (file, passFile string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	cert := issueFrom(t, caOf(t), "admin", role, &key.PublicKey)
	enc, err := identity.EncryptPerson(passphrase, identity.Person{Key: key, Cert: cert})
	require.NoError(t, err)
	dir := t.TempDir()
	file, passFile = filepath.Join(dir, "admin.person"), filepath.Join(dir, "pass")
	require.NoError(t, os.WriteFile(file, enc, 0o600))
	require.NoError(t, os.WriteFile(passFile, []byte(passphrase+"\n"), 0o600))
	return file, passFile
}

func csrFile(t *testing.T) (path string, pub *ecdsa.PublicKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "x"}}, key)
	require.NoError(t, err)
	path = filepath.Join(t.TempDir(), "x.csr")
	require.NoError(t, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), 0o600))
	return path, &key.PublicKey
}

func TestOperatorAdd_SendsARootSignedRequestForTheCSRAndWritesTheCertificate(t *testing.T) {
	pool := x509.NewCertPool()
	pool.AddCert(caOf(t).cert)
	f := startFakeSigner(t, pool)
	admin, pass := adminFile(t, identity.RoleRoot, "pw")
	csr, pub := csrFile(t)
	out := filepath.Join(t.TempDir(), "alice.crt")

	text, err := run(t, "operator", "add", "--admin", admin, "--passphrase-file", pass, "--csr", csr,
		"--name", "alice", "--role", "reader", "--socket", f.socket, "--out", out)
	require.NoError(t, err, text)

	assert.Equal(t, identity.RoleRoot, f.who["/v1/operator"].Role, "the request is signed with the admin file's key and certificate")
	var req identity.IssueRequest
	require.NoError(t, json.Unmarshal(f.got["/v1/operator"], &req))
	assert.Equal(t, "alice", req.Name)
	assert.Equal(t, identity.RoleReader, req.Role)

	data, err := os.ReadFile(out)
	require.NoError(t, err)
	block, _ := pem.Decode(data)
	require.NotNil(t, block)
	cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	assert.Equal(t, "alice", cert.Subject.CommonName)
	assert.True(t, cert.PublicKey.(*ecdsa.PublicKey).Equal(pub), "the certificate is for the key of the CSR")
	assert.Contains(t, text, "serial")
}

func TestOperatorAdd_StopsBeforeTheSignerOnABadPassphraseAndReportsItsRefusal(t *testing.T) {
	pool := x509.NewCertPool()
	pool.AddCert(caOf(t).cert)
	f := startFakeSigner(t, pool)
	admin, _ := adminFile(t, identity.RoleRoot, "pw")
	csr, _ := csrFile(t)
	wrong := filepath.Join(t.TempDir(), "wrong")
	require.NoError(t, os.WriteFile(wrong, []byte("nope\n"), 0o600))
	args := func(pass string) []string {
		return []string{"operator", "add", "--admin", admin, "--passphrase-file", pass, "--csr", csr, "--name", "alice", "--socket", f.socket, "--out", filepath.Join(t.TempDir(), "c")}
	}

	_, err := run(t, args(wrong)...)
	require.Error(t, err)
	assert.Empty(t, f.got, "nothing was sent")

	f.status = http.StatusForbidden
	good := filepath.Join(t.TempDir(), "good")
	require.NoError(t, os.WriteFile(good, []byte("pw\n"), 0o600))
	text, err := run(t, args(good)...)
	require.Error(t, err)
	assert.Contains(t, text, "refused")
	assert.Contains(t, text, "refused by the fake")
}

func TestOperatorRevoke_SendsTheSerialSignedByTheAdmin(t *testing.T) {
	pool := x509.NewCertPool()
	pool.AddCert(caOf(t).cert)
	f := startFakeSigner(t, pool)
	admin, pass := adminFile(t, identity.RoleOperator, "pw")

	text, err := run(t, "operator", "revoke", "--admin", admin, "--passphrase-file", pass, "--serial", "ABCD1234", "--socket", f.socket)
	require.NoError(t, err, text)
	var req identity.RevokeRequest
	require.NoError(t, json.Unmarshal(f.got["/v1/revoke"], &req))
	assert.Equal(t, "abcd1234", req.Serial)
	assert.Equal(t, identity.RoleOperator, f.who["/v1/revoke"].Role)

	_, err = run(t, "operator", "revoke", "--admin", admin, "--passphrase-file", pass, "--socket", f.socket)
	assert.Error(t, err, "the serial is required")
	_, err = run(t, "operator", "nonsense")
	assert.Error(t, err)
}

// fakeHost is a host API of h-1 that takes PUT /v1/identity: it records the pair it was given, and
// answers the serial of that certificate unless status says otherwise.
type fakeHost struct {
	srv *httptest.Server
	// ca is the file of the authority the host's certificate chains to, and addr the host's address.
	ca, addr string
	status   int
	got      map[string]string
	order    *[]string
	// caller is the role of the client certificate the PUT came with.
	caller identity.Role
	// answer, when set, is the serial the PUT answers in place of the delivered one's, and stale keeps
	// the host presenting its old certificate after the PUT.
	answer string
	stale  bool
	// name is the host ID the host's certificate names, h-1 unless set, and issuer the authority
	// that signs it in place of the one in ca.
	name   string
	issuer *tls.Certificate

	mu sync.Mutex
	// clients are the authorities the host verifies its clients' certificates against: the operator
	// authority unless a test sets others.
	clients   *x509.CertPool
	presented *tls.Certificate
}

// trust makes the host verify its clients against the authorities certs from the next handshake on.
func (h *fakeHost) trust(certs ...*x509.Certificate) {
	pool := x509.NewCertPool()
	for _, c := range certs {
		pool.AddCert(c)
	}
	h.mu.Lock()
	h.clients = pool
	h.mu.Unlock()
}

// serve makes the host present a certificate of the serial from the next handshake on, as a host
// that took the pair does. It is a certificate of name, h-1 unless a test sets another, signed by
// issuer, or by the test server's own certificate when issuer is unset.
func (h *fakeHost) serve(t *testing.T, serial *big.Int) {
	t.Helper()
	ca := cmp.Or(h.issuer, &h.srv.TLS.Certificates[0])
	parent, err := x509.ParseCertificate(ca.Certificate[0])
	require.NoError(t, err)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	name := cmp.Or(h.name, "h-1")
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: name}, DNSNames: []string{"example.com"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, parent, &key.PublicKey, ca.PrivateKey)
	require.NoError(t, err)
	h.mu.Lock()
	h.presented = &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	h.mu.Unlock()
}

// otherAuthority is a self-signed authority of cn that no test trusts unless it adds it.
func otherAuthority(t *testing.T, cn string) *tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

func startFakeHost(t *testing.T, order *[]string) *fakeHost {
	t.Helper()
	h := &fakeHost{status: http.StatusOK, order: order}
	h.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*h.order = append(*h.order, r.Method+" "+r.URL.Path)
		if len(r.TLS.PeerCertificates) > 0 {
			h.caller, _ = identity.RoleOf(r.TLS.PeerCertificates[0])
		}
		if h.status != http.StatusOK {
			w.WriteHeader(h.status)
			_, _ = w.Write([]byte(`{"error":"the host refused"}`))
			return
		}
		require.NoError(t, json.NewDecoder(r.Body).Decode(&h.got))
		b, _ := pem.Decode([]byte(h.got["certificate"]))
		cert, err := x509.ParseCertificate(b.Bytes)
		require.NoError(t, err)
		if !h.stale {
			h.serve(t, cert.SerialNumber)
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"serial": cmp.Or(h.answer, cert.SerialNumber.Text(16))})
	}))
	h.trust(caOf(t).cert)
	h.srv.TLS = &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
		h.mu.Lock()
		defer h.mu.Unlock()
		return &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: h.clients, Certificates: []tls.Certificate{*h.presented}}, nil
	}}
	h.srv.StartTLS()
	t.Cleanup(h.srv.Close)
	h.serve(t, big.NewInt(1))
	h.addr = h.srv.Listener.Addr().String()
	h.ca = filepath.Join(t.TempDir(), "host-ca.pem")
	require.NoError(t, os.WriteFile(h.ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: h.srv.Certificate().Raw}), 0o644))
	return h
}

func TestSignerRotateHost_DeliversThePairBeforeTheSignerRevokesAnything(t *testing.T) {
	pool := x509.NewCertPool()
	pool.AddCert(caOf(t).cert)
	f := startFakeSigner(t, pool)
	var order []string
	f.onCall = func(path string) { order = append(order, "signer "+path) }
	h := startFakeHost(t, &order)
	admin, pass := adminFile(t, identity.RoleOperator, "pw")

	text, err := run(t, "signer", "rotate-host", "--admin", admin, "--passphrase-file", pass, "--host-id", "h-1", "--host-ca", h.ca, "--host", h.addr, "--host-server-name", "example.com", "--socket", f.socket)
	require.NoError(t, err, text)
	assert.Equal(t, []string{"signer /v1/reissue-host", "PUT /v1/identity", "signer /v1/retire-host"}, order, "the host holds the new pair before the old serials are revoked")
	var req identity.ReissueHostRequest
	require.NoError(t, json.Unmarshal(f.got["/v1/reissue-host"], &req))
	assert.Equal(t, "h-1", req.HostID)
	assert.Equal(t, identity.RoleOperator, f.who["/v1/reissue-host"].Role)
	assert.Equal(t, identity.RoleOperator, h.caller, "the host API was called with --admin's certificate")

	kb, _ := pem.Decode([]byte(h.got["key"]))
	require.NotNil(t, kb)
	key, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
	require.NoError(t, err)
	cb, _ := pem.Decode([]byte(h.got["certificate"]))
	require.NotNil(t, cb)
	cert, err := x509.ParseCertificate(cb.Bytes)
	require.NoError(t, err)
	assert.True(t, key.(*ecdsa.PrivateKey).PublicKey.Equal(cert.PublicKey), "the certificate sent is for the key sent with it")
	var retire identity.RetireHostRequest
	require.NoError(t, json.Unmarshal(f.got["/v1/retire-host"], &retire))
	assert.Equal(t, cert.SerialNumber.Text(16), retire.Keep, "the serial that is kept is the delivered one")
	assert.Contains(t, text, "old serials are revoked")
}

func TestSignerRotateHost_RevokesNothingWhenTheSignerOrTheHostRefuses(t *testing.T) {
	pool := x509.NewCertPool()
	pool.AddCert(caOf(t).cert)
	f := startFakeSigner(t, pool)
	var order []string
	h := startFakeHost(t, &order)
	admin, pass := adminFile(t, identity.RoleOperator, "pw")
	args := []string{"signer", "rotate-host", "--admin", admin, "--passphrase-file", pass, "--host-id", "h-1", "--host-ca", h.ca, "--host", h.addr, "--host-server-name", "example.com", "--socket", f.socket}

	f.status = http.StatusConflict
	_, err := run(t, args...)
	require.Error(t, err)
	assert.Empty(t, order, "a refused issue sends nothing to the host")
	assert.NotContains(t, f.got, "/v1/retire-host")

	f.status = http.StatusOK
	h.status = http.StatusBadGateway
	_, err = run(t, args...)
	require.ErrorContains(t, err, "old pair is still valid and in use")
	assert.NotContains(t, err.Error(), "let it take", "a host that fails otherwise took --admin")
	assert.NotContains(t, f.got, "/v1/retire-host", "a host that did not take the pair leaves the old serials unrevoked")
}

func TestSignerRotateHost_ReachesTheSignerThroughANodesAPIWithTheHostAuthorityAndRefusesAMissingRoute(t *testing.T) {
	dep := newDeployment(t)
	dep.authority(t, "host")
	pool := x509.NewCertPool()
	pool.AddCert(caOf(t).cert)
	f := startFakeSigner(t, pool)
	var order []string
	f.onCall = func(path string) { order = append(order, "signer "+path) }
	node, roles := signerNode(t, dep, f.socket)
	h := startFakeHost(t, &order)
	// One --host-ca verifies both: the Node's certificate and the host's.
	nodeCA, err := os.ReadFile(filepath.Join(dep.ca, "host", "ca.pem"))
	require.NoError(t, err)
	hostCA, err := os.ReadFile(h.ca)
	require.NoError(t, err)
	both := filepath.Join(t.TempDir(), "host-ca.pem")
	require.NoError(t, os.WriteFile(both, append(nodeCA, hostCA...), 0o644))
	admin, pass := adminFile(t, identity.RoleOperator, "pw")
	base := []string{"signer", "rotate-host", "--admin", admin, "--passphrase-file", pass, "--host-id", "h-1", "--host-server-name", "example.com"}
	with := func(extra ...string) []string { return append(append([]string{}, base...), extra...) }

	text, err := run(t, with("--host-ca", both, "--host", h.addr, "--endpoint", node)...)
	require.NoError(t, err, text)
	assert.Equal(t, []string{"signer /v1/reissue-host", "PUT /v1/identity", "signer /v1/retire-host"}, order)
	assert.Equal(t, []string{"operator", "operator"}, *roles, "both signer calls went through the Node's API as --admin")
	assert.Equal(t, identity.RoleOperator, h.caller)

	order = nil
	for name, c := range map[string]struct {
		args []string
		want string
	}{
		"no host":             {with("--host-ca", both, "--endpoint", node), "--host is required"},
		"no host authority":   {with("--host", h.addr, "--socket", f.socket), "--host-ca is required"},
		"no route":            {with("--host-ca", both, "--host", h.addr), "--endpoint is required"},
		"a socket and config": {with("--host-ca", both, "--host", h.addr, "--socket", f.socket, "--config", "x"), "--socket and --config"},
		"a socket and a Node": {with("--host-ca", both, "--host", h.addr, "--socket", f.socket, "--endpoint", node), "without --socket"},
		"the removed client":  {with("--host-ca", both, "--host", h.addr, "--socket", f.socket, "--host-client", "x"), "unknown flag: --host-client"},
	} {
		t.Run(name, func(t *testing.T) {
			text, err := run(t, c.args...)
			require.Error(t, err)
			assert.Contains(t, text, c.want)
		})
	}
	assert.Empty(t, order, "every refusal came before a request")
}

// rotateOnce runs rotate-host of h-1 against a fresh signer and h, set up by setup, and returns the
// calls in order, the signer and the error.
func rotateOnce(t *testing.T, setup func(h *fakeHost)) ([]string, *fakeSigner, error) {
	t.Helper()
	pool := x509.NewCertPool()
	pool.AddCert(caOf(t).cert)
	f := startFakeSigner(t, pool)
	var order []string
	f.onCall = func(path string) { order = append(order, "signer "+path) }
	h := startFakeHost(t, &order)
	setup(h)
	admin, pass := adminFile(t, identity.RoleOperator, "pw")
	_, err := run(t, "signer", "rotate-host", "--admin", admin, "--passphrase-file", pass, "--host-id", "h-1", "--host-ca", h.ca, "--host", h.addr, "--host-server-name", "example.com", "--socket", f.socket)
	return order, f, err
}

func TestSignerRotateHost_RefusedByAHostThatTrustsNoOperatorAuthorityNamesTheStepThatLetsItTakeAdmin(t *testing.T) {
	// An earlier gen node gave hostd --client-ca holding its gen host-ca and orch's authority.
	oldHostCA, orchCA := otherAuthority(t, "gen host-ca"), otherAuthority(t, "orch")

	order, f, err := rotateOnce(t, func(h *fakeHost) { h.trust(oldHostCA.Leaf, orchCA.Leaf) })
	require.Error(t, err)
	assert.Contains(t, err.Error(), "old pair is still valid and in use")
	assert.Contains(t, err.Error(), `docs/operations/naru/rotate-a-host.md, "let it take <admin>"`, "the refusal names the runbook's step")
	assert.Equal(t, []string{"signer /v1/reissue-host"}, order, "the host took no PUT")
	assert.NotContains(t, f.got, "/v1/retire-host")

	_, _, err = rotateOnce(t, func(h *fakeHost) { h.status = http.StatusForbidden })
	require.Error(t, err)
	assert.Contains(t, err.Error(), `"let it take <admin>"`, "a host that takes the handshake and refuses the role names the step too")

	order, _, err = rotateOnce(t, func(h *fakeHost) { h.trust(oldHostCA.Leaf, orchCA.Leaf, caOf(t).cert) })
	require.NoError(t, err, "the step adds the operator authority to the host's client authorities")
	assert.Equal(t, []string{"signer /v1/reissue-host", "PUT /v1/identity", "signer /v1/retire-host"}, order)
}

func TestSignerRotateHost_SendsNothingToAHostWhoseCertificateIsAnotherHostsAndRevokesNothing(t *testing.T) {
	order, f, err := rotateOnce(t, func(h *fakeHost) {
		h.name = "h-2"
		h.serve(t, big.NewInt(1))
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), `presents the certificate of "h-2", not of --host-id h-1`)
	assert.NotContains(t, err.Error(), "let it take", "a host of another ID is not a host to give the operator authority")
	assert.Equal(t, []string{"signer /v1/reissue-host"}, order, "the new key was not sent")
	assert.NotContains(t, f.got, "/v1/retire-host")
}

func TestSignerRotateHost_RevokesNothingUntilTheHostItVerifiedReportsAndPresentsTheNewSerial(t *testing.T) {
	defer command.SetServingWait(2 * time.Second)()
	for name, c := range map[string]struct {
		setup func(h *fakeHost)
		want  string
		put   bool
	}{
		"another serial reported":   {func(h *fakeHost) { h.answer = "abc" }, "the host reports with serial abc", true},
		"the old pair still served": {func(h *fakeHost) { h.stale = true }, "its API does not present it", true},
		"a certificate of another authority": {func(h *fakeHost) {
			h.issuer = otherAuthority(t, "another host authority")
			h.serve(t, big.NewInt(1))
		}, "certificate signed by unknown authority", false},
	} {
		t.Run(name, func(t *testing.T) {
			order, f, err := rotateOnce(t, c.setup)
			require.Error(t, err)
			assert.Contains(t, err.Error(), c.want)
			assert.Equal(t, c.put, slices.Contains(order, "PUT /v1/identity"))
			assert.NotContains(t, f.got, "/v1/retire-host", "the old serials stay valid")
		})
	}
}

func TestSignerRotateHost_ThroughConfigReachesTheSignerAsTheConfigsNodeAndTheHostAsAdmin(t *testing.T) {
	signer, node, config := signerThroughNode(t)
	var order []string
	h := startFakeHost(t, &order)
	admin, pass := adminFile(t, identity.RoleOperator, "pw")

	text, err := run(t, "signer", "rotate-host", "--admin", admin, "--passphrase-file", pass, "--host-id", "h-1", "--host-ca", h.ca, "--host", h.addr, "--host-server-name", "example.com", "--config", config)
	require.NoError(t, err, text)
	assert.Contains(t, node.requests, "POST /v1/signer/reissue-host", "--config's Node carried the signer calls, not --host-ca's route")
	assert.Contains(t, node.requests, "POST /v1/signer/retire-host")
	assert.Equal(t, identity.RoleOperator, signer.who["/v1/retire-host"].Role)
	assert.Equal(t, identity.RoleOperator, h.caller)
}

func TestSignerRegisterHost_SendsTheSerialOfTheCertificateAndRefusesAnotherHostsOne(t *testing.T) {
	pool := x509.NewCertPool()
	pool.AddCert(caOf(t).cert)
	f := startFakeSigner(t, pool)
	admin, pass := adminFile(t, identity.RoleOperator, "pw")
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	cert := issueFrom(t, caOf(t), "h-1", identity.RoleHost, &key.PublicKey)
	file := filepath.Join(t.TempDir(), "host.crt")
	require.NoError(t, os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}), 0o644))

	_, err = run(t, "signer", "register-host", "--admin", admin, "--passphrase-file", pass, "--host-id", "h-2", "--cert", file, "--socket", f.socket)
	require.Error(t, err, "the certificate is h-1's")
	assert.NotContains(t, f.got, "/v1/register-host")

	text, err := run(t, "signer", "register-host", "--admin", admin, "--passphrase-file", pass, "--host-id", "h-1", "--cert", file, "--socket", f.socket)
	require.NoError(t, err, text)
	var req identity.RegisterHostRequest
	require.NoError(t, json.Unmarshal(f.got["/v1/register-host"], &req))
	assert.Equal(t, identity.RegisterHostRequest{HostID: "h-1", Serial: cert.SerialNumber.Text(16)}, req)
}

func TestSignerLookupHostAndRevokeHost_SignTheHostIDAndPrintTheSerialsTheSignerAnswers(t *testing.T) {
	pool := x509.NewCertPool()
	pool.AddCert(caOf(t).cert)
	f := startFakeSigner(t, pool)
	f.hostSerials = identity.HostSerials{HostID: "h-1", Serials: []identity.HostSerial{{Serial: "abc"}, {Serial: "def", Revoked: true}}}
	admin, pass := adminFile(t, identity.RoleOperator, "pw")

	text, err := run(t, "signer", "lookup-host", "--admin", admin, "--passphrase-file", pass, "--host-id", "h-1", "--socket", f.socket)
	require.NoError(t, err, text)
	var req identity.HostSerialsRequest
	require.NoError(t, json.Unmarshal(f.got["/v1/lookup-host"], &req))
	assert.Equal(t, identity.HostSerialsRequest{HostID: "h-1"}, req)
	assert.Contains(t, text, "abc valid")
	assert.Contains(t, text, "def revoked")
	assert.NotContains(t, f.got, "/v1/revoke-host", "a lookup revokes nothing")

	text, err = run(t, "signer", "revoke-host", "--admin", admin, "--passphrase-file", pass, "--host-id", "h-1", "--socket", f.socket)
	require.NoError(t, err, text)
	require.NoError(t, json.Unmarshal(f.got["/v1/revoke-host"], &req))
	assert.Equal(t, identity.HostSerialsRequest{HostID: "h-1"}, req)
	assert.Contains(t, text, "revoked every serial")
}

func TestSignerRevokeHost_NeedsAHostIDAndReportsTheSignersRefusal(t *testing.T) {
	pool := x509.NewCertPool()
	pool.AddCert(caOf(t).cert)
	f := startFakeSigner(t, pool)
	admin, pass := adminFile(t, identity.RoleOperator, "pw")

	_, err := run(t, "signer", "revoke-host", "--admin", admin, "--passphrase-file", pass, "--socket", f.socket)
	require.Error(t, err)
	assert.NotContains(t, f.got, "/v1/revoke-host", "nothing is sent without a host ID")

	f.status = http.StatusConflict
	_, err = run(t, "signer", "revoke-host", "--admin", admin, "--passphrase-file", pass, "--host-id", "h-9", "--socket", f.socket)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "409", "control: the same call is sent, the signer refuses it")
}

func TestSignerRevokeHost_AsksEverySignerAndPassesOneThatHoldsNoSerialForTheHost(t *testing.T) {
	pool := x509.NewCertPool()
	pool.AddCert(caOf(t).cert)
	own, other := startFakeSigner(t, pool), startFakeSigner(t, pool)
	own.hostSerials = identity.HostSerials{HostID: "control-2", Serials: []identity.HostSerial{{Serial: "abc", Revoked: true}}}
	other.status, other.refusal = http.StatusConflict, "the signer holds no certificate for this host: control-2; register the serial of its offline pair with naructl signer register-host"
	admin, pass := adminFile(t, identity.RoleOperator, "pw")

	text, err := run(t, "signer", "revoke-host", "--admin", admin, "--passphrase-file", pass, "--host-id", "control-2", "--socket", other.socket, "--socket", own.socket)
	require.NoError(t, err, text)
	for _, f := range []*fakeSigner{own, other} {
		var req identity.HostSerialsRequest
		require.NoError(t, json.Unmarshal(f.got["/v1/revoke-host"], &req), "every signer is asked")
		assert.Equal(t, identity.HostSerialsRequest{HostID: "control-2"}, req)
	}
	assert.Contains(t, text, "the signer at "+other.socket+" holds no serial for control-2", "a control host's own certificate is only at its own signer")
	assert.Contains(t, text, "the signer at "+own.socket+" revoked every serial it holds for control-2")
	assert.Contains(t, text, "abc revoked")

	_, err = run(t, "signer", "revoke-host", "--admin", admin, "--passphrase-file", pass, "--host-id", "control-2", "--socket", other.socket)
	require.Error(t, err, "no signer asked holds a serial for the host")
	assert.Contains(t, err.Error(), "naructl signer register-host", "the refusal names how to give a signer the serial")
}

func TestSignerRevokeOrch_AsksEverySignerAndPassesOneThatHoldsNoSerialForTheMember(t *testing.T) {
	pool := x509.NewCertPool()
	pool.AddCert(caOf(t).cert)
	own, other := startFakeSigner(t, pool), startFakeSigner(t, pool)
	own.orchSerials = identity.OrchSerials{Name: "orch-2", Serials: []identity.HostSerial{{Serial: "abc", Revoked: true}, {Serial: "def", Revoked: true}}}
	other.status, other.refusal = http.StatusConflict, "the signer holds no certificate for this orch member: orch-2"
	admin, pass := adminFile(t, identity.RoleOperator, "pw")

	text, err := run(t, "signer", "revoke-orch", "--admin", admin, "--passphrase-file", pass, "--name", "orch-2", "--socket", other.socket, "--socket", own.socket)
	require.NoError(t, err, text)
	for _, f := range []*fakeSigner{own, other} {
		var req identity.OrchSerialsRequest
		require.NoError(t, json.Unmarshal(f.got["/v1/revoke-orch"], &req), "every signer is asked")
		assert.Equal(t, identity.OrchSerialsRequest{Name: "orch-2"}, req)
	}
	assert.Contains(t, text, "the signer at "+other.socket+" holds no serial for orch-2")
	assert.Contains(t, text, "the signer at "+own.socket+" revoked every serial it holds for orch-2")
	assert.Contains(t, text, "def revoked")

	_, err = run(t, "signer", "revoke-orch", "--admin", admin, "--passphrase-file", pass, "--name", "orch-2", "--socket", other.socket)
	require.Error(t, err, "no signer asked holds a serial for the member")

	own.status, own.refusal = http.StatusForbidden, "the caller's role does not allow this"
	_, err = run(t, "signer", "revoke-orch", "--admin", admin, "--passphrase-file", pass, "--name", "orch-2", "--socket", own.socket, "--socket", other.socket)
	require.Error(t, err, "another refusal fails the command")
	assert.Contains(t, err.Error(), "403")

	_, err = run(t, "signer", "revoke-orch", "--admin", admin, "--passphrase-file", pass, "--socket", own.socket)
	require.Error(t, err, "nothing is sent without a name")
}
