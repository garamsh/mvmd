package proxy_test

import (
	"bufio"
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
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/naru/lib/hostapi"
	"github.com/garamsh/naru/lib/identity"
)

// clientCA is a test authority that issues caller certificates.
type clientCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newClientCA(t *testing.T) clientCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(100), Subject: pkix.Name{CommonName: "client CA"}, IsCA: true, BasicConstraintsValid: true,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return clientCA{cert, key}
}

func (a clientCA) pem() string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: a.cert.Raw}))
}

// caller issues the client certificate of the caller name, with serial.
func (a clientCA) caller(t *testing.T, serial int64, name string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: name, OrganizationalUnit: []string{string(identity.RoleCaller)}},
		NotBefore:    time.Now().Add(-time.Minute), NotAfter: time.Now().Add(30 * time.Minute),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, a.cert, &key.PublicKey, a.key)
	require.NoError(t, err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// writeCallers writes a table with the caller trust trust, and loads it.
func (f *fixture) writeCallers(revision int64, trust *hostapi.CallerTrust, routes ...hostapi.Route) {
	f.t.Helper()
	raw, err := json.Marshal(hostapi.RoutesFile{
		RoutesRequest: hostapi.RoutesRequest{Revision: revision, SentAt: f.received, Routes: routes, Callers: trust},
		ReceivedAt:    f.received,
	})
	require.NoError(f.t, err)
	f.writeRaw(raw)
	require.NoError(f.t, f.routes.Load())
}

// status asks name for / as a client presenting certs, and returns the status, or the error of a
// connection the proxy refused.
func (f *fixture) status(name string, certs ...tls.Certificate) (int, error) {
	f.t.Helper()
	c := f.client(false)
	c.Transport.(*http.Transport).TLSClientConfig.Certificates = certs
	resp, err := c.Get("https://" + name + "/")
	if err != nil {
		return 0, err
	}
	_ = resp.Body.Close()
	return resp.StatusCode, nil
}

func callerRoute(name, machine string, port int, caller string) hostapi.Route {
	r := httpRoute(name, machine, port)
	r.Caller = caller
	return r
}

func TestProxy_ServesACallerOnlyRouteToThatCallerAlone(t *testing.T) {
	b := newBackend(t)
	ca, other := newClientCA(t), newClientCA(t)
	f := newFixture(t, time.Hour, "")
	f.writeCallers(2, &hostapi.CallerTrust{Authorities: ca.pem()}, callerRoute(nameA, machineA, b.port, "garam"))

	_, err := f.status(nameA)
	assert.Error(t, err, "no certificate")
	_, err = f.status(nameA, ca.caller(t, 7, "someone"))
	assert.Error(t, err, "another caller")
	_, err = f.status(nameA, other.caller(t, 7, "garam"))
	assert.Error(t, err, "another authority")
	assert.Zero(t, b.hits.Load(), "a refused client reaches no Machine")

	got, err := f.status(nameA, ca.caller(t, 7, "garam"))
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, got)
}

func TestProxy_RefusesARevokedCallerOfACallerOnlyRoute(t *testing.T) {
	b := newBackend(t)
	ca := newClientCA(t)
	f := newFixture(t, time.Hour, "")
	cert := ca.caller(t, 7, "garam")
	route := callerRoute(nameA, machineA, b.port, "garam")

	f.writeCallers(2, &hostapi.CallerTrust{Authorities: ca.pem(), Serials: []string{"7"}}, route)
	_, err := f.status(nameA, cert)
	assert.Error(t, err, "a revoked serial")

	f.writeCallers(3, &hostapi.CallerTrust{Authorities: ca.pem(), Revoked: map[string]time.Time{"garam": time.Now()}}, route)
	_, err = f.status(nameA, cert)
	assert.Error(t, err, "a revoked caller")
	assert.Zero(t, b.hits.Load())
}

func TestProxy_ChecksTheCallerOfEveryRequestOfAConnection(t *testing.T) {
	b := newBackend(t)
	ca := newClientCA(t)
	f := newFixture(t, time.Hour, "")
	trust := &hostapi.CallerTrust{Authorities: ca.pem()}
	open := httpRoute(nameB, machineB, b.port)
	f.writeCallers(2, trust, open, callerRoute(nameA, machineA, b.port, "garam"))

	// A connection opened for an open name, reused for the caller-only one.
	c, err := f.dialTLS(&tls.Config{ServerName: nameB, NextProtos: []string{"http/1.1"}})
	require.NoError(t, err)
	defer func() { _ = c.Close() }()
	resp := request(t, c, bufio.NewReader(c), nameA)
	_, _ = io.Copy(io.Discard, resp.Body)
	assert.Equal(t, http.StatusMisdirectedRequest, resp.StatusCode)

	// A caller's connection that outlives the caller's revocation.
	mine, err := f.dialTLS(&tls.Config{ServerName: nameA, NextProtos: []string{"http/1.1"}, Certificates: []tls.Certificate{ca.caller(t, 7, "garam")}})
	require.NoError(t, err)
	defer func() { _ = mine.Close() }()
	br := bufio.NewReader(mine)
	resp = request(t, mine, br, nameA)
	_, _ = io.Copy(io.Discard, resp.Body)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	trust.Serials = []string{"7"}
	f.writeCallers(3, trust, open, callerRoute(nameA, machineA, b.port, "garam"))
	resp = request(t, mine, br, nameA)
	_, _ = io.Copy(io.Discard, resp.Body)
	assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	assert.Equal(t, int64(1), b.hits.Load())
}

func TestProxy_CarriesACallerOnlyTCPServiceForThatCallerAlone(t *testing.T) {
	port, got := tcpBackend(t)
	ca := newClientCA(t)
	f := newFixture(t, time.Hour, "")
	route := callerRoute(nameA, machineA, port, "garam")
	route.Protocol = hostapi.RouteTCP
	f.writeCallers(2, &hostapi.CallerTrust{Authorities: ca.pem()}, route)

	if c, err := f.dialTLS(&tls.Config{ServerName: nameA}); err == nil {
		// TLS 1.3 tells a client of the refusal on its first read.
		require.NoError(t, c.SetDeadline(time.Now().Add(5*time.Second)))
		_, _ = c.Write([]byte("ping"))
		_, err = c.Read(make([]byte, 1))
		assert.Error(t, err)
		_ = c.Close()
	}
	select {
	case b := <-got:
		t.Fatalf("an unauthenticated client reached the Machine: %q", b)
	case <-time.After(200 * time.Millisecond):
	}

	c, err := f.dialTLS(&tls.Config{ServerName: nameA, Certificates: []tls.Certificate{ca.caller(t, 7, "garam")}})
	require.NoError(t, err)
	defer func() { _ = c.Close() }()
	_, err = c.Write([]byte("ping"))
	require.NoError(t, err)
	require.NoError(t, c.CloseWrite())
	select {
	case b := <-got:
		assert.Equal(t, "ping", string(b))
	case <-time.After(5 * time.Second):
		t.Fatal("the caller's bytes did not reach the Machine")
	}
}

func TestProxy_ServesNoCallerOnlyRouteOfATableWithoutCallerTrust(t *testing.T) {
	b := newBackend(t)
	ca := newClientCA(t)
	f := newFixture(t, time.Hour, "")
	f.writeCallers(2, nil, callerRoute(nameA, machineA, b.port, "garam"), httpRoute(nameB, machineB, b.port))

	_, err := f.status(nameA, ca.caller(t, 7, "garam"))
	assert.Error(t, err)
	got, err := f.status(nameB)
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, got)
}
