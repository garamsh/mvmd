package signer_test

import (
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/garamsh/mvmd/lib/identity"
	"github.com/garamsh/mvmd/orch/internal/inventory"
	"github.com/garamsh/mvmd/orch/internal/signer"
)

// serve listens on a unix socket with h and returns a client of it.
func serve(t *testing.T, h http.Handler) *signer.Client {
	t.Helper()
	// t.TempDir carries the test's name, which with a long TMPDIR passes the 107 bytes of a socket path.
	dir, err := os.MkdirTemp("", "s")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "s.sock")
	l, err := net.Listen("unix", path)
	require.NoError(t, err)
	srv := &http.Server{Handler: h}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })
	return signer.New(path)
}

func TestIssueHostSendsTheStatementAndTheRequestAndReturnsTheCertificate(t *testing.T) {
	var got struct{ Statement, CSR []byte }
	c := serve(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "POST /v1/host", r.Method+" "+r.URL.Path)
		require.NoError(t, json.NewDecoder(r.Body).Decode(&got))
		_ = json.NewEncoder(w).Encode(map[string][]byte{"certificate": []byte("CERT")})
	}))
	cert, err := c.IssueHost(t.Context(), []byte("stmt"), []byte("csr"))
	require.NoError(t, err)
	block, rest := pem.Decode(cert)
	require.NotNil(t, block, "the signer's DER certificate is returned as PEM")
	require.Empty(t, rest)
	require.Equal(t, "CERTIFICATE", block.Type)
	require.Equal(t, "CERT", string(block.Bytes))
	require.Equal(t, "stmt", string(got.Statement))
	require.Equal(t, "csr", string(got.CSR))
}

func TestARefusalIsDistinguishedFromAFailure(t *testing.T) {
	status := http.StatusForbidden
	c := serve(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "no", status)
	}))
	_, err := c.IssueHost(t.Context(), []byte("s"), []byte("c"))
	require.ErrorIs(t, err, inventory.ErrSignerRefused)

	status = http.StatusInternalServerError
	_, err = c.IssueHost(t.Context(), []byte("s"), []byte("c"))
	require.Error(t, err)
	require.NotErrorIs(t, err, inventory.ErrSignerRefused, "a failure of the signer is not the operator's refusal")
}

func TestCRL(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/crl", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("signed-crl")) })
	c := serve(t, mux)
	crl, err := c.CRL(t.Context())
	require.NoError(t, err)
	require.Equal(t, "signed-crl", string(crl))
}

func TestPushCRLSendsTheListAsTheBodyAndReturnsTheListTheSignerHolds(t *testing.T) {
	var got []byte
	status := http.StatusOK
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/crl", func(w http.ResponseWriter, r *http.Request) {
		got, _ = io.ReadAll(r.Body)
		if status != http.StatusOK {
			http.Error(w, "no", status)
			return
		}
		_, _ = w.Write([]byte("held-crl"))
	})
	c := serve(t, mux)
	held, err := c.PushCRL(t.Context(), []byte("pushed-crl"))
	require.NoError(t, err)
	require.Equal(t, "pushed-crl", string(got), "the signed list goes as it is, not wrapped")
	require.Equal(t, "held-crl", string(held))

	status = http.StatusForbidden
	_, err = c.PushCRL(t.Context(), []byte("forged"))
	require.ErrorIs(t, err, inventory.ErrSignerRefused)
}

func TestAnAnswerLongerThanTheBoundIsRefusedNotCut(t *testing.T) {
	c := serve(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(make([]byte, 8<<20+1))
	}))
	_, err := c.IssueHost(t.Context(), []byte("stmt"), []byte("csr"))
	require.ErrorContains(t, err, "longer than")
}

func TestRegistrationAndRenewalReachTheirRoutesAndKeepTheSignersRefusals(t *testing.T) {
	status, body := http.StatusOK, `{"certificate":"Q0VSVA==","serial":"1"}`
	var paths []string
	c := serve(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.Method+" "+r.URL.Path)
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	_, err := c.RegisterCaller(t.Context(), "tok", []byte("csr"))
	require.NoError(t, err)
	_, err = c.RenewCaller(t.Context(), []byte("signed"))
	require.NoError(t, err)
	require.Equal(t, []string{"POST /v1/caller-register", "POST /v1/caller-renew"}, paths)

	status, body = http.StatusConflict, identity.ErrCallerNotDue.Error()+": renew from then"
	_, err = c.RenewCaller(t.Context(), []byte("signed"))
	require.ErrorIs(t, err, identity.ErrCallerNotDue)

	body = "the signer has not taken the revocation list lately"
	_, err = c.RenewCaller(t.Context(), []byte("signed"))
	require.Error(t, err)
	require.NotErrorIs(t, err, identity.ErrCallerNotDue, "another conflict is not a renewal before its time")

	status, body = http.StatusBadRequest, "bad csr"
	_, err = c.RegisterCaller(t.Context(), "tok", []byte("csr"))
	require.ErrorIs(t, err, signer.ErrInvalid)
}

func TestAHostsRenewalAndRetireReachTheirRoutesAsSignedAndANotDueIsKept(t *testing.T) {
	var paths, bodies []string
	status, body := http.StatusOK, `{"certificate":"Qw==","serial":"0a"}`
	c := serve(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		paths, bodies = append(paths, r.Method+" "+r.URL.Path), append(bodies, string(b))
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	issued, err := c.RenewHost(t.Context(), []byte(`{"signed":1}`))
	require.NoError(t, err)
	require.Equal(t, "0a", issued.Serial)
	require.NoError(t, c.RetireHost(t.Context(), []byte(`{"signed":2}`)))
	body = `{"host":"SA=="}`
	a, err := c.Authorities(t.Context())
	require.NoError(t, err)
	require.Equal(t, []byte("H"), a.Host)
	require.Equal(t, []string{"POST /v1/host-renew", "POST /v1/host-retire", "GET /v1/ca"}, paths)
	require.Equal(t, []string{`{"signed":1}`, `{"signed":2}`, ""}, bodies, "the signed bytes pass unchanged")

	status, body = http.StatusConflict, identity.ErrHostNotDue.Error()+": renew from then"
	_, err = c.RenewHost(t.Context(), []byte(`{}`))
	require.ErrorIs(t, err, identity.ErrHostNotDue)
	body = "another conflict"
	_, err = c.RenewHost(t.Context(), []byte(`{}`))
	require.NotErrorIs(t, err, identity.ErrHostNotDue, "another conflict is not a renewal before its time")
	require.NotErrorIs(t, err, signer.ErrUnknownHost)

	body = "the signer holds no certificate for this host: serial 0a is not one of host-1's"
	require.ErrorIs(t, c.RetireHost(t.Context(), []byte(`{}`)), signer.ErrUnknownHost, "a serial the signer does not hold")
}

func TestAPersonsRenewalReachesItsRouteAsSignedAndANotDueIsKept(t *testing.T) {
	var paths, bodies []string
	status, body := http.StatusOK, `{"certificate":"Qw==","serial":"0c"}`
	c := serve(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		paths, bodies = append(paths, r.Method+" "+r.URL.Path), append(bodies, string(b))
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	issued, err := c.RenewPerson(t.Context(), []byte(`{"signed":3}`))
	require.NoError(t, err)
	require.Equal(t, "0c", issued.Serial)
	require.Equal(t, []string{"POST /v1/person-renew"}, paths)
	require.Equal(t, []string{`{"signed":3}`}, bodies, "the signed bytes pass unchanged")

	status, body = http.StatusConflict, identity.ErrPersonNotDue.Error()+": renew from then"
	_, err = c.RenewPerson(t.Context(), []byte(`{}`))
	require.ErrorIs(t, err, identity.ErrPersonNotDue)
	body = "another conflict"
	_, err = c.RenewPerson(t.Context(), []byte(`{}`))
	require.NotErrorIs(t, err, identity.ErrPersonNotDue, "another conflict is not a renewal before its time")
}

func TestAnOrchMembersRenewalAndRetireReachTheirRoutesAsSignedAndANotDueIsKept(t *testing.T) {
	var paths, bodies []string
	status, body := http.StatusOK, `{"certificate":"Qw==","serial":"0b"}`
	c := serve(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		paths, bodies = append(paths, r.Method+" "+r.URL.Path), append(bodies, string(b))
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	issued, err := c.RenewOrch(t.Context(), []byte(`{"signed":1}`))
	require.NoError(t, err)
	require.Equal(t, "0b", issued.Serial)
	require.NoError(t, c.RetireOrch(t.Context(), []byte(`{"signed":2}`)))
	require.Equal(t, []string{"POST /v1/orch-renew", "POST /v1/orch-retire"}, paths)
	require.Equal(t, []string{`{"signed":1}`, `{"signed":2}`}, bodies, "the signed bytes pass unchanged")

	status, body = http.StatusConflict, identity.ErrOrchNotDue.Error()+": renew from then"
	_, err = c.RenewOrch(t.Context(), []byte(`{}`))
	require.ErrorIs(t, err, identity.ErrOrchNotDue)
	body = "another conflict"
	_, err = c.RenewOrch(t.Context(), []byte(`{}`))
	require.NotErrorIs(t, err, identity.ErrOrchNotDue, "another conflict is not a renewal before its time")

	body = "the signer holds no certificate for this orch member: serial 0b is not one of orch-1's"
	require.ErrorIs(t, c.RetireOrch(t.Context(), []byte(`{}`)), signer.ErrUnknownOrch, "a serial the signer does not hold")
	body = "a later certificate of this orch member supersedes the one that signed: serial 0c, after 0b"
	err = c.RetireOrch(t.Context(), []byte(`{}`))
	require.Error(t, err)
	require.NotErrorIs(t, err, signer.ErrUnknownOrch, "control: another conflict is kept")
}
