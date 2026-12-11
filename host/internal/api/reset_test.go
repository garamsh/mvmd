package api

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/naru/lib/hostapi"
	"github.com/garamsh/naru/lib/identity"
)

// resetEnv is a server whose reset is configured: the marker file, the host ID, and a Reboot that
// reports on rebooted. check, when not nil, is the CheckPair the server calls before it clears the disk.
type resetEnv struct {
	*env
	marker     string
	rebooted   chan struct{}
	failReboot bool
}

func startReset(t *testing.T, check func(context.Context) error, list *identity.RevocationList) *resetEnv {
	t.Helper()
	return startSignerReset(t, check, list, nil)
}

// startSignerReset is startReset on a host whose reset knows signer of it.
func startSignerReset(t *testing.T, check func(context.Context) error, list *identity.RevocationList, signer *SignerNode) *resetEnv {
	t.Helper()
	re := &resetEnv{marker: filepath.Join(t.TempDir(), "reset.json"), rebooted: make(chan struct{}, 1)}
	re.env = startEnvRevoking(t, netip.MustParseAddr("10.1.0.1"), true, list, func(d *Deps) {
		d.HostID, d.ResetMarker, d.CheckPair, d.Signer = "host-1", re.marker, check, signer
		if signer != nil {
			d.Now = func() time.Time { return resetNow }
		}
		d.Reboot = func() error {
			if re.failReboot {
				return errors.New("no")
			}
			re.rebooted <- struct{}{}
			return nil
		}
	})
	return re
}

func (re *resetEnv) markerScope(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(re.marker)
	require.NoError(t, err)
	var m resetMarker
	require.NoError(t, json.Unmarshal(b, &m))
	return m.Scope
}

func TestReset_RecordsTheScopeForInitAndRebootsAfterTheAnswer(t *testing.T) {
	for _, scope := range []string{hostapi.ResetStore, hostapi.ResetData, hostapi.ResetAll} {
		t.Run(scope, func(t *testing.T) {
			re := startReset(t, nil, nil)

			code, b := re.do(t, re.as(t, ProvisionerOrganization), "POST", "/v1/reset", hostapi.ResetRequest{Scope: scope, Confirm: "host-1"})

			require.Equal(t, 202, code, string(b))
			assert.Equal(t, scope, re.markerScope(t))
			select {
			case <-re.rebooted:
			case <-time.After(5 * time.Second):
				t.Fatal("the host did not reboot")
			}
		})
	}
}

func TestReset_RefusesWhatItCannotCarryOutAndLeavesNoMarker(t *testing.T) {
	re := startReset(t, nil, nil)
	prov := re.as(t, ProvisionerOrganization)
	cases := []struct {
		name string
		who  func() (int, []byte)
		code int
	}{
		{"a reader", func() (int, []byte) {
			return re.do(t, re.as(t, ReaderOrganization), "POST", "/v1/reset", hostapi.ResetRequest{Scope: "store", Confirm: "host-1"})
		}, 403},
		{"another host's ID", func() (int, []byte) {
			return re.do(t, prov, "POST", "/v1/reset", hostapi.ResetRequest{Scope: "store", Confirm: "host-2"})
		}, 422},
		{"no confirmation", func() (int, []byte) {
			return re.do(t, prov, "POST", "/v1/reset", hostapi.ResetRequest{Scope: "store"})
		}, 422},
		{"an unknown scope", func() (int, []byte) {
			return re.do(t, prov, "POST", "/v1/reset", hostapi.ResetRequest{Scope: "everything", Confirm: "host-1"})
		}, 422},
		{"an unknown field", func() (int, []byte) {
			return re.do(t, prov, "POST", "/v1/reset", map[string]any{"scope": "store", "confirm": "host-1", "force": true})
		}, 400},
	}
	for _, c := range cases {
		code, _ := c.who()
		assert.Equal(t, c.code, code, c.name)
	}
	_, err := os.Stat(re.marker)
	assert.True(t, os.IsNotExist(err), "a refused reset left a marker")
	assert.Empty(t, re.rebooted, "a refused reset rebooted")

	// The control: the same call from a provisioner with the right ID is accepted.
	code, _ := re.do(t, prov, "POST", "/v1/reset", hostapi.ResetRequest{Scope: "store", Confirm: "host-1"})
	assert.Equal(t, 202, code)
}

func TestReset_AHostStartedWithoutOneAnswers501(t *testing.T) {
	e := start(t)
	code, _ := e.do(t, e.as(t, ProvisionerOrganization), "POST", "/v1/reset", hostapi.ResetRequest{Scope: "store", Confirm: "x"})
	assert.Equal(t, 501, code)
}

func TestReset_ARebootThatFailsRemovesTheMarker(t *testing.T) {
	re := startReset(t, nil, nil)
	re.failReboot = true

	code, _ := re.do(t, re.as(t, ProvisionerOrganization), "POST", "/v1/reset", hostapi.ResetRequest{Scope: "store", Confirm: "host-1"})

	require.Equal(t, 202, code)
	require.Eventually(t, func() bool { _, err := os.Stat(re.marker); return os.IsNotExist(err) }, 5*time.Second, 20*time.Millisecond,
		"a reset that did not reboot stayed recorded, and the next boot for another reason would carry it out")
}

func TestReset_ScopeAllIsRefusedWhileThePairThatWouldServeIsRevoked(t *testing.T) {
	var verdict error
	re := startReset(t, func(context.Context) error { return verdict }, nil)
	prov := re.as(t, ProvisionerOrganization)

	// The control: while the pair is not revoked scope all is accepted.
	code, b := re.do(t, prov, "POST", "/v1/reset", hostapi.ResetRequest{Scope: hostapi.ResetAll, Confirm: "host-1"})
	require.Equal(t, 202, code, string(b))
	require.NoError(t, os.Remove(re.marker))
	<-re.rebooted

	verdict = errors.Join(errors.New("the certificate in the configuration's pair is on the revocation list"), identity.ErrRevoked)
	code, b = re.do(t, prov, "POST", "/v1/reset", hostapi.ResetRequest{Scope: hostapi.ResetAll, Confirm: "host-1"})
	require.Equal(t, 409, code)
	var eb hostapi.ErrorBody
	require.NoError(t, json.Unmarshal(b, &eb))
	assert.Equal(t, hostapi.CodeRevokedPair, eb.Code)
	_, err := os.Stat(re.marker)
	assert.True(t, os.IsNotExist(err), "a refused reset left a marker")

	// Scopes store and data leave the stored pair on the disk (naru ADR 0129), so neither is refused.
	for _, scope := range []string{hostapi.ResetStore, hostapi.ResetData} {
		code, _ = re.do(t, prov, "POST", "/v1/reset", hostapi.ResetRequest{Scope: scope, Confirm: "host-1"})
		assert.Equal(t, 202, code, scope)
		assert.Equal(t, scope, re.markerScope(t))
		require.NoError(t, os.Remove(re.marker))
		<-re.rebooted
	}
}

// resetNow is the clock of the resets of a host that runs the signer.
var resetNow = time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)

// validRestore is a spec.signer.restore the signer of naru-host-1 would take at resetNow: for that
// Node and the bundle beside it, signed a minute ago and expiring in an hour.
func validRestore() SignerRestore {
	return SignerRestore{
		Request:      identity.RestoreRequest{Nonce: strings.Repeat("a", identity.MinNonceLen), BundleSHA256: "b1", HostID: "naru-host-1", NotBefore: resetNow.Add(-time.Minute)},
		ExpiresAt:    resetNow.Add(time.Hour),
		BundleSHA256: "b1",
	}
}

// restoreWith is a SignerNode.Restore that reads validRestore changed by change.
func restoreWith(change func(*SignerRestore)) func() (SignerRestore, error) {
	r := validRestore()
	change(&r)
	return func() (SignerRestore, error) { return r, nil }
}

// refusedWith asserts that a reset of scope was refused with 409 and code, and left no marker.
func (re *resetEnv) refusedWith(t *testing.T, scope, code string) string {
	t.Helper()
	status, b := re.do(t, re.as(t, ProvisionerOrganization), "POST", "/v1/reset", hostapi.ResetRequest{Scope: scope, Confirm: "host-1"})
	require.Equal(t, 409, status, "%s: %s", scope, b)
	var eb hostapi.ErrorBody
	require.NoError(t, json.Unmarshal(b, &eb))
	assert.Equal(t, code, eb.Code, scope)
	assert.NoFileExists(t, re.marker, "a refused reset left a marker")
	return eb.Error
}

// accepted asserts that a reset of scope was recorded, and waits for its reboot.
func (re *resetEnv) accepted(t *testing.T, scope string) {
	t.Helper()
	status, b := re.do(t, re.as(t, ProvisionerOrganization), "POST", "/v1/reset", hostapi.ResetRequest{Scope: scope, Confirm: "host-1"})
	require.Equal(t, 202, status, "%s: %s", scope, b)
	assert.Equal(t, scope, re.markerScope(t))
	require.NoError(t, os.Remove(re.marker))
	<-re.rebooted
}

func TestReset_ASignerHostsDataIsResetOnlyWithARestoreTheSignerWouldTake(t *testing.T) {
	for _, c := range []struct {
		name    string
		restore func() (SignerRestore, error)
		says    string
	}{
		{"no spec.signer.restore", nil, "no spec.signer.restore"},
		{"an authorisation that cannot be read", func() (SignerRestore, error) { return SignerRestore{}, errors.New("not a signed request") }, "not a signed request"},
		{"an authorisation for another host", restoreWith(func(r *SignerRestore) { r.Request.HostID = "naru-host-2" }), `"naru-host-2"`},
		{"an authorisation for the host ID, not the Node's metadata.name", restoreWith(func(r *SignerRestore) { r.Request.HostID = "host-1" }), `"host-1"`},
		{"an authorisation for another bundle", restoreWith(func(r *SignerRestore) { r.Request.BundleSHA256 = "b2" }), "not spec.signer.restore.bundle"},
		{"an authorisation signed too far ahead of the clock", restoreWith(func(r *SignerRestore) {
			r.Request.NotBefore = resetNow.Add(identity.MaxRestoreSkew + time.Second)
		}), "ahead of this host's clock"},
		{"an authorisation that lives longer than the signer allows", restoreWith(func(r *SignerRestore) {
			r.Request.NotBefore = r.ExpiresAt.Add(-identity.MaxRestoreTTL - time.Second)
		}), "more than " + identity.MaxRestoreTTL.String()},
		{"an authorisation with a nonce shorter than the signer takes", restoreWith(func(r *SignerRestore) {
			r.Request.Nonce = strings.Repeat("a", identity.MinNonceLen-1)
		}), "nonce"},
		{"an authorisation with a nonce longer than the signer takes", restoreWith(func(r *SignerRestore) {
			r.Request.Nonce = strings.Repeat("a", identity.MaxNonceLen+1)
		}), "nonce"},
		{"an authorisation that expired", restoreWith(func(r *SignerRestore) { r.ExpiresAt = resetNow }), "less than " + RestoreMargin.String()},
		{"an authorisation with less than the margin left", restoreWith(func(r *SignerRestore) {
			r.ExpiresAt = resetNow.Add(RestoreMargin - time.Second)
		}), "which the reboot before the signer restores needs"},
	} {
		t.Run(c.name, func(t *testing.T) {
			re := startSignerReset(t, nil, nil, &SignerNode{Name: "naru-host-1", Restore: c.restore})
			msg := re.refusedWith(t, hostapi.ResetData, hostapi.CodeSignerRestore)
			assert.Contains(t, msg, "spec.signer.restore")
			assert.Contains(t, msg, c.says)
		})
	}
	t.Run("the control: a restore for the Node's metadata.name with the margin left", func(t *testing.T) {
		re := startSignerReset(t, nil, nil, &SignerNode{Name: "naru-host-1", Restore: restoreWith(func(r *SignerRestore) {
			r.ExpiresAt = resetNow.Add(RestoreMargin)
			r.Request.NotBefore = resetNow.Add(identity.MaxRestoreSkew)
		})})
		re.accepted(t, hostapi.ResetData)
	})
	t.Run("the control: a restore that lives exactly as long as the signer allows", func(t *testing.T) {
		re := startSignerReset(t, nil, nil, &SignerNode{Name: "naru-host-1", Restore: restoreWith(func(r *SignerRestore) {
			r.Request.NotBefore = r.ExpiresAt.Add(-identity.MaxRestoreTTL)
		})})
		re.accepted(t, hostapi.ResetData)
	})
}

func TestReset_ScopeAllOfASignerHostIsRefusedEvenWithARestoreAndScopeStoreIsNot(t *testing.T) {
	re := startSignerReset(t, nil, nil, &SignerNode{Name: "naru-host-1", Restore: restoreWith(func(*SignerRestore) {})})

	msg := re.refusedWith(t, hostapi.ResetAll, hostapi.CodeSignerHost)
	assert.Contains(t, msg, "re-install the host from the release disks")
	re.accepted(t, hostapi.ResetData) // the control: the same host takes scope data
	re.accepted(t, hostapi.ResetStore)
}

func TestReset_AHostThatCannotTellWhetherItRunsTheSignerTakesOnlyScopeStore(t *testing.T) {
	re := startSignerReset(t, nil, nil, &SignerNode{Unknown: "the seed does not parse", Restore: restoreWith(func(*SignerRestore) {})})

	for _, scope := range []string{hostapi.ResetData, hostapi.ResetAll} {
		assert.Contains(t, re.refusedWith(t, scope, hostapi.CodeSignerHost), "the seed does not parse")
	}
	re.accepted(t, hostapi.ResetStore)
}

func TestMaintenanceHandler_ServesOnlyTheReportAndTheReset(t *testing.T) {
	srv := New(Deps{Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Metrics: prometheus.NewRegistry(), HostID: "host-1"})
	h := srv.MaintenanceHandler(MaintenanceInfo{HostID: "host-1", Reason: "refused"})
	e := serveHandler(t, h)

	code, b := e.do(t, e.as(t, ReaderOrganization), "GET", "/v1/maintenance", nil)
	require.Equal(t, 200, code)
	var m hostapi.Maintenance
	require.NoError(t, json.Unmarshal(b, &m))
	assert.Equal(t, hostapi.Maintenance{HostID: "host-1", Reason: "refused"}, m)

	code, _ = e.do(t, e.as(t, ReaderOrganization), "GET", "/v1/microvms", nil)
	assert.Equal(t, 404, code, "a microVM call has no runtime behind it")
	code, _ = e.do(t, e.as(t, "other"), "GET", "/v1/maintenance", nil)
	assert.Equal(t, 403, code, "the role is checked here as everywhere")
}

// serveHandler serves h on a listener of its own, as a maintenance host does, with a client CA the
// returned env issues from.
func serveHandler(t *testing.T, h http.Handler) *env {
	t.Helper()
	ca, srvCA := newAuthority(t, "clients"), newAuthority(t, "servers")
	pair, _, _ := srvCA.issue(t, nil, true)
	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	e := &env{addr: ln.Addr().String(), ca: ca, pool: x509.NewCertPool()}
	e.pool.AddCert(srvCA.cert)
	ctx, stop := context.WithCancel(context.Background())
	t.Cleanup(stop)
	srv := New(Deps{Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Metrics: prometheus.NewRegistry()})
	go func() {
		_ = srv.ServeHandler(ctx, ln, ServerTLS(func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &pair, nil }, pool, nil), h)
	}()
	return e
}

func TestHost_ReportsTheIDAResetConfirms(t *testing.T) {
	re := startReset(t, nil, nil)

	code, b := re.do(t, re.as(t, ReaderOrganization), "GET", "/v1/host", nil)

	require.Equal(t, 200, code)
	var h hostapi.Host
	require.NoError(t, json.Unmarshal(b, &h))
	assert.Equal(t, "host-1", h.HostID)
}
