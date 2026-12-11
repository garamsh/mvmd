package member_test

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/mvmd/lib/identity"
	"github.com/garamsh/mvmd/orch/internal/member"
	"github.com/garamsh/mvmd/orch/internal/orchtest"
	"github.com/garamsh/mvmd/orch/internal/renewal"
)

// TestEtcdRefusesAHostCertificateOnItsClientAndPeerPorts starts a member as mvm-orchd does: --ca
// holds the host authority beside the orch authority, as spec.orch.ca must for the API, and etcd
// trusts the file Prepare writes.
func TestEtcdRefusesAHostCertificateOnItsClientAndPeerPorts(t *testing.T) {
	orch, hosts := orchtest.NewCA(t), orchtest.NewCA(t)
	dir := t.TempDir()
	files := orch.IssueFiles(t, dir, "m1")
	bundle := filepath.Join(dir, "bundle.crt")
	require.NoError(t, os.WriteFile(bundle, append(orch.PEM(), hosts.PEM()...), 0o644))
	cfg := renewal.Config{
		FirstCert: files.Cert, Key: files.Key, CA: bundle,
		CertFile: filepath.Join(dir, "renewed", "orch.crt"), Store: filepath.Join(dir, "renewed", "ca-store.pem"), EtcdCA: filepath.Join(dir, "renewed", "etcd-ca.pem"),
	}
	require.NoError(t, renewal.Prepare(t.Context(), cfg))

	var m *member.Member
	var peer, client string
	var err error
	for range 5 {
		ports := orchtest.EtcdPorts(t, 2)
		peer, client = fmt.Sprintf("https://127.0.0.1:%d", ports[0]), fmt.Sprintf("https://127.0.0.1:%d", ports[1])
		m, err = member.Start(t.Context(), member.Config{
			Name: "m1", DataDir: dir + "/etcd", PeerURL: peer, ClientURL: client, InitialCluster: "m1=" + peer, State: member.StateNew,
			Cert: cfg.CertFile, Key: cfg.Key, CA: cfg.EtcdCA,
		})
		if !errors.Is(err, syscall.EADDRINUSE) {
			break
		}
	}
	require.NoError(t, err)
	t.Cleanup(m.Close)

	version := func(url string, id orchtest.Identity) error {
		hc := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12, RootCAs: orch.Pool(), Certificates: []tls.Certificate{id.TLS},
		}}}
		resp, err := hc.Get(url + "/version")
		if err != nil {
			return err
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("answered %d", resp.StatusCode)
		}
		return nil
	}
	host := hosts.Issue(t, "h-0123456789abcdef", identity.RoleHost)
	member2 := orch.Issue(t, "m2", identity.RoleOrch)
	for name, url := range map[string]string{"client": client, "peer": peer} {
		assert.Error(t, version(url, host), "a host's certificate on the %s port", name)
		assert.NoError(t, version(url, member2), "control: an orch member's on the %s port", name)
	}
}
