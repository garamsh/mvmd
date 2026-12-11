//go:build qemu_real

package tests_test

import (
	"context"
	"crypto/tls"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/naru/tooling/qemu/internal/seed"
)

// hostAPITakes is nil when the host API at addr answers a client that presents the pair in the two
// files, whatever its status, and the handshake's error when it refuses the certificate.
func hostAPITakes(addr, certFile, keyFile string) error {
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return err
	}
	c := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		TLSClientConfig:   &tls.Config{Certificates: []tls.Certificate{pair}, InsecureSkipVerify: true},
		DisableKeepAlives: true,
	}}
	resp, err := c.Get("https://" + addr + "/v1/host")
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

// Hosts are clients of each other's host API when a Machine's volumes are copied, presenting the pair
// the signer's host authority issued (naru ADR 0136). Neither the signer host, whose client authorities its
// signer writes, nor a host whose user-data names only an older host authority is given that authority
// by hand, and each takes the other's pair.
func TestFleet_ASignerHostAndAHostWithoutTheSignersHostAuthorityTakeEachOthersPairs(t *testing.T) {
	f := newFleet(t, fleetOpts{controls: 1, hosts: 1, harnessHosts: true, signerHost: true})
	f.startOrch()
	const signer = 1
	other := f.hosts()[0]
	// A signer host's client authorities are its signer's, so its user-data has no entry for the
	// harness's enroll to rewrite.
	key := f.enrollmentKey()
	f.edit(signer, func(file string) error {
		if err := seed.Set(file, f.revPub, "spec", "host", "revocationPublicKey"); err != nil {
			return err
		}
		return seed.Set(file, map[string]any{"url": "https://" + nodeIP(1) + ":" + orchPort, "caSHA256": f.caSHA, "enrollKey": key}, "spec", "host", "orch")
	})
	eventually(t, "the signer host shows a pairing code", func() bool { return pairingCode.MatchString(f.node(signer).Console()) })
	codes := pairingCode.FindAllStringSubmatch(f.node(signer).Console(), -1)
	f.admit(codes[len(codes)-1][1], "eu-1")
	require.NoError(t, f.node(signer).WaitFor(context.Background(), bootTimeout, "admitted"))
	f.enrollAndAdmit("eu-1")

	// The harness gives a host the signer's host authority with the rest of orch's; take it out, as a
	// host an earlier gen node wrote is.
	older, err := os.ReadFile(f.c.HostCA)
	require.NoError(t, err)
	without := strings.Replace(f.orchTrust, f.hostAuthority, "", 1)
	require.NotEqual(t, f.orchTrust, without, "setup: orch's authorities held the signer's host authority")
	// Not f.edit, whose power cycle just after an enrollment can lose the pair the host has not yet
	// flushed to its disk.
	nd := f.node(other)
	file := userDataOf(nd)
	require.NoError(t, seed.SetFile(file, hostClientCA, strings.TrimSuffix(string(older), "\n")+"\n"+without))
	ud, err := os.ReadFile(file)
	require.NoError(t, err)
	nc, err := os.ReadFile(filepath.Join(filepath.Dir(file), "network-config"))
	require.NoError(t, err)
	require.NoError(t, nd.ReplaceUserData(ud, nc))
	require.NoError(t, nd.RebootGracefully(bootTimeout))

	signerCrt, signerKey := hostPairOnDisk(t, f.node(signer), f.dir, "signer-host")
	otherCrt, otherKey := hostPairOnDisk(t, f.node(other), f.dir, "other-host")
	var got error
	assert.Eventually(t, func() bool {
		got = hostAPITakes(f.hostOfNode(signer).Addr, otherCrt, otherKey)
		return got == nil
	}, 3*time.Minute, 2*time.Second, "the signer host takes the other host's pair")
	assert.NoError(t, got)
	assert.Eventually(t, func() bool {
		got = hostAPITakes(f.hostOfNode(other).Addr, signerCrt, signerKey)
		return got == nil
	}, 3*time.Minute, 2*time.Second, "the host without the authority in its user-data takes the signer host's pair")
	assert.NoError(t, got)
}
