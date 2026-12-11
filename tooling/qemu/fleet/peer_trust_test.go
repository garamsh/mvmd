//go:build qemu_real

package fleet_test

import (
	"crypto/tls"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
// the signer's host authority issued (naru ADR 0136). Neither the signer's own host, which is a host
// too, nor another host is given that authority in its configured client authorities, and each takes
// the other's pair: the host takes it for its peers from what its enrollment wrote.
func TestFleet_ASignerHostAndAHostWithoutTheSignersHostAuthorityTakeEachOthersPairs(t *testing.T) {
	f := newFleet(t, fleetOpts{controls: 1, hosts: 1})
	f.startOrch()
	const signer = 1
	other := f.hosts()[0]
	f.admit(f.enroll(signer, f.enrollmentKey()), "eu-1")
	eventually(t, "the signer host says it was admitted", func() bool { return f.saysAdmitted(signer) })
	f.enrollAndAdmit("eu-1")

	// The harness gives a host the signer's host authority with the rest of orch's; take it out, as a
	// host configured before the authority existed has none, and restart hostd on the configuration.
	without := strings.Replace(f.orchTrust, f.hostAuthority, "", 1)
	require.NotEqual(t, f.orchTrust, without, "setup: orch's authorities held the signer's host authority")
	signerCrt, signerKey := f.hostPair(signer, "signer-host")
	otherCrt, otherKey := f.hostPair(other, "other-host")
	for _, i := range []int{signer, other} {
		f.put(i, hostdEtc+"/client-ca.crt", 0o644, "root", string(f.hostCA.CertPEM)+without)
		f.sh(i, "systemctl restart mvm-hostd.service")
	}

	var got error
	assert.Eventually(t, func() bool {
		got = hostAPITakes(f.hostAPI(signer), otherCrt, otherKey)
		return got == nil
	}, 3*time.Minute, 2*time.Second, "the signer host takes the other host's pair")
	assert.NoError(t, got)
	assert.Eventually(t, func() bool {
		got = hostAPITakes(f.hostAPI(other), signerCrt, signerKey)
		return got == nil
	}, 3*time.Minute, 2*time.Second, "the host without the authority in its configuration takes the signer host's pair")
	assert.NoError(t, got)
}
