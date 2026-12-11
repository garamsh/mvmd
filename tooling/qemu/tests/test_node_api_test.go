//go:build qemu_real

package tests_test

import (
	"net"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"

	"github.com/garamsh/naru/lib/init/config"
	"github.com/garamsh/naru/tooling/qemu/internal/node"
)

// testNodeAPI is the TEST-ONLY Node API of a Node that runs no signer: the upgrade tests' Node and
// the Node a microVM boots in the boot-set tests, whose data disks carry no naru-orch extension for a
// signer to run from. The harness signs its pair and its admin's client file under a TEST-ONLY
// authority in Go (node.TestAuthority); naructl makes no authority (naru ADR 0125 item 8).
type testNodeAPI struct{ authority *node.TestAuthority }

func newTestNodeAPI(t *testing.T) testNodeAPI {
	t.Helper()
	a, err := node.NewTestAuthority("Node API authority")
	require.NoError(t, err)
	return testNodeAPI{authority: a}
}

// spec is the spec.api of the Node name, which serves a pair for ips and takes the authority's
// client certificates: the form init serves as before naru ADR 0125 (item 5).
func (a testNodeAPI) spec(t *testing.T, name string, ips ...net.IP) *config.API {
	t.Helper()
	cert, key, err := a.authority.Serving(name, ips...)
	require.NoError(t, err)
	return &config.API{ClientCA: string(a.authority.CertPEM), Certificate: string(cert), Key: string(key)}
}

// admin writes to out the client file of an admin (naru:admin) of the Node at endpoint, an address
// with a port.
func (a testNodeAPI) admin(t *testing.T, endpoint, out string) clientFile {
	t.Helper()
	cert, key, err := a.authority.Client("naru-admin", "naru:admin")
	require.NoError(t, err)
	b, err := yaml.Marshal(map[string]any{
		"endpoints": []string{endpoint}, "ca": string(a.authority.CertPEM),
		"certificate": string(cert), "key": string(key),
	})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(out, b, 0o600))
	return clientFile(out)
}
