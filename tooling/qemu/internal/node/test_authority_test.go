package node

import (
	"crypto/x509"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/mvmd/lib/init/config"
	"github.com/garamsh/mvmd/tooling/qemu/internal/fixture"
	"github.com/garamsh/mvmd/tooling/qemu/internal/mvmctl"
	"github.com/garamsh/mvmd/tooling/qemu/internal/testca"
)

// checkoutMvmctl builds mvmctl from the checkout into a directory of the test's.
func checkoutMvmctl(t *testing.T) mvmctl.Tool {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", "..", "..", ".."))
	require.NoError(t, err)
	bin := filepath.Join(t.TempDir(), "mvmctl")
	require.NoError(t, mvmctl.Build(root, bin))
	return mvmctl.Tool{Bin: bin}
}

// A fleet host other than node-1 serves a pair of the harness's TEST-ONLY authority, and init takes
// the user-data placeTestHostPair makes of gen node's: no signer, no Node API, and mvm-hostd given
// the pair and the authority of its clients.
func TestPlaceTestHostPair_InitTakesAHostThatServesTheTestAuthoritysPair(t *testing.T) {
	tool := checkoutMvmctl(t)
	c := Config{Name: "node-2", Index: 2, Total: 2}
	ext := fixture.Extension{ExtensionInfo: fixture.ExtensionInfo{SHA256: strings.Repeat("e", 64)}}
	file := filepath.Join(t.TempDir(), "naru.yaml")
	require.NoError(t, tool.GenNode(mvmctl.Node{
		Name: c.Name, Address: c.net().IP + "/24", MachinePrefix: c.net().MachinePrefix.String(),
		Firecracker: strings.Repeat("7", 64), Out: file, HostRegion: HostRegion,
		Extra: append(testHostFlags(c, ext), "--host-management-prefix", "10.0.2.0/24"),
	}))
	a, err := testca.New("host authority")
	require.NoError(t, err)

	require.NoError(t, placeTestHostPair(file, a, c.Name, []net.IP{net.ParseIP(c.net().IP), net.IPv4(127, 0, 0, 1)}))

	b, err := os.ReadFile(file)
	require.NoError(t, err)
	cfg, err := config.Parse(b)
	require.NoError(t, err, "init takes it")
	assert.Nil(t, cfg.Spec.Signer, "the host runs no signer")
	assert.Nil(t, cfg.Spec.API, "and serves no Node API")
	assert.Empty(t, cfg.Spec.Extensions)
	require.NotNil(t, cfg.Spec.Host)
	assert.Equal(t, HostRegion, cfg.Spec.Host.Region)
	assert.NotNil(t, cfg.Spec.Host.Network, "what gen node wrote of spec.host stays")
	i := slices.IndexFunc(cfg.Spec.Services, func(s config.Service) bool { return s.Name == "mvm-hostd" })
	require.GreaterOrEqual(t, i, 0)
	args := strings.Join(cfg.Spec.Services[i].Args, " ")
	assert.Contains(t, args, "--cert "+testHostCert+" --key "+testHostKey+" --client-ca "+testHostClientCA)
	files := map[string]string{}
	for _, f := range cfg.Spec.Files {
		files[f.Path] = f.Content
	}
	assert.Equal(t, string(a.CertPEM), files[testHostClientCA])
	block, _ := pem.Decode([]byte(files[testHostCert]))
	require.NotNil(t, block)
	cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(a.CertPEM)
	_, err = cert.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	require.NoError(t, err, "the pair is the test authority's")
	assert.Equal(t, c.net().IP, cert.IPAddresses[0].String())
	assert.NoError(t, cert.VerifyHostname(c.Name), "it names the host, as a peer fetching a volume from it checks")
	assert.NotEmpty(t, files[testHostKey])
}

func TestPlaceTestHostPair_RefusesAHostWithAnAWSProfile(t *testing.T) {
	file := filepath.Join(t.TempDir(), "naru.yaml")
	require.NoError(t, os.WriteFile(file, []byte("spec:\n  aws:\n    region: r\n  services:\n    - name: mvm-hostd\n"), 0o600))
	a, err := testca.New("host authority")
	require.NoError(t, err)

	assert.ErrorContains(t, placeTestHostPair(file, a, "node-2", []net.IP{net.IPv4(127, 0, 0, 1)}), "spec.aws")
}
