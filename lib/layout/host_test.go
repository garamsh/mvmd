package layout_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"

	"github.com/garamsh/naru/lib/identity"
	"github.com/garamsh/naru/lib/layout"
	"github.com/garamsh/naru/lib/layout/pki"
	"github.com/garamsh/naru/lib/wire"
)

type parsed struct {
	Spec struct {
		Host     map[string]any `yaml:"host"`
		Services []struct {
			Name string            `yaml:"name"`
			Args []string          `yaml:"args"`
			Env  map[string]string `yaml:"env"`
		} `yaml:"services"`
		Files []struct {
			Path    string `yaml:"path"`
			Mode    string `yaml:"mode"`
			Content string `yaml:"content"`
		} `yaml:"files"`
	} `yaml:"spec"`
}

func parse(t *testing.T, data []byte) parsed {
	t.Helper()
	var p parsed
	require.NoError(t, yaml.Unmarshal(data, &p))
	return p
}

// hostNode is a Node that serves the host API with a certificate it was issued for a key it made,
// as a joined host does, and ca the authority that issued it, which its clients' certificates
// chain to.
func hostNode(t *testing.T) (layout.Node, *pki.CA) {
	t.Helper()
	ca, err := pki.New("host")
	require.NoError(t, err)
	pair, err := ca.Server("node-1", net.IPv4(192, 168, 0, 10))
	require.NoError(t, err)
	return node(t, func(n *layout.Node) {
		n.Host = &layout.Host{
			Region: "eu-1", Labels: map[string]string{"disk": "ssd"},
			Certificate: string(pair.CertPEM), KeyFile: layout.HostKeyFile, ClientCA: string(ca.CertPEM),
		}
	}), ca
}

func TestUserData_HostRunsNaruHostdWithTheCertificateItWasIssuedAndTheKeyItMadeLeftInItsFile(t *testing.T) {
	n, ca := hostNode(t)
	data, err := n.UserData()
	require.NoError(t, err)
	p := parse(t, data)

	assert.Equal(t, map[string]any{"region": "eu-1", "labels": map[string]any{"disk": "ssd"}}, p.Spec.Host)
	var names []string
	for _, s := range p.Spec.Services {
		names = append(names, s.Name)
		if s.Name == "naru-hostd" {
			assert.Contains(t, s.Args, "/run/naru-hostd/client-ca.crt")
			assert.Contains(t, s.Args, layout.HostKeyFile, "hostd serves the key it made")
			assert.Equal(t, map[string]string{"PATH": "/bin"}, s.Env, "init passes no PATH of its own, and hostd runs nft")
			j := slices.Index(s.Args, "--host-id")
			require.GreaterOrEqual(t, j, 0, "naru-hostd would enroll under the kernel's hostname, which is (none)")
			assert.Equal(t, n.Name, s.Args[j+1])
			k := slices.Index(s.Args, "--advertise")
			require.GreaterOrEqual(t, k, 0, "orch would call 0.0.0.0, which --listen names")
			assert.Equal(t, n.Address.Addr().String()+":"+wire.HostAPIPort, s.Args[k+1])
			i := slices.Index(s.Args, "--machine-gateway")
			require.GreaterOrEqual(t, i, 0, "naru-hostd is not told the gateway of the Machines' network")
			assert.Equal(t, "10.200.1.1", s.Args[i+1], "the first address of the Machine prefix, which mvmd's own gateway is")
		}
	}
	require.Contains(t, names, "naru-hostd")
	assert.Equal(t, "mvmd", names[0])
	assert.Equal(t, "naru-hostd", names[1], "after mvmd, which it dials")

	files := map[string]string{}
	modes := map[string]string{}
	for _, f := range p.Spec.Files {
		files[f.Path], modes[f.Path] = f.Content, f.Mode
	}
	assert.Equal(t, n.Host.Certificate, files["/run/naru-hostd/tls.crt"])
	assert.Equal(t, string(ca.CertPEM), files["/run/naru-hostd/client-ca.crt"], "its clients are checked against the issuing authority")
	assert.NotContains(t, files, "/run/naru-hostd/tls.key", "the key stays in the file the host made")
	for path, content := range files {
		assert.NotContains(t, content, "PRIVATE KEY", "no key is carried in %s", path)
	}
	assert.Empty(t, modes["/run/naru-hostd/tls.key"])
}

func TestUserData_ANodeWithoutHostRunsNoNaruHostd(t *testing.T) {
	data, err := node(t, func(*layout.Node) {}).UserData()
	require.NoError(t, err)
	p := parse(t, data)

	assert.Nil(t, p.Spec.Host)
	for _, s := range p.Spec.Services {
		assert.NotEqual(t, "naru-hostd", s.Name)
	}
	for _, f := range p.Spec.Files {
		assert.NotContains(t, f.Path, "naru-hostd")
	}
	assert.NotContains(t, string(data), "host:")
}

func TestUserData_RefusesAHostInitWouldRefuse(t *testing.T) {
	for name, change := range map[string]func(*layout.Host){
		"a region that is no DNS label": func(h *layout.Host) { h.Region = "EU_1" },
		"no region":                     func(h *layout.Host) { h.Region = "" },
		"a label value with a space":    func(h *layout.Host) { h.Labels["disk"] = "a b" },
		"a label key with two slashes":  func(h *layout.Host) { h.Labels["a/b/c"] = "x" },
		"no pair":                       func(h *layout.Host) { h.Certificate, h.KeyFile = "", "" },
	} {
		t.Run(name, func(t *testing.T) {
			n, _ := hostNode(t)
			change(n.Host)
			_, err := n.UserData()
			assert.Error(t, err)
		})
	}
	n, _ := hostNode(t)
	n.Host.Labels["example.com/tier"] = "gold"
	_, err := n.UserData()
	assert.NoError(t, err, "the control: a prefixed key is a label key")
}

func TestUserData_ANodeThatRunsOrchChecksItsClientsAgainstTheKeyOrchVerifiesWith(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	pubPEM, err := identity.EncodeRevocationPublic(pub)
	require.NoError(t, err)
	n, _ := hostNode(t)
	n.Signer = &layout.Signer{}
	n.Extensions = []layout.Extension{{Name: layout.OrchExtension, SHA256: strings.Repeat("e", 64)}}
	n.Orch = &layout.Orch{
		PeerURL: "https://192.168.0.20:2380", ClientURL: "https://192.168.0.20:2379",
		InitialCluster: map[string]string{"naru-" + n.Name: "https://192.168.0.20:2380"},
		Certificate:    "c", CA: "ca", Key: "k", RevocationPublicKey: pubPEM,
	}
	data, err := n.UserData()
	require.NoError(t, err)
	var p struct {
		Spec struct {
			Host map[string]any `yaml:"host"`
		} `yaml:"spec"`
	}
	require.NoError(t, yaml.Unmarshal(data, &p))
	assert.Equal(t, pubPEM, p.Spec.Host["revocationPublicKey"], "hostd reads the list from the signer on this Node")
}
