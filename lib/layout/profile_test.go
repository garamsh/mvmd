package layout_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"

	"github.com/garamsh/mvmd/lib/identity"
	"github.com/garamsh/mvmd/lib/layout"
	"github.com/garamsh/mvmd/lib/layout/pki"
	"github.com/garamsh/mvmd/lib/wire"
)

const digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func profile(t *testing.T) layout.HostProfile {
	t.Helper()
	return layout.HostProfile{
		FirecrackerSHA256: digest,
		Orch:              layout.ProfileOrch{URL: "https://orch.example:8443", CASHA256: digest},
		MachinePool:       netip.MustParsePrefix("10.200.0.0/16"),
	}
}

func joined(t *testing.T) layout.JoinedHost {
	t.Helper()
	ca, err := pki.New("orch")
	require.NoError(t, err)
	host, err := pki.New("host")
	require.NoError(t, err)
	pair, err := host.Server("h-0123456789abcdef", net.ParseIP("192.168.0.20"))
	require.NoError(t, err)
	return layout.JoinedHost{
		ID: "h-0123456789abcdef", Address: netip.MustParseAddr("192.168.0.20"), Region: "eu-1",
		Labels:        map[string]string{"disk": "ssd"},
		MachinePrefix: netip.MustParsePrefix("10.200.1.0/24"),
		Certificate:   string(pair.CertPEM), OrchCA: string(ca.CertPEM),
	}
}

func TestHostProfileNode_BuildsAHostConfigWithNoSignerOrchJoinOrPKISection(t *testing.T) {
	p := profile(t)
	h := joined(t)
	n, err := p.Node(h)
	require.NoError(t, err)
	data, err := n.UserData()
	require.NoError(t, err)

	var raw struct {
		Metadata struct {
			Name string `yaml:"name"`
		} `yaml:"metadata"`
		Spec map[string]any `yaml:"spec"`
	}
	require.NoError(t, yaml.Unmarshal(data, &raw))
	// init's join form named no host and chose the data disk; the configuration that replaces it
	// names the host by its ID and the disk by the label the layout formats (naru ADR 0058).
	assert.Equal(t, h.ID, raw.Metadata.Name)
	assert.Equal(t, map[string]any{"label": wire.DataLabel, "mountPoint": wire.DataMount}, raw.Spec["dataDisk"])
	for _, section := range []string{"signer", "orch", "join", "pki"} {
		assert.NotContains(t, raw.Spec, section)
	}
	host, ok := raw.Spec["host"].(map[string]any)
	require.True(t, ok)
	orch, ok := host["orch"].(map[string]any)
	require.True(t, ok, "the host keeps reporting to orch")
	assert.Equal(t, p.Orch.URL, orch["url"])

	parsed := parse(t, data)
	var names []string
	for _, s := range parsed.Spec.Services {
		names = append(names, s.Name)
		if s.Name == "mvm-hostd" {
			i := slices.Index(s.Args, "--key")
			require.GreaterOrEqual(t, i, 0)
			assert.Equal(t, layout.HostKeyFile, s.Args[i+1], "the key stays where the host made it")
		}
	}
	slices.Sort(names)
	// A joined host has no inputs tree and so no naru-registry binary to run: a service for it would
	// fail to start and be restarted by init for ever.
	assert.Equal(t, []string{"mvm-hostd", "mvmd"}, names)
	files := map[string]string{}
	for _, f := range parsed.Spec.Files {
		files[f.Path] = f.Content
	}
	assert.Equal(t, h.Certificate, files["/run/mvm-hostd/tls.crt"])
	assert.Equal(t, h.OrchCA, files["/run/mvm-hostd/client-ca.crt"])
	assert.NotContains(t, files, "/run/mvm-hostd/tls.key", "a private key is never carried")
	assert.NotContains(t, string(data), "PRIVATE KEY")
}

func TestHostProfileNode_ServesTheNodeAPIFromTheHostCertificateAndItsKeyFile(t *testing.T) {
	p := profile(t)
	h := joined(t)
	n, err := p.Node(h)
	require.NoError(t, err)
	data, err := n.UserData()
	require.NoError(t, err)

	var raw struct {
		Spec struct {
			API map[string]string `yaml:"api"`
		} `yaml:"spec"`
	}
	require.NoError(t, yaml.Unmarshal(data, &raw))
	assert.Equal(t, 1, strings.Count(raw.Spec.API["clientCA"], "BEGIN CERTIFICATE"), "orch's callers' authorities alone")
	assert.Contains(t, raw.Spec.API["clientCA"], strings.TrimSpace(h.OrchCA), "the authority orch's callers chain to, which holds the operator authority")
	assert.Equal(t, h.Certificate, raw.Spec.API["certificate"])
	assert.Equal(t, layout.HostKeyFile, raw.Spec.API["keyFile"])
	assert.NotContains(t, raw.Spec.API, "key")
}

func TestHostProfileCheck_RefusesAnAPIClientCA(t *testing.T) {
	p := profile(t)
	require.NoError(t, p.Check(), "control: the profile without it")
	ca, err := pki.New("clients")
	require.NoError(t, err)
	p.APIClientCA = string(ca.CertPEM)
	assert.ErrorContains(t, p.Check(), "apiClientCA is refused: remove it")
	b, err := p.Marshal()
	require.NoError(t, err)
	_, err = layout.ParseHostProfile(b)
	assert.ErrorContains(t, err, "apiClientCA is refused", "as a profile is written")

	stored, ignored, err := layout.ParseStoredHostProfile(b)
	require.NoError(t, err, "as orch reads a stored profile")
	assert.True(t, ignored)
	assert.Empty(t, stored.APIClientCA)
}

func TestHostProfileNode_CarriesTheRevocationKeyAndListToHostdAndTheNodeAPI(t *testing.T) {
	p := profile(t)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	pubPEM, err := identity.EncodeRevocationPublic(pub)
	require.NoError(t, err)
	list, err := identity.SignCRL(priv, identity.CRL{Seq: 4})
	require.NoError(t, err)
	h := joined(t)
	h.RevocationPublicKey, h.CRL = pubPEM, string(list)
	n, err := p.Node(h)
	require.NoError(t, err)
	data, err := n.UserData()
	require.NoError(t, err)

	var raw struct {
		Spec struct {
			Host map[string]any    `yaml:"host"`
			API  map[string]string `yaml:"api"`
		} `yaml:"spec"`
	}
	require.NoError(t, yaml.Unmarshal(data, &raw))
	assert.Equal(t, pubPEM, raw.Spec.Host["revocationPublicKey"])
	assert.Equal(t, string(list), raw.Spec.Host["revocationList"])
	assert.Equal(t, pubPEM, raw.Spec.API["revocationPublicKey"])
}

func TestHostProfileNode_WithNoRevocationKeyCarriesNoneAndRefusesAListWithoutOne(t *testing.T) {
	p := profile(t)
	h := joined(t)
	n, err := p.Node(h)
	require.NoError(t, err)
	data, err := n.UserData()
	require.NoError(t, err)
	assert.NotContains(t, string(data), "revocation")

	h.CRL = "{}"
	n, err = p.Node(h)
	require.NoError(t, err)
	_, err = n.UserData()
	assert.ErrorContains(t, err, "needs the key")
}

func TestParseHostProfile_RefusesWhatIsOneHostsOwn(t *testing.T) {
	good, err := profile(t).Marshal()
	require.NoError(t, err)
	_, err = layout.ParseHostProfile(good)
	require.NoError(t, err)

	for name, c := range map[string]struct {
		doc  string
		want string
	}{
		"a token":  {"token: abcdef.0123456789abcdef\n", "token"},
		"a CA key": {"caKey: x\n", "caKey"},
		// The field naru ADR 0026 had for IAM Roles Anywhere, which ADR 0100 removes.
		"an aws profile": {"aws:\n  region: eu-west-1\n", "field aws"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := layout.ParseHostProfile(append(slices.Clone(good), c.doc...))
			assert.ErrorContains(t, err, c.want)
		})
	}
}

func TestHostProfileCheck_RefusesAPoolThatCannotGiveEachHostAPrefix(t *testing.T) {
	for name, pool := range map[string]string{
		"smaller than a /24": "10.200.1.0/25",
		"host bits set":      "10.200.1.5/16",
		"the default route":  "0.0.0.0/0",
	} {
		t.Run(name, func(t *testing.T) {
			p := profile(t)
			p.MachinePool = netip.MustParsePrefix(pool)
			assert.Error(t, p.Check())
		})
	}
	p := profile(t)
	p.MachinePool = netip.Prefix{}
	assert.Error(t, p.Check())
}

func TestHostProfileCheck_RefusesAMeshPoolThatIsNotASpaceOfItsOwn(t *testing.T) {
	for name, pool := range map[string]string{
		"IPv6":                         "fd00::/64",
		"host bits set":                "10.99.0.1/24",
		"the default route":            "0.0.0.0/0",
		"inside the Machine pool":      "10.200.5.0/24",
		"holding the Machine pool":     "10.0.0.0/8",
		"overlapping the management":   "192.168.0.128/25",
		"the Machine pool itself":      "10.200.0.0/16",
		"one address of the Machine's": "10.200.0.7/32",
	} {
		t.Run(name, func(t *testing.T) {
			p := profile(t)
			p.Network = &layout.HostNetwork{ManagementPrefix: netip.MustParsePrefix("192.168.0.0/24"), EgressInterface: "eth0"}
			mesh := netip.MustParsePrefix(pool)
			p.MeshPool = &mesh
			assert.ErrorContains(t, p.Check(), "mesh pool")
		})
	}
	p := profile(t)
	p.Network = &layout.HostNetwork{ManagementPrefix: netip.MustParsePrefix("192.168.0.0/24"), EgressInterface: "eth0"}
	require.NoError(t, p.Check(), "the control: no mesh pool is accepted")
	mesh := netip.MustParsePrefix("10.99.0.0/24")
	p.MeshPool = &mesh
	require.NoError(t, p.Check(), "the control: a pool of its own is accepted")

	b, err := p.Marshal()
	require.NoError(t, err)
	back, err := layout.ParseHostProfile(b)
	require.NoError(t, err)
	require.NotNil(t, back.MeshPool, "the pool is written and read back: %s", b)
	assert.Equal(t, mesh, *back.MeshPool)
	none, err := profile(t).Marshal()
	require.NoError(t, err)
	assert.NotContains(t, string(none), "meshPool", "a profile with no pool writes none")
}

func TestHostProfileNode_RefusesAPrefixOutsideThePool(t *testing.T) {
	h := joined(t)
	h.MachinePrefix = netip.MustParsePrefix("10.201.1.0/24")
	_, err := profile(t).Node(h)
	assert.ErrorContains(t, err, "not a /24 of the pool")
}

func TestHostProfileRedacted_ReplacesEverySecretAndKeepsTheShape(t *testing.T) {
	p := profile(t)
	p.Registries = []layout.Registry{
		{Host: "a.example", Username: "u", Password: "s3cret"},
		{Host: "b.example", Helper: "example"},
	}
	shown := p.Redacted()
	assert.Equal(t, []layout.Registry{
		{Host: "a.example", Username: "u", Password: layout.Redacted},
		{Host: "b.example", Helper: "example"},
	}, shown.Registries)
	assert.Equal(t, "s3cret", p.Registries[0].Password, "the profile itself is not changed")
	b, err := shown.Marshal()
	require.NoError(t, err)
	assert.NotContains(t, string(b), "s3cret")
	_, err = layout.ParseHostProfile(b)
	assert.ErrorIs(t, err, layout.ErrRedacted, "what is shown cannot be set back")
}
