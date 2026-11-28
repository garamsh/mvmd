package layout_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/naru/lib/init/config"
	"github.com/garamsh/naru/lib/layout"
	"github.com/garamsh/naru/lib/layout/pki"
)

// signerNode is a control Node whose signer issues it its own certificate for its address, which
// its peer listener names, and which serves the host API with an IAM Roles Anywhere profile.
func signerNode(t *testing.T, change func(*layout.Node)) layout.Node {
	t.Helper()
	return node(t, func(n *layout.Node) {
		n.Extensions = []layout.Extension{{Name: layout.OrchExtension, SHA256: strings.Repeat("e", 64)}}
		n.Signer = &layout.Signer{PeerListen: "192.168.0.10:7600", PeerNames: []string{"192.168.0.10"}, NodeNames: []string{"192.168.0.10"}}
		n.Host = &layout.Host{Region: "eu-1"}
		n.AWS = awsProfile
		change(n)
	})
}

func TestUserData_ANodeWhoseSignerIssuesItsCertificateServesBothAPIsFromTheSignersPair(t *testing.T) {
	data, err := signerNode(t, func(*layout.Node) {}).UserData()
	require.NoError(t, err)
	cfg, err := config.Parse(data)
	require.NoError(t, err, "init takes what layout writes")

	assert.Equal(t, []string{"192.168.0.10"}, cfg.Spec.Signer.NodeNames)
	require.NotNil(t, cfg.Spec.API, "the Node API is how root reaches the signer")
	assert.True(t, cfg.Spec.API.SignerPair, "it names no pair, so it serves the signer's")
	assert.Empty(t, cfg.Spec.API.ClientCA)
	for _, f := range cfg.Spec.Files {
		assert.False(t, strings.HasPrefix(f.Path, layout.HostDir+"/tls.") || f.Path == layout.HostDir+"/client-ca.crt", "no pair of hostd's own: %s", f.Path)
	}
	hostd := serviceOf(t, cfg, layout.HostService)
	assert.Subset(t, hostd.Args, []string{"--cert=" + config.SignerNodeCertFile, "--key=" + config.SignerNodeKeyFile, "--client-ca=" + config.SignerNodeClientCAFile})
	assert.NotContains(t, hostd.Args, "--cert", "init's flags alone name hostd's pair")
	assert.Equal(t, config.SignerNodeCertFile, cfg.Spec.AWS.Certificate, "the credential helper presents the signer's pair, which it restarts on")
	assert.Contains(t, serviceOf(t, cfg, "aws-credentials").RestartOnChange, config.SignerNodeCertFile)

	ca, err := pki.New("api")
	require.NoError(t, err)
	named, err := signerNode(t, func(n *layout.Node) { n.API = ca }).UserData()
	require.NoError(t, err)
	namedCfg, err := config.Parse(named)
	require.NoError(t, err)
	assert.False(t, namedCfg.Spec.API.SignerPair, "control: a Node with an API authority serves its pair as before")
	assert.NotEmpty(t, namedCfg.Spec.API.Certificate)
}

func TestCheck_RefusesANodeCertificateInitWouldRefuse(t *testing.T) {
	hostCA, err := pki.New("host")
	require.NoError(t, err)
	for name, c := range map[string]struct {
		change func(*layout.Node)
		want   string
	}{
		"an address the configuration does not give": {func(n *layout.Node) { n.Signer.NodeNames = []string{"192.168.0.11"} }, "--signer-peer-name or --orch-san"},
		"a wildcard": {func(n *layout.Node) {
			n.Signer.NodeNames, n.Signer.PeerNames = []string{"*.example"}, []string{"*.example"}
		}, "wildcard"},
		"a host authority of its own":  {func(n *layout.Node) { n.Host.CA = hostCA }, "no host authority"},
		"a client authority for hostd": {func(n *layout.Node) { n.Host.ClientCA = string(hostCA.CertPEM) }, "takes no client authority"},
	} {
		t.Run(name, func(t *testing.T) {
			err := signerNode(t, c.change).Check()
			require.Error(t, err)
			assert.Contains(t, err.Error(), c.want)
		})
	}
	assert.NoError(t, signerNode(t, func(*layout.Node) {}).Check(), "control: the address the peer listener names")
	withOrch := func(n *layout.Node) {
		peer := "https://192.168.0.12:2380"
		n.Orch = &layout.Orch{PeerURL: peer, ClientURL: "https://192.168.0.13:2379", InitialCluster: map[string]string{"naru-node-1": peer},
			SANs: []string{"control-1.example"}, Certificate: "c", CA: "c", RevocationPublicKey: "k", Key: "k"}
		n.Signer.NodeNames = []string{"192.168.0.10", "control-1.example", "192.168.0.12", "192.168.0.13"}
	}
	assert.NoError(t, signerNode(t, withOrch).Check(), "control: orch's SANs and the hosts of its URLs")
}

// The paths layout names for the signer's pair are init's.
func TestSignerNodeFiles_AreInitsOwn(t *testing.T) {
	assert.Equal(t, config.SignerNodeCertFile, layout.SignerNodeCertFile)
	assert.Equal(t, config.SignerNodeKeyFile, layout.SignerNodeKeyFile)
}

func serviceOf(t *testing.T, cfg config.NodeConfig, name string) config.Service {
	t.Helper()
	i := slices.IndexFunc(cfg.Spec.Services, func(s config.Service) bool { return s.Name == name })
	require.GreaterOrEqual(t, i, 0, "no service %s", name)
	return cfg.Spec.Services[i]
}
