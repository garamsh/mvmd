package config_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v4"

	"github.com/garamsh/naru/lib/init/config"
	"github.com/garamsh/naru/lib/init/pkitest"
)

// signerNodeDoc is daemonsDoc with the signer issuing its own Node a certificate for the address
// its peer listener names, and a Node API that names no pair.
func signerNodeDoc(t *testing.T) string {
	doc := strings.Replace(daemonsDoc(t), "    peerNames: [192.168.0.40]\n", "    peerNames: [192.168.0.40]\n    nodeNames: [192.168.0.40]\n", 1)
	return strings.Replace(doc, "  metrics:\n", "  api: {}\n  metrics:\n", 1)
}

func TestParse_ASignerThatIssuesItsNodeACertificateHasHostdAndTheNodeAPIServeIt(t *testing.T) {
	cfg, err := config.Parse([]byte(signerNodeDoc(t)))
	require.NoError(t, err)

	assert.Subset(t, service(t, cfg, "naru-signer").Args, []string{
		"--node-id=host-1", "--node-name=192.168.0.40", "--node-dir=/var/lib/naru/signer/node",
	}, "the host ID is the Node's name")
	hostd := service(t, cfg, "naru-hostd")
	assert.Subset(t, hostd.Args, []string{
		"--cert=/var/lib/naru/signer/node/tls.crt", "--key=/var/lib/naru/signer/node/tls.key", "--client-ca=/var/lib/naru/signer/node/client-ca.crt", "--signer-pair",
	}, "init gives hostd the signer's pair and pool, served over a stored one")
	assert.Equal(t, []string{
		"/var/lib/naru/signer/node/tls.crt", "/var/lib/naru/signer/node/tls.key", "/var/lib/naru/signer/node/client-ca.crt",
	}, hostd.RestartOnChange, "a renewal restarts hostd")
	require.NotNil(t, cfg.Spec.API)
	assert.True(t, cfg.Spec.API.SignerPair, "a Node API that names no pair serves the signer's")

	dumped, err := yaml.Dump(cfg)
	require.NoError(t, err)
	again, err := config.Parse(dumped)
	require.NoError(t, err)
	assert.True(t, again.Spec.API.SignerPair)
	redumped, err := yaml.Dump(again)
	require.NoError(t, err)
	assert.Equal(t, string(dumped), string(redumped), "the derived configuration parses to itself")

	plain, err := config.Parse([]byte(daemonsDoc(t)))
	require.NoError(t, err)
	assert.NotContains(t, service(t, plain, "naru-hostd").Args, "--cert=/var/lib/naru/signer/node/tls.crt", "control: no nodeNames, no signer's pair")
	assert.NotContains(t, service(t, plain, "naru-hostd").Args, "--signer-pair")
	assert.NotContains(t, strings.Join(service(t, plain, "naru-signer").Args, " "), "--node-id")
}

func TestParse_RefusesAPairOrAnAuthorityGivenByHandOnANodeWhoseSignerIssuesItsPair(t *testing.T) {
	ca, server := newCA(t), newCA(t)
	doc := signerNodeDoc(t)
	_, err := config.Parse([]byte(doc))
	require.NoError(t, err, "control: a spec.api that names neither")
	for field, line := range map[string]string{
		"spec.api.clientCA":    "    clientCA: |\n" + pkitest.Indent(ca.Cert+"\n", 6),
		"spec.api.certificate": "    certificate: |\n" + pkitest.Indent(server.Cert+"\n", 6),
		"spec.api.key":         "    key: |\n" + pkitest.Indent(server.Key+"\n", 6),
		"spec.api.keyFile":     "    keyFile: /run/api.key\n",
	} {
		t.Run(field, func(t *testing.T) {
			changed := strings.Replace(doc, "  api: {}\n", "  api:\n"+line, 1)
			require.NotEqual(t, doc, changed)
			_, err := config.Parse([]byte(changed))
			require.Error(t, err)
			assert.Contains(t, fields(t, err), field)
			assert.ErrorContains(t, err, "remove spec.api.clientCA", "and the fix")
		})
	}
}

func TestParse_ANodeAPIWithNoPairNeedsASignerThatIssuesTheNodeOne(t *testing.T) {
	doc := signerNodeDoc(t)
	for name, c := range map[string]struct{ from, to, field string }{
		"no nodeNames": {"    nodeNames: [192.168.0.40]\n", "", "spec.api.clientCA"},
	} {
		t.Run(name, func(t *testing.T) {
			changed := strings.Replace(doc, c.from, c.to, 1)
			require.NotEqual(t, doc, changed)
			_, err := config.Parse([]byte(changed))
			require.Error(t, err)
			assert.Contains(t, fields(t, err), c.field)
		})
	}
}

func TestParse_TheNodesCertificateNamesOnlyWhatTheConfigurationGivesTheNode(t *testing.T) {
	doc := signerNodeDoc(t)
	_, err := config.Parse([]byte(doc))
	require.NoError(t, err, "control: the address of the peer listener")
	for _, ok := range []string{"127.0.0.1", "192.168.0.40, 127.0.0.1"} {
		_, err := config.Parse([]byte(strings.Replace(doc, "nodeNames: [192.168.0.40]", "nodeNames: ["+ok+"]", 1)))
		assert.NoError(t, err, "spec.orch.sans gives %s", ok)
	}
	for name, c := range map[string]struct{ to, field string }{
		"a wildcard":                {`nodeNames: ["*.example"]`, "spec.signer.nodeNames[0]"},
		"a name with a comma":       {`nodeNames: ["192.168.0.40,host-1.example"]`, "spec.signer.nodeNames[0]"},
		"a name the Node is not":    {"nodeNames: [192.168.0.40, host-7]", "spec.signer.nodeNames[1]"},
		"an address the Node lacks": {"nodeNames: [192.168.0.41]", "spec.signer.nodeNames[0]"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := config.Parse([]byte(strings.Replace(doc, "nodeNames: [192.168.0.40]", c.to, 1)))
			require.Error(t, err)
			assert.Contains(t, fields(t, err), c.field)
		})
	}
	for name, c := range map[string]struct{ from, to, node string }{
		"the host of spec.orch.clientURL": {"clientURL: https://192.168.0.40:2379", "clientURL: https://etcd-1.example:2379", "etcd-1.example"},
		"the address of spec.api.listen":  {"  api: {}\n", "  api:\n    listen: 192.168.0.42:50000\n", "192.168.0.42"},
	} {
		t.Run(name, func(t *testing.T) {
			given := strings.Replace(doc, c.from, c.to, 1)
			require.NotEqual(t, doc, given)
			_, err := config.Parse([]byte(strings.Replace(given, "nodeNames: [192.168.0.40]", "nodeNames: ["+c.node+"]", 1)))
			assert.NoError(t, err, "%s is a name the configuration gives the Node", c.node)
		})
	}
	wild := strings.Replace(doc, "sans: [192.168.0.40, 127.0.0.1]", `sans: [192.168.0.40, 127.0.0.1, "*.example"]`, 1)
	require.NotEqual(t, doc, wild)
	_, err = config.Parse([]byte(strings.Replace(wild, "nodeNames: [192.168.0.40]", `nodeNames: ["*.example"]`, 1)))
	require.Error(t, err, "a wildcard orch's certificate may name is no name of the Node's")
	assert.Contains(t, fields(t, err), "spec.signer.nodeNames[0]")
}

func TestParse_ANodeAPIOnAHostEnrolledWithOrchTrustsTheStoreOfReSigningsHostdKeeps(t *testing.T) {
	ca, server := newCA(t), newCA(t)
	api := "  api:\n    clientCA: |\n" + pkitest.Indent(ca.Cert+"\n", 6) + "    certificate: |\n" + pkitest.Indent(server.Cert+"\n", 6) + "    key: |\n" + pkitest.Indent(server.Key+"\n", 6)
	doc := strings.Replace(daemonsDoc(t), "  metrics:\n", api+"  metrics:\n", 1)
	require.NotEqual(t, daemonsDoc(t), doc)
	cfg, err := config.Parse([]byte(doc))
	require.NoError(t, err)
	assert.Equal(t, config.HostdClientCAStore, cfg.Spec.API.ClientCAStore, "spec.host.orch: the agent keeps the store")
	assert.Contains(t, service(t, cfg, "naru-hostd").Args, "--client-ca-store="+config.HostdClientCAStore, "hostd keeps it where the Node API reads it")

	dumped, err := yaml.Dump(cfg)
	require.NoError(t, err)
	again, err := config.Parse(dumped)
	require.NoError(t, err)
	assert.Equal(t, config.HostdClientCAStore, again.Spec.API.ClientCAStore, "a stored configuration derives it again")
	assert.Equal(t, 1, strings.Count(strings.Join(service(t, again, "naru-hostd").Args, " "), "--client-ca-store="), "and gives hostd the flag once")

	unenrolled := removeBlock(t, doc, "    orch:\n      url:", "  signer:\n")
	plain, err := config.Parse([]byte(unenrolled))
	require.NoError(t, err)
	assert.Empty(t, plain.Spec.API.ClientCAStore, "control: a host that does not enroll keeps no store")
	assert.NotContains(t, strings.Join(service(t, plain, "naru-hostd").Args, " "), "--client-ca-store")

	signerNode, err := config.Parse([]byte(signerNodeDoc(t))) // spec.host.orch too
	require.NoError(t, err)
	require.True(t, signerNode.Spec.API.SignerPair)
	assert.Empty(t, signerNode.Spec.API.ClientCAStore, "a Node API that serves the signer's pair trusts the signer's pool")
}
