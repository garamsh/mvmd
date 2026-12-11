package distro_test

import (
	"crypto/ed25519"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"
	"golang.org/x/crypto/ssh"

	"github.com/garamsh/mvmd/tooling/qemu/internal/distro"
)

func newSeed(t *testing.T) (distro.Seed, ed25519.PrivateKey) {
	t.Helper()
	hostKey, err := distro.NewHostKey()
	require.NoError(t, err)
	client, err := distro.NewHostKey()
	require.NoError(t, err)
	pub, err := ssh.NewPublicKey(client.Public())
	require.NoError(t, err)
	return distro.Seed{
		Hostname: "node-3", Index: 3, AuthorizedKey: string(ssh.MarshalAuthorizedKey(pub)), HostKey: hostKey,
		Packages: []string{"mvmctl", "mvm-guest", "mvmd"}, Commands: []string{"echo one", "echo two"},
	}, client
}

func TestSeedUserData_AuthorisesTheTestHostAsRootPinsTheHostKeyAndInstallsThePackagesBeforeTheCommands(t *testing.T) {
	seed, client := newSeed(t)

	doc, err := seed.UserData()
	require.NoError(t, err)

	require.True(t, strings.HasPrefix(string(doc), "#cloud-config\n"), "cloud-init reads user-data as a cloud-config only after this line")
	var cfg map[string]any
	require.NoError(t, yaml.Unmarshal(doc, &cfg))
	assert.Equal(t, "node-3", cfg["hostname"])
	assert.Equal(t, false, cfg["disable_root"], "the test host logs in as root")
	clientPub, err := ssh.NewPublicKey(client.Public())
	require.NoError(t, err)
	assert.Equal(t, []any{strings.TrimSpace(string(ssh.MarshalAuthorizedKey(clientPub)))}, cfg["ssh_authorized_keys"])

	keys := cfg["ssh_keys"].(map[string]any)
	parsed, err := ssh.ParseRawPrivateKey([]byte(keys["ed25519_private"].(string)))
	require.NoError(t, err)
	assert.Equal(t, seed.HostKey.Public(), parsed.(*ed25519.PrivateKey).Public(), "the host serves the key the test host pins")
	assert.Equal(t, []any{}, cfg["ssh_genkeytypes"], "the host makes no key of its own")

	run := cfg["runcmd"].([]any)
	install := slices.IndexFunc(run, func(c any) bool { return strings.Contains(c.(string), "apt-get install") })
	require.GreaterOrEqual(t, install, 0, "the packages are installed: %v", run)
	assert.Contains(t, run[install], distro.InputsMount+"/debs/mvmctl.deb "+distro.InputsMount+"/debs/mvm-guest.deb "+distro.InputsMount+"/debs/mvmd.deb")
	assert.Equal(t, []any{"echo one", "echo two"}, run[install+1:], "the commands run after the install, in order")

	mounts := cfg["mounts"].([]any)
	assert.Contains(t, mounts, []any{"LABEL=MVMSTATE", distro.StateMount, "ext4", "defaults,nofail", "0", "2"})
	assert.Contains(t, mounts, []any{"LABEL=MVMINPUTS", distro.InputsMount, "ext4", "ro,nofail", "0", "0"})
}

func TestSeedUserData_WithNoPackagesInstallsNothing(t *testing.T) {
	seed, _ := newSeed(t)
	seed.Packages = nil

	doc, err := seed.UserData()
	require.NoError(t, err)

	assert.NotContains(t, string(doc), "apt-get")
	assert.Contains(t, string(doc), "echo one", "the commands still run")
}

func TestSeedNetworkConfig_GivesTheFleetNICTheRouteAndTheHarnessNICNone(t *testing.T) {
	seed, _ := newSeed(t)

	var cfg struct {
		Version   int `yaml:"version"`
		Ethernets map[string]struct {
			Match     map[string]string `yaml:"match"`
			SetName   string            `yaml:"set-name"`
			Addresses []string          `yaml:"addresses"`
			Routes    []map[string]string
		} `yaml:"ethernets"`
	}
	require.NoError(t, yaml.Unmarshal(seed.NetworkConfig(), &cfg))

	assert.Equal(t, 2, cfg.Version)
	fleet, harness := cfg.Ethernets[distro.FleetNIC], cfg.Ethernets[distro.HarnessNIC]
	assert.Equal(t, "02:00:00:00:00:03", fleet.Match["macaddress"])
	assert.Equal(t, []string{"10.78.0.3/24"}, fleet.Addresses)
	assert.Equal(t, []map[string]string{{"to": "0.0.0.0/0", "via": distro.FleetGateway}}, fleet.Routes)
	assert.Equal(t, "02:00:00:01:00:03", harness.Match["macaddress"])
	assert.Equal(t, []string{distro.HarnessAddress + "/24"}, harness.Addresses)
	assert.Empty(t, harness.Routes, "the harness NIC carries no route off the host")
}
