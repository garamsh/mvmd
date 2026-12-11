package command_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"
)

type routedUserData struct {
	Spec struct {
		Network struct {
			Routes []struct{ To, Via string }
		}
	}
}

func routes(t *testing.T, path string) []struct{ To, Via string } {
	t.Helper()
	b, err := os.ReadFile(path)
	require.NoError(t, err)
	var u routedUserData
	require.NoError(t, yaml.Unmarshal(b, &u))
	return u.Spec.Network.Routes
}

// guestAction is what stands for a value of the booted image's guest.json in the stored file: init
// renders it at each write (naru ADR 0106), so a test of the rest of the file reads it as null.
var guestAction = regexp.MustCompile(`\{\{json [^}]*\}\}`)

// mvmdJSON is the stored mvmd configuration with the guest's values left out.
func mvmdJSON(content string) []byte { return guestAction.ReplaceAll([]byte(content), []byte("null")) }

// mvmdNetwork returns the network section of the mvmd configuration a user-data file carries.
func mvmdNetwork(t *testing.T, path string) map[string]any {
	t.Helper()
	u := parse(t, path)
	content, ok := u.file("/run/mvmd/config.json")
	require.True(t, ok)
	var cfg struct{ Network map[string]any }
	require.NoError(t, json.Unmarshal(mvmdJSON(content), &cfg))
	return cfg.Network
}

func TestGenNode_PeersAreRoutedToViaTheirAddressAndLeftUnmasqueraded(t *testing.T) {
	dep := newDeployment(t)
	path := dep.node(t, "node-1", "--peer", "192.168.0.20=10.200.2.0/24", "--peer", "192.168.0.30=10.200.3.0/24")

	assert.Equal(t, []struct{ To, Via string }{{"10.200.2.0/24", "192.168.0.20"}, {"10.200.3.0/24", "192.168.0.30"}}, routes(t, path))
	assert.Equal(t, []any{"10.200.2.0/24", "10.200.3.0/24"}, mvmdNetwork(t, path)["no_masquerade"])
	assert.Equal(t, "10.200.1.0/24", mvmdNetwork(t, path)["ipv4_prefix"], "the Node's own prefix is the one mvmd serves")
	validate(t, path) // naru-init accepts the routes
}

func TestGenNode_WithoutPeersThereAreNoRoutesAndNoNoMasquerade(t *testing.T) {
	dep := newDeployment(t)
	path := dep.node(t, "node-1")

	assert.Empty(t, routes(t, path))
	assert.NotContains(t, mvmdNetwork(t, path), "no_masquerade")
}

func TestGenNode_RefusesAPeerItCannotRouteTo(t *testing.T) {
	tests := []struct {
		name   string
		peers  []string
		reason string
	}{
		{"not <address>=<prefix>", []string{"192.168.0.20"}, "is not <address>=<machine-prefix>"},
		{"an address that is no address", []string{"next-door=10.200.2.0/24"}, "--peer"},
		{"an address off the Node's network", []string{"10.9.9.9=10.200.2.0/24"}, "not on the Node's network"},
		{"the Node's own address", []string{"192.168.0.10=10.200.2.0/24"}, "the Node's own"},
		{"a prefix with host bits", []string{"192.168.0.20=10.200.2.5/24"}, "host bits"},
		{"a prefix that is the Node's own", []string{"192.168.0.20=10.200.1.0/24"}, "overlaps the Node's own"},
		{"a prefix inside the Node's own", []string{"192.168.0.20=10.200.1.128/25"}, "overlaps the Node's own"},
		{"a prefix that overlaps the Node's network", []string{"192.168.0.20=192.168.0.0/16"}, "overlaps the Node's network"},
		{"the same address twice", []string{"192.168.0.20=10.200.2.0/24", "192.168.0.20=10.200.3.0/24"}, "listed twice"},
		{"two overlapping prefixes", []string{"192.168.0.20=10.200.2.0/24", "192.168.0.30=10.200.2.0/25"}, "overlapping Machine prefixes"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			args := []string{
				"gen", "node", "--name", "node-1", "--address", "192.168.0.10/24",
				"--machine-prefix", "10.200.1.0/24", "--firecracker-sha256", d("7"), "--out", filepath.Join(t.TempDir(), "x"),
			}
			for _, p := range tt.peers {
				args = append(args, "--peer", p)
			}

			out, err := run(t, args...)

			require.Error(t, err)
			assert.Contains(t, out, tt.reason)
		})
	}
}

func TestGenNode_NoMasqueradeKeepsTheSourceAddressToAPrefixWithNoRoute(t *testing.T) {
	dep := newDeployment(t)
	path := dep.node(t, "node-1", "--peer", "192.168.0.20=10.200.2.0/24", "--no-masquerade", "10.200.3.0/24")

	assert.Equal(t, []struct{ To, Via string }{{"10.200.2.0/24", "192.168.0.20"}}, routes(t, path), "only the peer is routed to")
	assert.Equal(t, []any{"10.200.2.0/24", "10.200.3.0/24"}, mvmdNetwork(t, path)["no_masquerade"])
}

func TestGenNode_RefusesANoMasqueradeThatIsNotACanonicalIPv4Prefix(t *testing.T) {
	for _, bad := range []string{"10.200.3.5/24", "fd00::/64", "10.200.3.0"} {
		args := []string{
			"gen", "node", "--name", "node-1", "--address", "192.168.0.10/24",
			"--machine-prefix", "10.200.1.0/24", "--firecracker-sha256", d("7"), "--out", filepath.Join(t.TempDir(), "x"),
			"--no-masquerade", bad,
		}

		out, err := run(t, args...)

		require.Error(t, err, bad)
		assert.Contains(t, out, "--no-masquerade", bad)
	}
}
