//go:build qemu_real

package tests_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"

	"github.com/garamsh/mvmd/tooling/qemu/internal/fixture"
	"github.com/garamsh/mvmd/tooling/qemu/internal/node"
)

// The registry service of these tests asks for this user and password, as a registry that wants a
// credential does.
const (
	regUser     = "naru-user"
	regPassword = "naru-password"
)

// userDataEdit is a change to the user-data mvmctl wrote for a Node.
type userDataEdit func(doc *yaml.Node) error

// editUserData returns the ClusterSpec.EditUserData that applies edits to every Node's file.
func editUserData(edits ...userDataEdit) func(node.Config, string) error {
	return func(_ node.Config, file string) error {
		b, err := os.ReadFile(file)
		if err != nil {
			return err
		}
		var doc yaml.Node
		if err := yaml.Unmarshal(b, &doc); err != nil {
			return err
		}
		for _, e := range edits {
			if err := e(&doc); err != nil {
				return err
			}
		}
		out, err := yaml.Marshal(&doc)
		if err != nil {
			return err
		}
		return os.WriteFile(file, out, 0o600)
	}
}

func field(m *yaml.Node, key string) *yaml.Node {
	for i := 0; m != nil && i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

func appendTo(doc *yaml.Node, key string, entry any) error {
	spec := field(doc.Content[0], "spec")
	list := field(spec, key)
	if list == nil {
		return fmt.Errorf("the user-data has no spec.%s", key)
	}
	var n yaml.Node
	b, err := yaml.Marshal(entry)
	if err != nil {
		return err
	}
	if err := yaml.Unmarshal(b, &n); err != nil {
		return err
	}
	list.Content = append(list.Content, n.Content[0])
	return nil
}

// withFile adds a spec.files entry.
func withFile(path, mode, content string) userDataEdit {
	return func(doc *yaml.Node) error {
		return appendTo(doc, "files", map[string]string{"path": path, "mode": mode, "content": content})
	}
}

// withArgs appends args to the arguments of the service named name.
func withArgs(name string, args ...string) userDataEdit {
	return func(doc *yaml.Node) error {
		for _, s := range field(field(doc.Content[0], "spec"), "services").Content {
			if field(s, "name").Value != name {
				continue
			}
			list := field(s, "args")
			for _, a := range args {
				list.Content = append(list.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: a})
			}
			return nil
		}
		return fmt.Errorf("the user-data has no service %q", name)
	}
}

// withService replaces the binary and the arguments of the service named name.
func withService(name, binary string, args ...string) userDataEdit {
	return func(doc *yaml.Node) error {
		for _, s := range field(field(doc.Content[0], "spec"), "services").Content {
			if field(s, "name").Value != name {
				continue
			}
			field(s, "binary").Value = binary
			list := field(s, "args")
			list.Content = nil
			for _, a := range args {
				list.Content = append(list.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: a})
			}
			return nil
		}
		return fmt.Errorf("the user-data has no service %q", name)
	}
}

// registryEntry is a gen node --registry value for the registry service, trusting its authority.
func registryEntry(extra ...string) []string {
	ca := filepath.Join(inputs.Dir, "registry", "ca.pem")
	return []string{strings.Join(append([]string{"host=" + fixture.RegistryAddr, "ca=" + ca}, extra...), ",")}
}

// passwordFile writes password to a file of the test's directory and returns the gen node
// --registry entry that reads it.
func passwordFile(t *testing.T, password string) string {
	t.Helper()
	f := filepath.Join(t.TempDir(), "password")
	require.NoError(t, os.WriteFile(f, []byte(password), 0o600))
	return "password-file=" + f
}

// pullMachine boots one host Node with spec and has its host API create a microVM whose image is on
// the Node's registry service. Create pulls the image before it answers, so the answer is the pull's:
// pullMachine returns it with the cluster, whose Node API the test may read, and the Node.
func pullMachine(t *testing.T, spec node.ClusterSpec) (*node.Cluster, *node.Node, result) {
	t.Helper()
	spec.N, spec.GenNode, spec.NodeAPI, spec.Host = 1, true, true, true
	c := start(t, spec)
	nd := c.Nodes[0]
	ctx := context.Background()
	require.NoError(t, nd.WaitFor(ctx, bootTimeout, "started", "service=registry"))
	require.NoError(t, nd.WaitFor(ctx, bootTimeout, "started", "service=mvm-hostd"))
	eventually(t, "the host API answers a reader", func() bool { return hctl(c.Host.Reader, []string{"host"}).Err == nil })
	made := hctl(c.Host.Provisioner, []string{"microvm", "create"}, "--name", "hello", "--image", inputs.Image.Repository+"@"+inputs.Image.Digest, "--disk", "data=1048576")
	return c, nd, made
}

// pulled is pullMachine for a pull that succeeds: create answered, and the registry served the image.
func pulled(t *testing.T, spec node.ClusterSpec) (*node.Cluster, *node.Node) {
	t.Helper()
	c, nd, made := pullMachine(t, spec)
	require.NoError(t, made.Err, made.refusal())
	return c, nd
}

// refusedPull is pullMachine for a pull that fails: create answers 502 with the pull's error, which
// contains why.
func refusedPull(t *testing.T, spec node.ClusterSpec, why string) (*node.Cluster, *node.Node) {
	t.Helper()
	c, nd, made := pullMachine(t, spec)
	require.Error(t, made.Err, "create pulls the image, and the pull fails")
	assert.Contains(t, made.refusal(), "host API 502")
	assert.Contains(t, made.refusal(), why)
	return c, nd
}

// served waits for the registry service to log the image's manifest as served: mvmd pulled it.
func served(t *testing.T, nd *node.Node) {
	t.Helper()
	require.NoError(t, nd.WaitFor(context.Background(), bootTimeout, "served", inputs.Image.Digest), "the registry served the manifest")
}

// notServed holds for a while that no request for the image's manifest was answered, and that mvmd
// did ask when want is not empty: the registry's log line "refused" for it.
func notServed(t *testing.T, nd *node.Node, want ...string) {
	t.Helper()
	if len(want) > 0 {
		require.NoError(t, nd.WaitFor(context.Background(), bootTimeout, want...), "mvmd asked and was refused")
	}
	assert.Error(t, nd.WaitFor(context.Background(), 20*time.Second, "served", inputs.Image.Digest), "the registry did not serve the image")
}

var authArgs = withArgs("registry", "-user", regUser, "-password", regPassword)

// TestNode_AMachineImageIsPulledWithTheCredentialSpecRegistriesGives has the registry service ask
// for a user and password, gives the Node that credential and the registry's authority in
// spec.registries, and checks that mvmd pulled the image.
func TestNode_AMachineImageIsPulledWithTheCredentialSpecRegistriesGives(t *testing.T) {
	_, nd := pulled(t, node.ClusterSpec{
		Registries:   registryEntry("username="+regUser, passwordFile(t, regPassword)),
		EditUserData: editUserData(authArgs),
	})

	served(t, nd)
}

// TestNode_AMachineImageIsRefusedWhenSpecRegistriesGivesNoCredential is the control of the test
// above: the same registry, the same authority, and no credential. The registry logs that it
// refused the request, and never serves the image.
func TestNode_AMachineImageIsRefusedWhenSpecRegistriesGivesNoCredential(t *testing.T) {
	_, nd := refusedPull(t, node.ClusterSpec{
		Registries:   registryEntry(),
		EditUserData: editUserData(authArgs),
	}, "basic credential not found")

	notServed(t, nd, "refused", "credential=false")
}

// TestNode_AMachineImageIsRefusedWithAWrongPassword is a second control: a credential that the
// registry does not accept.
func TestNode_AMachineImageIsRefusedWithAWrongPassword(t *testing.T) {
	_, nd := refusedPull(t, node.ClusterSpec{
		Registries:   registryEntry("username="+regUser, passwordFile(t, "wrong")),
		EditUserData: editUserData(authArgs),
	}, "401")

	notServed(t, nd, "refused", "credential=true")
}

// TestNode_MvmdTrustsARegistryAuthorityOnlyThroughSpecRegistries gives the Node the registry's
// credential and no authority. The registry service's certificate is signed by an authority that
// is neither in the image's bundle nor in the Node's configuration, so mvmd does not trust it and
// the registry sees no request. With the authority (the test above) the same pull succeeds.
func TestNode_MvmdTrustsARegistryAuthorityOnlyThroughSpecRegistries(t *testing.T) {
	_, nd := refusedPull(t, node.ClusterSpec{
		Registries:   []string{"host=" + fixture.RegistryAddr + ",username=" + regUser + "," + passwordFile(t, regPassword)},
		EditUserData: editUserData(authArgs),
	}, "unknown authority")

	notServed(t, nd)
	assert.False(t, strings.Contains(nd.Console(), "credential="), "TLS failed first, so no request reached the registry")
}

// TestNode_AMachineImageIsPulledWithACredentialFromAHelperOnMvmdsPath gives the Node a stand-in
// docker-credential-<name> in spec.files, in /run/bin, which is on mvmd's PATH, and names it for
// the registry's host. The registry asks for a credential, so the pull succeeds only if mvmd ran
// the helper.
func TestNode_AMachineImageIsPulledWithACredentialFromAHelperOnMvmdsPath(t *testing.T) {
	helper := "#!" + fixture.GuestRoot + "/bin/naru-credstub\n" + regUser + ":" + regPassword + "\n"
	_, nd := pulled(t, node.ClusterSpec{
		Registries:   registryEntry("helper=naru"),
		EditUserData: editUserData(authArgs, withFile("/run/bin/docker-credential-naru", "0755", helper)),
	})

	served(t, nd)
}

// testRoot is the throwaway root make test-qemu appended to the test image's bundle.
func testRoot(t *testing.T) string {
	t.Helper()
	dir := os.Getenv("NARU_TESTROOT")
	if dir == "" {
		t.Fatal("NARU_TESTROOT is required; make test-qemu sets it")
	}
	return dir
}

// TestNode_MvmdTrustsARootThatTheImagesBundleHolds serves the registry with a certificate that the
// throwaway root of the test image's bundle signed, and gives the Node no authority in
// spec.registries, so that the pull succeeds only through the bundle at /etc/ssl/certs.
func TestNode_MvmdTrustsARootThatTheImagesBundleHolds(t *testing.T) {
	crt, key, err := fixture.IssueServer(testRoot(t))
	require.NoError(t, err)
	_, nd := pulled(t, node.ClusterSpec{
		Registries: []string{},
		EditUserData: editUserData(
			withFile("/run/regtest/cert.pem", "0644", string(crt)),
			withFile("/run/regtest/key.pem", "0600", string(key)),
			withArgs("registry", "-cert", "/run/regtest/cert.pem", "-key", "/run/regtest/key.pem"),
		),
	})

	served(t, nd)
}
