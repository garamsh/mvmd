package node

import (
	"fmt"
	"net"
	"os"
	"slices"

	"go.yaml.in/yaml/v3"

	"github.com/garamsh/mvmd/tooling/qemu/internal/fixture"
	"github.com/garamsh/mvmd/tooling/qemu/internal/testca"
)

// The paths of mvm-hostd's pair and of the authority it checks its clients against on a host whose
// pair the harness signs.
const (
	testHostCert     = "/run/mvm-hostd/tls.crt"
	testHostKey      = "/run/mvm-hostd/tls.key"
	testHostClientCA = "/run/mvm-hostd/client-ca.crt"
)

// testHostFlags are the gen node flags a fleet host other than node-1 is written with, beside
// --host-region: mvmctl writes mvm-hostd only for a Node whose signer issues its pair, so the host
// is written as one, whose signer placeTestHostPair then takes out (removed with garamsh/naru#468).
func testHostFlags(c Config, ext fixture.Extension) []string {
	return []string{"--signer", "--extension", fixture.ExtensionName + "=" + ext.SHA256,
		"--signer-peer-listen", c.net().IP + ":" + SignerPeerPort, "--signer-peer-name", c.net().IP}
}

// placeTestHostPair makes the user-data in file, which gen node wrote with testHostFlags, that of a
// host that runs no signer and serves a pair of a: it removes spec.signer, the naru-orch extension
// entry and spec.api, which serves the signer's pair, and gives mvm-hostd the pair a signs for name
// and ips, and a as the authority of its clients, as files and flags. It copies the arguments
// lib/layout gave mvm-hostd before naru ADR 0125 item 8, and is removed with garamsh/naru#468.
func placeTestHostPair(file string, a *testca.Authority, name string, ips []net.IP) error {
	certPEM, keyPEM, err := a.Serving(name, ips...)
	if err != nil {
		return err
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	var doc map[string]any
	if err := yaml.Unmarshal(b, &doc); err != nil {
		return err
	}
	spec, ok := doc["spec"].(map[string]any)
	if !ok {
		return fmt.Errorf("%s has no spec", file)
	}
	if _, ok := spec["aws"]; ok {
		return fmt.Errorf("%s: spec.aws names the signer's pair, which a host whose pair the harness signs does not have", file)
	}
	delete(spec, "signer")
	delete(spec, "api")
	if exts, ok := spec["extensions"].([]any); ok {
		exts = slices.DeleteFunc(exts, func(e any) bool {
			m, ok := e.(map[string]any)
			return ok && m["name"] == fixture.ExtensionName
		})
		if len(exts) == 0 {
			delete(spec, "extensions")
		} else {
			spec["extensions"] = exts
		}
	}
	services, _ := spec["services"].([]any)
	var hostd map[string]any
	for _, s := range services {
		if m, ok := s.(map[string]any); ok && m["name"] == "mvm-hostd" {
			hostd = m
		}
	}
	if hostd == nil {
		return fmt.Errorf("%s runs no mvm-hostd", file)
	}
	args, _ := hostd["args"].([]any)
	hostd["args"] = append(args, "--cert", testHostCert, "--key", testHostKey, "--client-ca", testHostClientCA)
	files, _ := spec["files"].([]any)
	spec["files"] = append(files,
		map[string]any{"path": testHostCert, "mode": "0644", "content": string(certPEM)},
		map[string]any{"path": testHostKey, "mode": "0600", "content": string(keyPEM)},
		map[string]any{"path": testHostClientCA, "mode": "0644", "content": string(a.CertPEM)},
	)
	out, err := yaml.Marshal(doc)
	if err != nil {
		return err
	}
	return os.WriteFile(file, out, 0o600)
}
