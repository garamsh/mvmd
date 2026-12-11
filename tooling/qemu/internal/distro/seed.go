// Package distro boots the fleet tests' hosts: Debian 13 cloud images under QEMU, each installed
// by cloud-init from the packages `make packages` builds (ADR 0080), and reached by the test host
// over SSH (naru ADR 0142, 0143 item 4).
package distro

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"os"
	"strings"

	"go.yaml.in/yaml/v3"
	"golang.org/x/crypto/ssh"

	"github.com/garamsh/mvmd/lib/iso9660"
)

// The addresses and names every host has. The fleet NIC is on the QEMU multicast network the hosts
// share, at FleetAddress(index); the harness NIC is on QEMU's user-mode network, which only carries
// the test host's SSH to the host.
const (
	// FleetNIC and HarnessNIC are the names cloud-init gives the two NICs.
	FleetNIC   = "fleet0"
	HarnessNIC = "harness0"
	// HarnessAddress is the harness NIC's address, the one QEMU's user-mode forwards reach. Its
	// network has no gateway, so the fleet NIC carries every route off the host.
	HarnessAddress = "10.0.2.15"
	// FleetGateway is the default gateway the fleet NIC names. No machine has it: a host's traffic
	// off the fleet network goes nowhere.
	FleetGateway = "10.78.0.254"
	// InputsMount is where the inputs disk (InputsDisk) is mounted, read-only: the packages under
	// debs/ and the test programs under bin/.
	InputsMount = "/mnt/inputs"
	// StateMount is mvmd's state directory, on a disk of its own with fs-verity (StateDisk), which
	// mvmctl host check asks for (naru ADR 0143 item 1).
	StateMount = "/var/lib/mvmd"

	inputsLabel = "MVMINPUTS"
	stateLabel  = "MVMSTATE"
	seedLabel   = "cidata"
)

// FleetAddress is the fleet NIC's address of host index.
func FleetAddress(index int) string { return fmt.Sprintf("10.78.0.%d", index) }

// fleetMAC and harnessMAC are the NICs' addresses: locally administered, and no two hosts share one.
func fleetMAC(index int) string   { return fmt.Sprintf("02:00:00:00:%02x:%02x", index>>8, index&0xff) }
func harnessMAC(index int) string { return fmt.Sprintf("02:00:00:01:%02x:%02x", index>>8, index&0xff) }

// Seed is what cloud-init does at a host's first boot: it names the host, lets the test host's key
// log in as root, mounts the inputs and state disks, installs the packages from the inputs disk and
// runs the commands. Everything a test changes later it changes over SSH.
type Seed struct {
	// Hostname is the host's name, which a signer's host ID and a host's ID are.
	Hostname string
	// Index is the host's number on the fleet network.
	Index int
	// AuthorizedKey is the test host's public key, in the authorized_keys form.
	AuthorizedKey string
	// HostKey is the host's SSH key, which the test host pins.
	HostKey ed25519.PrivateKey
	// Packages are the packages installed from the inputs disk, by name: debs/<name>.deb.
	Packages []string
	// Commands run after the install, each by sh -c, in order.
	Commands []string
}

// cloudConfig is the part of cloud-init's #cloud-config a Seed writes.
type cloudConfig struct {
	Hostname          string            `yaml:"hostname"`
	ManageEtcHosts    bool              `yaml:"manage_etc_hosts"`
	DisableRoot       bool              `yaml:"disable_root"`
	SSHPasswordAuth   bool              `yaml:"ssh_pwauth"`
	SSHAuthorizedKeys []string          `yaml:"ssh_authorized_keys"`
	SSHDeleteKeys     bool              `yaml:"ssh_deletekeys"`
	SSHGenKeyTypes    []string          `yaml:"ssh_genkeytypes"`
	SSHKeys           map[string]string `yaml:"ssh_keys"`
	Mounts            [][]string        `yaml:"mounts"`
	PackageUpdate     bool              `yaml:"package_update"`
	PackageUpgrade    bool              `yaml:"package_upgrade"`
	RunCmd            []string          `yaml:"runcmd"`
}

// UserData is the seed's user-data: a #cloud-config document.
func (s Seed) UserData() ([]byte, error) {
	priv, err := ssh.MarshalPrivateKey(s.HostKey, "")
	if err != nil {
		return nil, fmt.Errorf("the host key: %w", err)
	}
	pub, err := ssh.NewPublicKey(s.HostKey.Public())
	if err != nil {
		return nil, err
	}
	run := []string{"systemctl daemon-reload"}
	if len(s.Packages) > 0 {
		debs := make([]string, len(s.Packages))
		for i, p := range s.Packages {
			debs[i] = InputsMount + "/debs/" + p + ".deb"
		}
		// The packages depend on each other at one version and on nothing the image lacks, so the
		// install needs no repository: the harness network has no route off the test host.
		run = append(run, "DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "+strings.Join(debs, " "))
	}
	run = append(run, s.Commands...)
	doc, err := yaml.Marshal(cloudConfig{
		Hostname: s.Hostname, ManageEtcHosts: true,
		SSHAuthorizedKeys: []string{strings.TrimSpace(s.AuthorizedKey)},
		SSHDeleteKeys:     true, SSHGenKeyTypes: []string{},
		SSHKeys: map[string]string{
			"ed25519_private": string(pem.EncodeToMemory(priv)),
			"ed25519_public":  strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))),
		},
		Mounts: [][]string{
			{"LABEL=" + inputsLabel, InputsMount, "ext4", "ro,nofail", "0", "0"},
			{"LABEL=" + stateLabel, StateMount, "ext4", "defaults,nofail", "0", "2"},
		},
		RunCmd: run,
	})
	if err != nil {
		return nil, err
	}
	return append([]byte("#cloud-config\n"), doc...), nil
}

// NetworkConfig is the seed's network-config, in version 2: the fleet NIC at FleetAddress with the
// default route, and the harness NIC at HarnessAddress with none.
func (s Seed) NetworkConfig() []byte {
	return fmt.Appendf(nil, `version: 2
ethernets:
  %s:
    match:
      macaddress: "%s"
    set-name: %s
    addresses: [%s/24]
    routes:
      - to: 0.0.0.0/0
        via: %s
  %s:
    match:
      macaddress: "%s"
    set-name: %s
    addresses: [%s/24]
`, FleetNIC, fleetMAC(s.Index), FleetNIC, FleetAddress(s.Index), FleetGateway,
		HarnessNIC, harnessMAC(s.Index), HarnessNIC, HarnessAddress)
}

// Write writes the seed as a NoCloud volume to path: an ISO 9660 volume labelled cidata with the
// user-data, the network-config and a meta-data that names the instance.
func (s Seed) Write(path string) error {
	userData, err := s.UserData()
	if err != nil {
		return err
	}
	img, err := iso9660.Write(seedLabel, []iso9660.File{
		{Name: "user-data", Data: userData},
		{Name: "meta-data", Data: []byte("instance-id: " + s.Hostname + "\nlocal-hostname: " + s.Hostname + "\n")},
		{Name: "network-config", Data: s.NetworkConfig()},
	})
	if err != nil {
		return err
	}
	return os.WriteFile(path, img, 0o644)
}

// NewHostKey makes a host's SSH key.
func NewHostKey() (ed25519.PrivateKey, error) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	return key, err
}
