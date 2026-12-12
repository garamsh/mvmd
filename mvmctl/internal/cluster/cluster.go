// Package cluster reads the cluster file, the one input every member of a new cluster of package
// hosts is given alike, and renders from it each member's flags for mvm-signer, mvm-orchd and
// mvm-hostd (ADR 0091). The file names the members, their addresses and Machine prefixes, and the
// network every member shares; the first member listed bootstraps the cluster and the others join
// it. What the members are given later, the keys and certificates root issues, are files at the
// paths below, which the operator writes and this package only names.
package cluster

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/garamsh/mvmd/lib/identity"
	"github.com/garamsh/mvmd/lib/wire"
)

// Version is the only version of the cluster file this release reads.
const Version = 1

// The ports every member serves on its address.
const (
	// OrchPort is mvm-orchd's API, which the hosts enroll with and the operator calls.
	OrchPort = "7500"
	// OrchPeerPort and OrchClientPort are the member's etcd, for its peers and its clients.
	OrchPeerPort   = "7501"
	OrchClientPort = "7502"
	// SignerPeerPort is the signer's peer listener, which a replica joins and replicates from.
	SignerPeerPort = "7601"
)

// The paths the rendered flags name. The files under EtcDir are the operator's: the procedure
// (docs/operations/new-cluster.md) says which command writes each.
const (
	// EtcDir is where the units read their flags, <unit>.env, and the operator's files.
	EtcDir = "/etc/mvmd"
	// OrchEtc holds orch's certificate, key and trusted authorities, mode 0750 in mvm-orchd's group.
	OrchEtc = EtcDir + "/orch"
	// HostdEtc holds hostd's enrollment key, revocation key, host file and, on a host that runs no
	// signer, the authorities it trusts its clients by, mode 0700.
	HostdEtc = EtcDir + "/hostd"
	// SignerDir is the signer's directory, the default of mvm-signer's --dir.
	SignerDir = "/var/lib/mvm-signer"
	// OrchDir is orch's directory, the base of the defaults of mvm-orchd's --data-dir and --snapshot-dir.
	OrchDir = "/var/lib/mvm-orchd"
	// SignerSocket is the signer's unix socket, the default of mvm-signer's --socket.
	SignerSocket = "/run/mvm-signer/signer.sock"
	// NodeDir is where the signer writes the pair it issues its own host, and the pool of the
	// host API's clients, which hostd serves and trusts (naru ADR 0125).
	NodeDir = SignerDir + "/node"
)

// Unit is a daemon whose flags the cluster file renders.
type Unit string

// The units, by the name of their flags' file: /etc/mvmd/mvm-<unit>.env.
const (
	Signer Unit = "signer"
	Orchd  Unit = "orchd"
	Hostd  Unit = "hostd"
)

// Units are the units in the order a member starts them.
var Units = []Unit{Signer, Orchd, Hostd}

// Spec is the cluster file.
type Spec struct {
	// Version is Version.
	Version int `json:"version"`
	// Members are the cluster's hosts, each running the signer, a member of orch and hostd. The
	// first bootstraps the signer and is the replicas' peer; the count is odd, since etcd's
	// quorum is a majority.
	Members []Member `json:"members"`
	// Hosts are package hosts that run Machines alone: only mvmd and hostd, with no signer and no
	// orch member. Each enrolls with the first member's orch and serves the pair its admission has the
	// signer issue (ADR 0092). Their names, addresses and Machine prefixes are checked with the
	// members'; none when empty.
	Hosts []Member `json:"hosts,omitempty"`
	// ManagementPrefix is the network the members reach each other on, which holds every member's
	// address: hostd's --management-prefix.
	ManagementPrefix netip.Prefix `json:"managementPrefix"`
	// EgressInterface is the interface a Machine's traffic leaves by: hostd's --egress-interface.
	EgressInterface string `json:"egressInterface"`
	// ForbiddenPrefixes are the prefixes no Machine reaches, such as every prefix of the members'
	// LAN (ADR 0088): each member's hostd and orch take them all.
	ForbiddenPrefixes []netip.Prefix `json:"forbiddenPrefixes"`
	// Region is the region every member is admitted in and reports.
	Region string `json:"region"`
	// Labels are the labels every member is admitted with and reports; none when empty.
	Labels map[string]string `json:"labels,omitempty"`
	// MachineZone, when set, has every member of orch serve the Machine API for that zone.
	MachineZone string `json:"machineZone,omitempty"`
}

// Member is one host of the cluster.
type Member struct {
	// Name is the host's ID, its signer's Node and its orch member's name: a DNS label.
	Name string `json:"name"`
	// Address is the host's static address on ManagementPrefix, which its certificates name and
	// the other members dial.
	Address netip.Addr `json:"address"`
	// MachinePrefix is the prefix the host's mvmd gives its Machines' addresses from, the
	// network.ipv4_prefix of its mvmd template, whose first address is the gateway.
	MachinePrefix netip.Prefix `json:"machinePrefix"`
}

// File is a file a unit's rendering writes, at Path under the output directory.
type File struct {
	Path    string
	Mode    os.FileMode
	Content string
}

var label = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// Read reads a cluster file and checks it. A field the file does not define is refused, so a
// misspelt key is not read as an absent one.
func Read(r io.Reader) (Spec, error) {
	var s Spec
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return Spec{}, fmt.Errorf("the cluster file: %w", err)
	}
	if dec.More() {
		return Spec{}, errors.New("the cluster file holds more than one JSON value")
	}
	return s, s.Check()
}

// ReadFile is Read of the file at path.
func ReadFile(path string) (Spec, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Spec{}, err
	}
	s, err := Read(bytes.NewReader(b))
	if err != nil {
		return Spec{}, fmt.Errorf("%s: %w", path, err)
	}
	return s, nil
}

// Check reports every way the file is not one a cluster can be bootstrapped from.
func (s Spec) Check() error {
	var errs []error
	add := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	if s.Version != Version {
		add("version is %d; this release reads version %d", s.Version, Version)
	}
	if n := len(s.Members); n == 0 || n%2 == 0 {
		add("members has %d entries; it needs an odd number, since orch's etcd keeps a majority", n)
	}
	if !masked4(s.ManagementPrefix) {
		add("managementPrefix %s is not a masked IPv4 prefix", s.ManagementPrefix)
	}
	if s.EgressInterface == "" {
		add("egressInterface is empty")
	}
	if s.Region == "" {
		add("region is empty")
	}
	if s.MachineZone != "" && !identity.IsNodeName(s.MachineZone) {
		add("machineZone %q is not a DNS name", s.MachineZone)
	}
	for _, p := range s.ForbiddenPrefixes {
		if !p.IsValid() || p != p.Masked() {
			add("forbiddenPrefixes holds %s, which is not a masked prefix", p)
		}
	}
	names, addrs := map[string]bool{}, map[netip.Addr]bool{}
	var prefixes []netip.Prefix
	every := make([]Member, 0, len(s.Members)+len(s.Hosts))
	every = append(append(every, s.Members...), s.Hosts...)
	for i, m := range every {
		at := fmt.Sprintf("members[%d]", i)
		if i >= len(s.Members) {
			at = fmt.Sprintf("hosts[%d]", i-len(s.Members))
		}
		if !label.MatchString(m.Name) {
			add("%s.name %q is not a DNS label of lower-case letters, digits and hyphens", at, m.Name)
		} else if names[m.Name] {
			add("%s.name %q is another member's", at, m.Name)
		}
		names[m.Name] = true
		switch {
		case !m.Address.Is4():
			add("%s.address %s is not an IPv4 address", at, m.Address)
		case s.ManagementPrefix.IsValid() && !s.ManagementPrefix.Contains(m.Address):
			add("%s.address %s is outside managementPrefix %s", at, m.Address, s.ManagementPrefix)
		case addrs[m.Address]:
			add("%s.address %s is another member's", at, m.Address)
		}
		addrs[m.Address] = true
		if !masked4(m.MachinePrefix) || m.MachinePrefix.Bits() > 30 {
			add("%s.machinePrefix %s is not a masked IPv4 prefix of /30 or wider", at, m.MachinePrefix)
			continue
		}
		for _, other := range prefixes {
			if other.Overlaps(m.MachinePrefix) {
				add("%s.machinePrefix %s overlaps %s, another member's", at, m.MachinePrefix, other)
			}
		}
		if s.ManagementPrefix.IsValid() && s.ManagementPrefix.Overlaps(m.MachinePrefix) {
			add("%s.machinePrefix %s overlaps managementPrefix %s", at, m.MachinePrefix, s.ManagementPrefix)
		}
		for _, f := range s.ForbiddenPrefixes {
			if f.Overlaps(m.MachinePrefix) {
				add("%s.machinePrefix %s overlaps the forbidden prefix %s, which would hold the Machines off their own gateway", at, m.MachinePrefix, f)
			}
		}
		prefixes = append(prefixes, m.MachinePrefix)
	}
	return errors.Join(errs...)
}

func masked4(p netip.Prefix) bool { return p.IsValid() && p.Addr().Is4() && p == p.Masked() }

// First is the member that bootstraps the cluster: the first one listed.
func (s Spec) First() Member { return s.Members[0] }

// Host is the host that runs Machines alone and is named name.
func (s Spec) Host(name string) (Member, bool) {
	i := slices.IndexFunc(s.Hosts, func(m Member) bool { return m.Name == name })
	if i < 0 {
		return Member{}, false
	}
	return s.Hosts[i], true
}

// Member is the member named name.
func (s Spec) Member(name string) (Member, error) {
	i := slices.IndexFunc(s.Members, func(m Member) bool { return m.Name == name })
	if i < 0 {
		names := make([]string, len(s.Members))
		for k, m := range s.Members {
			names[k] = m.Name
		}
		return Member{}, fmt.Errorf("%q is not a member of the cluster, whose members are %s", name, strings.Join(names, ", "))
	}
	return s.Members[i], nil
}

// Gateway is the member's Machine gateway: the first address of its Machine prefix, mvmd's
// network.ipv4_gateway and hostd's --machine-gateway.
func (m Member) Gateway() netip.Addr { return m.MachinePrefix.Masked().Addr().Next() }

// Render is the files unit's rendering writes on the member named host. hostd's rendering needs
// orchCASHA256, the hex SHA-256 of the orch authority's key, which exists only once the first
// signer is initialised; the others take none.
func (s Spec) Render(unit Unit, host, orchCASHA256 string) ([]File, error) {
	if h, ok := s.Host(host); ok {
		if unit != Hostd {
			return nil, fmt.Errorf("%q runs Machines alone, so it runs no %s: only hostd's flags are rendered for it", host, unit)
		}
		return s.renderHostd(h, orchCASHA256, s.hostOnlyArgs(h, orchCASHA256))
	}
	m, err := s.Member(host)
	if err != nil {
		return nil, err
	}
	switch unit {
	case Signer:
		return []File{envFile(unit, s.signerArgs(m))}, nil
	case Orchd:
		return []File{envFile(unit, s.orchdArgs(m))}, nil
	case Hostd:
		return s.renderHostd(m, orchCASHA256, s.hostdArgs(m, orchCASHA256))
	}
	return nil, fmt.Errorf("unit %q is not one of %s, %s, %s", unit, Signer, Orchd, Hostd)
}

// renderHostd is hostd's flags file, args, and the host file beside it.
func (s Spec) renderHostd(m Member, orchCASHA256 string, args []string) ([]File, error) {
	if !pin.MatchString(orchCASHA256) {
		return nil, fmt.Errorf("hostd's flags need the orch authority's key SHA-256, 64 lower-case hex digits, as mvmctl orch ca prints it; got %q", orchCASHA256)
	}
	labels := s.Labels
	if labels == nil {
		labels = map[string]string{}
	}
	info, err := json.Marshal(map[string]any{"region": s.Region, "labels": labels})
	if err != nil {
		return nil, err
	}
	return []File{envFile(Hostd, args), {Path: "hostd/host.json", Mode: 0o644, Content: string(info) + "\n"}}, nil
}

var pin = regexp.MustCompile(`^[0-9a-f]{64}$`)

// envFile is the unit's flags file, which its systemd unit reads as MVM_<UNIT>_ARGS.
func envFile(unit Unit, args []string) File {
	return File{
		Path:    "mvm-" + string(unit) + ".env",
		Mode:    0o644,
		Content: "MVM_" + strings.ToUpper(string(unit)) + "_ARGS=" + strings.Join(args, " ") + "\n",
	}
}

func at(addr netip.Addr, port string) string { return net.JoinHostPort(addr.String(), port) }

// signerArgs serve the signer's socket for orch, hostd and the operator's forward, its peer
// listener for the replicas, and its own Node, whose pair hostd serves (naru ADR 0125).
func (s Spec) signerArgs(m Member) []string {
	return []string{
		"--dir=" + SignerDir, "--socket=" + SignerSocket, "--socket-mode=0660",
		"--peer-listen=" + at(m.Address, SignerPeerPort), "--peer-name=" + m.Address.String(),
		"--node-id=" + m.Name, "--node-name=" + m.Address.String(), "--node-dir=" + NodeDir,
	}
}

// orchdArgs make the member one of a static initial cluster of every member.
func (s Spec) orchdArgs(m Member) []string {
	cluster := make([]string, len(s.Members))
	for i, o := range s.Members {
		cluster[i] = o.Name + "=https://" + at(o.Address, OrchPeerPort)
	}
	args := []string{
		"--name=" + m.Name, "--data-dir=" + OrchDir + "/etcd",
		"--peer-url=https://" + at(m.Address, OrchPeerPort), "--client-url=https://" + at(m.Address, OrchClientPort),
		"--initial-cluster=" + strings.Join(cluster, ","), "--initial-cluster-state=new",
		"--listen=0.0.0.0:" + OrchPort,
		"--cert=" + OrchEtc + "/orch.crt", "--key=" + OrchEtc + "/orch.key", "--ca=" + OrchEtc + "/ca.crt", "--host-ca=" + OrchEtc + "/host-ca.crt",
		"--signer-socket=" + SignerSocket, "--snapshot-dir=" + OrchDir + "/snapshots",
		"--revocation-public-key=" + OrchEtc + "/revocation.pub", "--recovery-public-key=" + OrchEtc + "/recovery.pub",
	}
	for _, p := range s.ForbiddenPrefixes {
		args = append(args, "--forbidden-prefix="+p.String())
	}
	if s.MachineZone != "" {
		args = append(args, "--machine-zone="+s.MachineZone)
	}
	return args
}

// hostdArgs serve the pair the member's own signer issues and renews, enroll the host with the
// member's own orch, read the revocation list from the member's own signer, and keep its Machines
// off the forbidden prefixes.
func (s Spec) hostdArgs(m Member, orchCASHA256 string) []string {
	args := []string{
		"--listen=0.0.0.0:" + wire.HostAPIPort, "--advertise=" + at(m.Address, wire.HostAPIPort), "--host-id=" + m.Name,
		"--signer-pair", "--cert=" + NodeDir + "/tls.crt", "--key=" + NodeDir + "/tls.key", "--client-ca=" + NodeDir + "/client-ca.crt",
		"--host-file=" + HostdEtc + "/host.json",
		"--orch-url=https://" + at(m.Address, OrchPort), "--orch-ca-sha256=" + orchCASHA256, "--enroll-key-file=" + HostdEtc + "/enroll.key",
		"--revocation-public-key=" + HostdEtc + "/revocation.pub", "--revocation-signer-socket=" + SignerSocket,
		"--management-prefix=" + s.ManagementPrefix.String(), "--egress-interface=" + s.EgressInterface,
		"--machine-gateway=" + m.Gateway().String(),
	}
	for _, p := range s.ForbiddenPrefixes {
		args = append(args, "--forbidden-prefix="+p.String())
	}
	return args
}

// hostOnlyArgs enroll a host that runs Machines alone with the first member's orch, read the
// revocation list from it, and serve the pair its admission has the signer issue, with no signer of
// its own (ADR 0092): it trusts its clients by the authorities the operator puts at HostdEtc.
func (s Spec) hostOnlyArgs(m Member, orchCASHA256 string) []string {
	args := []string{
		"--listen=0.0.0.0:" + wire.HostAPIPort, "--advertise=" + at(m.Address, wire.HostAPIPort), "--host-id=" + m.Name,
		"--admitted-pair", "--client-ca=" + HostdEtc + "/client-ca.crt",
		"--host-file=" + HostdEtc + "/host.json",
		"--orch-url=https://" + at(s.First().Address, OrchPort), "--orch-ca-sha256=" + orchCASHA256, "--enroll-key-file=" + HostdEtc + "/enroll.key",
		"--revocation-public-key=" + HostdEtc + "/revocation.pub",
		"--management-prefix=" + s.ManagementPrefix.String(), "--egress-interface=" + s.EgressInterface,
		"--machine-gateway=" + m.Gateway().String(),
	}
	for _, p := range s.ForbiddenPrefixes {
		args = append(args, "--forbidden-prefix="+p.String())
	}
	return args
}
