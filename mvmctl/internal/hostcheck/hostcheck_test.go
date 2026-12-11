package hostcheck_test

import (
	"bytes"
	"compress/gzip"
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/mvmd/mvmctl/internal/hostcheck"
)

const (
	release  = "6.12.57+deb13-amd64"
	stateDir = "/var/lib/mvmd"
)

// fitConfig is the part of a Debian 13 kernel's configuration the check reads.
const fitConfig = `# Linux/x86 6.12.57 Kernel Configuration
CONFIG_NF_TABLES=m
CONFIG_NF_TABLES_INET=y
CONFIG_NF_TABLES_NETDEV=y
CONFIG_NF_CONNTRACK=m
CONFIG_NFT_CT=m
CONFIG_NF_NAT=m
CONFIG_NFT_NAT=m
CONFIG_NFT_MASQ=m
CONFIG_TUN=m
CONFIG_WIREGUARD=m
# CONFIG_IKCONFIG is not set
`

const fitModulesDep = `kernel/net/netfilter/nf_tables.ko.xz: kernel/lib/libcrc32c.ko.xz
kernel/net/netfilter/nf_conntrack.ko.xz: kernel/lib/libcrc32c.ko.xz
kernel/net/netfilter/nft_ct.ko.xz: kernel/net/netfilter/nf_tables.ko.xz
kernel/net/netfilter/nf_nat.ko.xz: kernel/net/netfilter/nf_conntrack.ko.xz
kernel/net/netfilter/nft_nat.ko.xz: kernel/net/netfilter/nf_nat.ko.xz
kernel/net/netfilter/nft_masq.ko.xz: kernel/net/netfilter/nf_nat.ko.xz
kernel/drivers/net/tun.ko.xz:
kernel/drivers/net/wireguard/wireguard.ko.xz: kernel/net/ipv4/udp_tunnel.ko.xz
`

const fitMountinfo = `22 1 259:2 / / rw,relatime shared:1 - ext4 /dev/vda2 rw
25 22 0:22 / /sys rw,nosuid,nodev,noexec,relatime shared:7 - sysfs sysfs rw
29 25 0:26 / /sys/fs/cgroup rw,nosuid,nodev,noexec,relatime shared:9 - cgroup2 cgroup2 rw,nsdelegate,memory_recursiveprot
`

// fixture is a host and its kernel; fit returns one that meets every condition.
type fixture struct {
	root   fstest.MapFS
	kernel *fakeKernel
}

func fit() fixture {
	file := func(s string) *fstest.MapFile { return &fstest.MapFile{Data: []byte(s)} }
	return fixture{
		root: fstest.MapFS{
			"proc/sys/kernel/osrelease":               file(release + "\n"),
			"sys/kernel/security/lsm":                 file("lockdown,capability,landlock,yama,apparmor"),
			"proc/self/mountinfo":                     file(fitMountinfo),
			"sys/fs/cgroup/cgroup.controllers":        file("cpuset cpu io memory hugetlb pids rdma misc\n"),
			"boot/config-" + release:                  file(fitConfig),
			"lib/modules/" + release + "/modules.dep": file(fitModulesDep),
			"dev/kvm":      {Mode: fs.ModeDevice | fs.ModeCharDevice | 0o660},
			"proc/cpuinfo": file("processor\t: 0\nflags\t\t: fpu vme de pse vmx sse sse2\n"),
		},
		kernel: &fakeKernel{abi: 6, fs: hostcheck.FileSystem{Dir: stateDir, Type: "ext4"}, verity: true},
	}
}

type fakeKernel struct {
	abi        int
	fs         hostcheck.FileSystem
	verity     bool
	verityDirs []string
}

func (k *fakeKernel) LandlockABI() (int, error) { return k.abi, nil }

func (k *fakeKernel) FileSystem(string) (hostcheck.FileSystem, error) { return k.fs, nil }

func (k *fakeKernel) VerityEnables(dir string) (bool, error) {
	k.verityDirs = append(k.verityDirs, dir)
	return k.verity, nil
}

func (f fixture) check() []hostcheck.Result { return hostcheck.Check(f.root, f.kernel, stateDir) }

// unmet is the conditions the results do not meet, each with what is missing.
func unmet(results []hostcheck.Result) map[string]string {
	m := map[string]string{}
	for _, r := range results {
		if !r.Met() {
			m[r.Condition] = r.Missing
		}
	}
	return m
}

func setConfig(f fixture, option, value string) {
	lines := strings.Split(fitConfig, "\n")
	for i, l := range lines {
		if strings.HasPrefix(l, option+"=") {
			lines[i] = option + "=" + value
			if value == "" {
				lines[i] = "# " + option + " is not set"
			}
		}
	}
	f.root["boot/config-"+release] = &fstest.MapFile{Data: []byte(strings.Join(lines, "\n"))}
}

// setRelease makes the running kernel r, with the fit kernel's configuration and modules.
func setRelease(f fixture, r string) {
	f.root["proc/sys/kernel/osrelease"] = &fstest.MapFile{Data: []byte(r + "\n")}
	f.root["boot/config-"+r] = f.root["boot/config-"+release]
	f.root["lib/modules/"+r+"/modules.dep"] = f.root["lib/modules/"+release+"/modules.dep"]
}

func TestCheck_AFitHostMeetsEveryCondition(t *testing.T) {
	f := fit()
	results := f.check()

	assert.Len(t, results, 13, "ADR 0143 item 1's conditions, one result each")
	assert.Empty(t, unmet(results))
	assert.Equal(t, []string{stateDir}, f.kernel.verityDirs, "fs-verity is tried in the state directory")
}

// TestCheck_NamesTheOneConditionAHostMisses takes one thing away from a fit host per case. Each
// case checks the fit host first, so the refusal is the change's and not the fixture's.
func TestCheck_NamesTheOneConditionAHostMisses(t *testing.T) {
	tests := []struct {
		name      string
		change    func(f fixture)
		condition string
		missing   string
	}{
		{"a kernel older than 6.12", func(f fixture) { setRelease(f, "6.11.9-generic") },
			"Linux 6.12 or later", "the kernel is 6.11.9-generic"},
		{"a kernel 5.19", func(f fixture) { setRelease(f, "5.19.0") },
			"Linux 6.12 or later", "the kernel is 5.19.0"},
		{"landlock not in the LSM list", func(f fixture) {
			f.root["sys/kernel/security/lsm"] = &fstest.MapFile{Data: []byte("lockdown,capability,yama,apparmor\n")}
			f.kernel.abi = 0
		}, "Landlock ABI 6 or later, with landlock in the active LSM list", "lsm=lockdown,capability,yama,apparmor,landlock"},
		{"no Landlock and no LSM list to read", func(f fixture) {
			delete(f.root, "sys/kernel/security/lsm")
			f.kernel.abi = 0
		}, "Landlock ABI 6 or later, with landlock in the active LSM list", "the kernel offers no Landlock"},
		{"Landlock ABI 5", func(f fixture) { f.kernel.abi = 5 },
			"Landlock ABI 6 or later, with landlock in the active LSM list", "Landlock ABI 5"},
		{"cgroup v1 or hybrid at /sys/fs/cgroup", func(f fixture) {
			f.root["proc/self/mountinfo"] = &fstest.MapFile{Data: []byte(strings.Replace(fitMountinfo, "- cgroup2 cgroup2", "- tmpfs tmpfs", 1))}
		}, "cgroup v2 as the unified hierarchy at /sys/fs/cgroup", "systemd.unified_cgroup_hierarchy=1"},
		{"the hybrid layout, cgroup2 below /sys/fs/cgroup", func(f fixture) {
			hybrid := strings.Replace(fitMountinfo, "- cgroup2 cgroup2", "- tmpfs tmpfs", 1) +
				"30 29 0:27 / /sys/fs/cgroup/unified rw,nosuid shared:10 - cgroup2 cgroup2 rw\n"
			f.root["proc/self/mountinfo"] = &fstest.MapFile{Data: []byte(hybrid)}
		}, "cgroup v2 as the unified hierarchy at /sys/fs/cgroup", "/sys/fs/cgroup is tmpfs"},
		{"no memory controller", func(f fixture) {
			f.root["sys/fs/cgroup/cgroup.controllers"] = &fstest.MapFile{Data: []byte("cpuset cpu io pids\n")}
		}, "the cgroup controllers memory, pids, cpu", "offers no memory"},
		{"no nf_tables", func(f fixture) { setConfig(f, "CONFIG_NF_TABLES", "") },
			"nf_tables", "built without CONFIG_NF_TABLES"},
		{"no netdev family", func(f fixture) { setConfig(f, "CONFIG_NF_TABLES_NETDEV", "") },
			"nf_tables' netdev family", "built without CONFIG_NF_TABLES_NETDEV"},
		{"no inet family", func(f fixture) { setConfig(f, "CONFIG_NF_TABLES_INET", "") },
			"nf_tables' inet family", "built without CONFIG_NF_TABLES_INET"},
		{"a conntrack module that is not installed", func(f fixture) {
			f.root["lib/modules/"+release+"/modules.dep"] = &fstest.MapFile{Data: []byte(strings.Replace(fitModulesDep, "nft_ct.ko.xz", "nft_ct_gone.ko.xz", 1))}
		}, "connection tracking", "CONFIG_NFT_CT=m, and the module nft_ct is neither loaded nor installed"},
		{"no masquerade", func(f fixture) { setConfig(f, "CONFIG_NFT_MASQ", "") },
			"NAT", "built without CONFIG_NFT_MASQ"},
		{"no /dev/kvm on a VT-x CPU", func(f fixture) { delete(f.root, "dev/kvm") },
			"/dev/kvm (KVM with VT-x or AMD-V)", "load kvm_intel"},
		{"no /dev/kvm on an AMD-V CPU", func(f fixture) {
			delete(f.root, "dev/kvm")
			f.root["proc/cpuinfo"] = &fstest.MapFile{Data: []byte("flags\t\t: fpu svm sse\n")}
		}, "/dev/kvm (KVM with VT-x or AMD-V)", "load kvm_amd"},
		{"no /dev/kvm on a CPU without virtualization", func(f fixture) {
			delete(f.root, "dev/kvm")
			f.root["proc/cpuinfo"] = &fstest.MapFile{Data: []byte("flags\t\t: fpu sse\n")}
		}, "/dev/kvm (KVM with VT-x or AMD-V)", "turn virtualization on in the firmware"},
		{"a /dev/kvm that is a plain file", func(f fixture) { f.root["dev/kvm"] = &fstest.MapFile{} },
			"/dev/kvm (KVM with VT-x or AMD-V)", "not a character device"},
		{"no tun", func(f fixture) { setConfig(f, "CONFIG_TUN", "") },
			"tun", "built without CONFIG_TUN"},
		{"no WireGuard", func(f fixture) { setConfig(f, "CONFIG_WIREGUARD", "") },
			"WireGuard", "built without CONFIG_WIREGUARD"},
		{"a state directory on XFS", func(f fixture) { f.kernel.fs.Type = "xfs" },
			"mvmd's state directory /var/lib/mvmd on a file system with fs-verity", "is on XFS"},
		{"a state directory on tmpfs", func(f fixture) { f.kernel.fs.Type = "tmpfs" },
			"mvmd's state directory /var/lib/mvmd on a file system with fs-verity", "is on tmpfs"},
		{"ext4 without verity, read at the nearest directory", func(f fixture) {
			f.kernel.fs.Dir, f.kernel.verity = "/var/lib", false
		}, "mvmd's state directory /var/lib/mvmd on a file system with fs-verity", "(read at /var/lib, the nearest directory that exists) is on ext2, ext3 or ext4 without the verity feature: on ext4, turn it on with tune2fs -O verity"},
		{"f2fs without verity", func(f fixture) { f.kernel.fs.Type, f.kernel.verity = "f2fs", false },
			"mvmd's state directory /var/lib/mvmd on a file system with fs-verity", "mkfs.f2fs -O verity"},
		{"btrfs without fs-verity", func(f fixture) { f.kernel.fs.Type, f.kernel.verity = "btrfs", false },
			"mvmd's state directory /var/lib/mvmd on a file system with fs-verity", "CONFIG_FS_VERITY"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := fit()
			require.Empty(t, unmet(f.check()), "the fit host meets every condition before the change")

			tt.change(f)
			got := unmet(f.check())
			require.Len(t, got, 1, "only the condition the change takes away is missing: %v", got)
			require.Contains(t, got, tt.condition)
			assert.Contains(t, got[tt.condition], tt.missing)
		})
	}
}

func TestCheck_ReadsTheConfigurationTheKernelCarries(t *testing.T) {
	f := fit()
	delete(f.root, "boot/config-"+release)
	got := unmet(f.check())
	assert.Len(t, got, 7, "nf_tables and its families, conntrack, NAT, tun and WireGuard have no configuration to read")
	assert.Contains(t, got["WireGuard"], "cannot read the kernel's configuration from /proc/config.gz, /boot/config-"+release)

	var gz bytes.Buffer
	w := gzip.NewWriter(&gz)
	_, err := w.Write([]byte(fitConfig))
	require.NoError(t, err)
	require.NoError(t, w.Close())
	f.root["proc/config.gz"] = &fstest.MapFile{Data: gz.Bytes()}
	assert.Empty(t, unmet(f.check()), "/proc/config.gz stands in for the distribution's file")
}

func TestCheck_TakesALoadedModuleThatIsNotInstalled(t *testing.T) {
	f := fit()
	f.root["lib/modules/"+release+"/modules.dep"] = &fstest.MapFile{Data: []byte(strings.Replace(fitModulesDep, "wireguard.ko.xz", "gone.ko.xz", 1))}
	require.Contains(t, unmet(f.check()), "WireGuard", "the module is missing from modules.dep")

	f.root["proc/modules"] = &fstest.MapFile{Data: []byte("wireguard 118784 0 - Live 0x0000000000000000\n")}
	assert.Empty(t, unmet(f.check()))
}

func TestCheck_TriesNoFSVerityOffTheFileSystemsThatHaveIt(t *testing.T) {
	f := fit()
	f.kernel.fs.Type = "xfs"
	require.Contains(t, unmet(f.check()), "mvmd's state directory /var/lib/mvmd on a file system with fs-verity")
	assert.Empty(t, f.kernel.verityDirs, "no file is made on XFS")

	f.kernel.fs.Type = "ext4"
	f.check()
	assert.Equal(t, []string{stateDir}, f.kernel.verityDirs)
}
