// Package hostcheck checks a host against the conditions its kernel and mvmd's state directory
// meet for naru to run on it (naru ADR 0143 item 1), and names each one that is unmet with what
// meets it.
package hostcheck

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"slices"
	"strconv"
	"strings"
)

// Result is one condition and, when the host does not meet it, what is missing and what meets it.
type Result struct {
	Condition string
	// Missing is empty when the host meets the condition.
	Missing string
}

// Met reports whether the host meets the condition.
func (r Result) Met() bool { return r.Missing == "" }

// The release, Landlock ABI and cgroup controllers ADR 0143 item 1 names.
const (
	minMajor, minMinor = 6, 12
	minLandlockABI     = 6
)

var cgroupControllers = []string{"memory", "pids", "cpu"}

// symbol is a kernel configuration option and, for a tristate one, the module it builds.
type symbol struct{ option, module string }

// Check reads the host whose file tree is root (os.DirFS("/") for the running one) and whose
// kernel is k, and returns every condition in ADR 0143's order, met or not. stateDir is mvmd's
// state directory; Check makes and removes one file in it, or in its nearest ancestor that exists,
// to learn whether its file system takes fs-verity.
func Check(root fs.FS, k Kernel, stateDir string) []Result {
	h := newHost(root, k)
	return []Result{
		h.release(),
		h.landlock(),
		h.cgroupV2(),
		h.controllers(),
		h.feature("nf_tables", symbol{"CONFIG_NF_TABLES", "nf_tables"}),
		h.feature("nf_tables' netdev family", symbol{"CONFIG_NF_TABLES_NETDEV", ""}),
		h.feature("nf_tables' inet family", symbol{"CONFIG_NF_TABLES_INET", ""}),
		h.feature("connection tracking", symbol{"CONFIG_NF_CONNTRACK", "nf_conntrack"}, symbol{"CONFIG_NFT_CT", "nft_ct"}),
		h.feature("NAT", symbol{"CONFIG_NF_NAT", "nf_nat"}, symbol{"CONFIG_NFT_NAT", "nft_nat"}, symbol{"CONFIG_NFT_MASQ", "nft_masq"}),
		h.kvm(),
		h.feature("tun", symbol{"CONFIG_TUN", "tun"}),
		h.feature("WireGuard", symbol{"CONFIG_WIREGUARD", "wireguard"}),
		h.stateDir(stateDir),
	}
}

// host is what Check has read of the host so far.
type host struct {
	root      fs.FS
	kernel    Kernel
	osRelease string
	// config is the kernel's configuration, CONFIG_X to its value; configErr is why it could not
	// be read.
	config    map[string]string
	configErr error
	// modules is every module loaded or installed for the running kernel, with _ for -.
	modules map[string]bool
}

func newHost(root fs.FS, k Kernel) *host {
	h := &host{root: root, kernel: k, modules: map[string]bool{}}
	if b, err := fs.ReadFile(root, "proc/sys/kernel/osrelease"); err == nil {
		h.osRelease = strings.TrimSpace(string(b))
	}
	h.config, h.configErr = h.readConfig()
	h.readModules()
	return h
}

func (h *host) release() Result {
	c := fmt.Sprintf("Linux %d.%d or later", minMajor, minMinor)
	if h.osRelease == "" {
		return Result{c, "cannot read /proc/sys/kernel/osrelease"}
	}
	major, minor, ok := parseRelease(h.osRelease)
	if !ok {
		return Result{c, fmt.Sprintf("the kernel release %q does not start with <major>.<minor>", h.osRelease)}
	}
	if major < minMajor || major == minMajor && minor < minMinor {
		return Result{c, fmt.Sprintf("the kernel is %s: boot a %d.%d or later kernel, such as the default kernel of a distribution naru supports", h.osRelease, minMajor, minMinor)}
	}
	return Result{Condition: c}
}

func parseRelease(r string) (major, minor int, ok bool) {
	ma, rest, found := strings.Cut(r, ".")
	if !found {
		return 0, 0, false
	}
	end := strings.IndexFunc(rest, func(c rune) bool { return c < '0' || c > '9' })
	if end == -1 {
		end = len(rest)
	}
	major, err1 := strconv.Atoi(ma)
	minor, err2 := strconv.Atoi(rest[:end])
	return major, minor, err1 == nil && err2 == nil
}

func (h *host) landlock() Result {
	c := fmt.Sprintf("Landlock ABI %d or later, with landlock in the active LSM list", minLandlockABI)
	var missing []string
	lsms, lsmErr := fs.ReadFile(h.root, "sys/kernel/security/lsm")
	list := strings.TrimSpace(string(lsms))
	listed := lsmErr == nil && slices.Contains(strings.Split(list, ","), "landlock")
	if lsmErr == nil && !listed {
		missing = append(missing, fmt.Sprintf("the active LSM list is %q: add landlock to the lsm= boot parameter, lsm=%s,landlock", list, list))
	}
	abi, err := h.kernel.LandlockABI()
	switch {
	case err != nil:
		missing = append(missing, "cannot read the Landlock ABI: "+err.Error())
	case abi == 0 && lsmErr == nil && !listed:
		// The LSM list already says what turns it on.
	case abi == 0:
		missing = append(missing, "the kernel offers no Landlock: boot with landlock in the lsm= boot parameter, on a kernel built with CONFIG_SECURITY_LANDLOCK")
	case abi < minLandlockABI:
		missing = append(missing, fmt.Sprintf("the kernel reports Landlock ABI %d: Linux %d.%d or later has ABI %d", abi, minMajor, minMinor, minLandlockABI))
	}
	return Result{c, strings.Join(missing, "; ")}
}

func (h *host) cgroupV2() Result {
	const c = "cgroup v2 as the unified hierarchy at /sys/fs/cgroup"
	info, err := fs.ReadFile(h.root, "proc/self/mountinfo")
	if err != nil {
		return Result{c, "cannot read /proc/self/mountinfo: " + err.Error()}
	}
	fsType := ""
	sc := bufio.NewScanner(bytes.NewReader(info))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		sep := slices.Index(f, "-")
		if sep < 5 || sep+1 >= len(f) || f[4] != "/sys/fs/cgroup" {
			continue
		}
		fsType = f[sep+1] // a later mount on the same point hides an earlier one
	}
	switch fsType {
	case "cgroup2":
		return Result{Condition: c}
	case "":
		return Result{c, "nothing is mounted at /sys/fs/cgroup: mount cgroup2 there, as systemd does"}
	default:
		return Result{c, fmt.Sprintf("/sys/fs/cgroup is %s, the cgroup v1 or hybrid layout: boot with systemd.unified_cgroup_hierarchy=1", fsType)}
	}
}

func (h *host) controllers() Result {
	c := "the cgroup controllers " + strings.Join(cgroupControllers, ", ")
	b, err := fs.ReadFile(h.root, "sys/fs/cgroup/cgroup.controllers")
	if errors.Is(err, fs.ErrNotExist) {
		return Result{c, "there is no /sys/fs/cgroup/cgroup.controllers, which cgroup v2 has"}
	}
	if err != nil {
		return Result{c, "cannot read /sys/fs/cgroup/cgroup.controllers: " + err.Error()}
	}
	have := strings.Fields(string(b))
	var missing []string
	for _, ctl := range cgroupControllers {
		if !slices.Contains(have, ctl) {
			missing = append(missing, ctl)
		}
	}
	if len(missing) > 0 {
		return Result{c, fmt.Sprintf("the root cgroup offers no %s: boot without cgroup_disable= for it, on a kernel built with it (some kernels need cgroup_enable=)", strings.Join(missing, ", "))}
	}
	return Result{Condition: c}
}

// feature checks options of the kernel's configuration: each built in, or a module that is
// loaded or installed for the running kernel.
func (h *host) feature(c string, needs ...symbol) Result {
	if h.configErr != nil {
		return Result{c, h.configErr.Error()}
	}
	var missing []string
	for _, s := range needs {
		switch v := h.config[s.option]; {
		case v == "y":
		case v == "m" && h.modules[s.module]:
		case v == "m":
			missing = append(missing, fmt.Sprintf("%s=m, and the module %s is neither loaded nor installed under /lib/modules/%s: install the kernel's modules", s.option, s.module, h.osRelease))
		default:
			missing = append(missing, fmt.Sprintf("the kernel is built without %s: boot a kernel built with it, such as the default kernel of a distribution naru supports", s.option))
		}
	}
	return Result{c, strings.Join(missing, "; ")}
}

// readConfig reads the running kernel's configuration from where the kernel or the distribution
// puts it.
func (h *host) readConfig() (map[string]string, error) {
	paths := []string{"proc/config.gz"}
	if h.osRelease != "" {
		paths = append(paths, "boot/config-"+h.osRelease, "lib/modules/"+h.osRelease+"/config")
	}
	for _, p := range paths {
		b, err := fs.ReadFile(h.root, p)
		if err != nil {
			continue
		}
		if strings.HasSuffix(p, ".gz") {
			if b, err = gunzip(b); err != nil {
				continue
			}
		}
		config := map[string]string{}
		for line := range strings.Lines(string(b)) {
			if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok && strings.HasPrefix(k, "CONFIG_") {
				config[k] = v
			}
		}
		return config, nil
	}
	return nil, fmt.Errorf("cannot read the kernel's configuration from /%s: load the configs module or install the kernel's config file", strings.Join(paths, ", /"))
}

func gunzip(b []byte) ([]byte, error) {
	r, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	return io.ReadAll(r)
}

// readModules notes the loaded modules and those installed for the running kernel; a file that
// cannot be read adds none.
func (h *host) readModules() {
	add := func(name string) { h.modules[strings.ReplaceAll(name, "-", "_")] = true }
	if b, err := fs.ReadFile(h.root, "proc/modules"); err == nil {
		for line := range strings.Lines(string(b)) {
			if f := strings.Fields(line); len(f) > 0 {
				add(f[0])
			}
		}
	}
	if h.osRelease == "" {
		return
	}
	for _, list := range []string{"modules.dep", "modules.builtin"} {
		b, err := fs.ReadFile(h.root, "lib/modules/"+h.osRelease+"/"+list)
		if err != nil {
			continue
		}
		for line := range strings.Lines(string(b)) {
			path, _, _ := strings.Cut(strings.TrimSpace(line), ":")
			base := path[strings.LastIndex(path, "/")+1:]
			if name, _, ok := strings.Cut(base, ".ko"); ok {
				add(name)
			}
		}
	}
}

func (h *host) kvm() Result {
	const c = "/dev/kvm (KVM with VT-x or AMD-V)"
	info, err := fs.Stat(h.root, "dev/kvm")
	if err == nil && info.Mode()&fs.ModeCharDevice != 0 {
		return Result{Condition: c}
	}
	if err == nil {
		return Result{c, "/dev/kvm is not a character device"}
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return Result{c, "cannot read /dev/kvm: " + err.Error()}
	}
	switch h.cpuVirtualization() {
	case "vmx":
		return Result{c, "there is no /dev/kvm, and the CPU offers VT-x (vmx): load kvm_intel, on a kernel built with CONFIG_KVM_INTEL"}
	case "svm":
		return Result{c, "there is no /dev/kvm, and the CPU offers AMD-V (svm): load kvm_amd, on a kernel built with CONFIG_KVM_AMD"}
	default:
		return Result{c, "there is no /dev/kvm, and the CPU offers neither VT-x (vmx) nor AMD-V (svm) to this kernel: turn virtualization on in the firmware, or nested virtualization where the host is itself a virtual machine"}
	}
}

// cpuVirtualization is vmx or svm when /proc/cpuinfo lists that flag, and empty otherwise.
func (h *host) cpuVirtualization() string {
	b, err := fs.ReadFile(h.root, "proc/cpuinfo")
	if err != nil {
		return ""
	}
	for line := range strings.Lines(string(b)) {
		name, flags, ok := strings.Cut(line, ":")
		if !ok || strings.TrimSpace(name) != "flags" {
			continue
		}
		f := strings.Fields(flags)
		for _, v := range []string{"vmx", "svm"} {
			if slices.Contains(f, v) {
				return v
			}
		}
	}
	return ""
}

func (h *host) stateDir(dir string) Result {
	c := fmt.Sprintf("mvmd's state directory %s on a file system with fs-verity", dir)
	f, err := h.kernel.FileSystem(dir)
	if err != nil {
		return Result{c, "cannot read its file system: " + err.Error()}
	}
	where := dir
	if f.Dir != dir {
		where = fmt.Sprintf("%s (read at %s, the nearest directory that exists)", dir, f.Dir)
	}
	elsewhere := "put the state directory on ext4 with the verity feature, f2fs with it, or btrfs"
	switch f.Type {
	case "ext4", "f2fs", "btrfs":
	case "xfs":
		return Result{c, fmt.Sprintf("%s is on XFS, which has no fs-verity: %s", where, elsewhere)}
	default:
		return Result{c, fmt.Sprintf("%s is on %s, which is none of ext4, f2fs and btrfs: %s", where, f.Type, elsewhere)}
	}
	ok, err := h.kernel.VerityEnables(f.Dir)
	switch {
	case err != nil:
		return Result{c, fmt.Sprintf("cannot tell whether %s takes fs-verity: %v", where, err)}
	case ok:
		return Result{Condition: c}
	case f.Type == "ext4":
		return Result{c, fmt.Sprintf("%s is on ext2, ext3 or ext4 without the verity feature: on ext4, turn it on with tune2fs -O verity on the unmounted device, on a kernel built with CONFIG_FS_VERITY", where)}
	case f.Type == "f2fs":
		return Result{c, fmt.Sprintf("%s is on f2fs without the verity feature: make the file system with mkfs.f2fs -O verity, on a kernel built with CONFIG_FS_VERITY", where)}
	default:
		return Result{c, fmt.Sprintf("%s is on btrfs and takes no fs-verity: boot a kernel built with CONFIG_FS_VERITY", where)}
	}
}
