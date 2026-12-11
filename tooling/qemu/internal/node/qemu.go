package node

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/garamsh/mvmd/lib/wire"
	"github.com/garamsh/mvmd/tooling/qemu/internal/fixture"
	"github.com/garamsh/mvmd/tooling/qemu/internal/judge"
)

// The OVMF firmware of the Debian ovmf package: the code is read-only and shared, the variable
// store is copied per Node.
const (
	OVMFCode = "/usr/share/OVMF/OVMF_CODE_4M.fd"
	OVMFVars = "/usr/share/OVMF/OVMF_VARS_4M.fd"
)

// Spec says what a Node boots.
type Spec struct {
	// Config is the Node's configuration. Its Name names the QEMU process, which
	// is prefixed "naru15-" so a stray one can be found.
	Config Config
	// Disk is the image's naru.img, which the Node boots under OVMF: no -kernel, -initrd or
	// -append, and the kernel's built-in command line is the only one.
	Disk string
	// WritableDisk lets the Node write to Disk, which is then the Node's own copy and not the
	// image's: the boot disk is read-only otherwise. The test of A/B boot writes the ESP.
	WritableDisk bool
	// Dir receives the disks and the console log.
	Dir string
	// Mcast is the multicast address and port, "230.78.0.1:5000", of the network the
	// Nodes of a cluster share. QEMU's socket backend carries it over the loopback, with no privilege.
	Mcast string
	// Seed, when not empty, is the installation seed (naructl host install-seed) that the Node boots
	// with as its NoCloud drive, attached as it is: a Node that joins an orch has no user-data of its
	// own and no network-config (naru ADR 0058, 0059). NaruYAML and NetworkConfig are then not used.
	Seed string
	// BlankData gives the Node a blank data disk, with no file system and no inputs, that init
	// makes the Node's own when it joins (naru ADR 0058). The Config's Inputs are then not used.
	BlankData bool
	// NaruYAML replaces the user-data the Config renders, when not empty.
	NaruYAML []byte
	// NetworkConfig replaces the network-config the Config renders, when not empty.
	NetworkConfig []byte
	// RTCBase, when not empty, is QEMU's -rtc base, the date the Node's real-time clock starts at
	// ("2021-03-04T05:06:07"), so that the Node boots with a wrong clock. The Node has no kvmclock
	// (-cpu host,-kvmclock), which would otherwise give it the host's time.
	RTCBase string
	// ExtraDiskFirst attaches the extra disk before the data disk, so that the kernel names them in
	// the other order.
	ExtraDiskFirst bool
	// SerialSocket attaches the serial port as a server socket, SerialSocketPath(Dir), that
	// nothing reads, as Proxmox does for `serial0: socket`. Console is then empty.
	SerialSocket bool
	// NoSeed leaves the NoCloud drive unattached: a host whose seed was detached.
	NoSeed bool
	// Capture records every frame of the shared network the Node sends and receives, as a pcap file at
	// CapturePath(Dir): the tests read what crossed the link between two hosts.
	Capture bool
}

// Node is one running QEMU machine.
type Node struct {
	// Name is the Node's name, such as "node-1".
	Name string
	// argv builds the QEMU command line for a console file; Reboot starts the same machine again
	// from it.
	argv  func(console string) []string
	dir   string
	extra string
	// cidata is the file the NoCloud drive is at the next boot: the seed the Node started from, until
	// ReplaceUserData gives it a volume of its own.
	cidata string
	// extraFirst attaches the extra disk before the data disk at the next boot.
	extraFirst bool
	// noSeed leaves the NoCloud drive out at the next boot.
	noSeed  bool
	boots   int
	console string
	cmd     *exec.Cmd
	done    chan struct{}
	waitErr error
	once    sync.Once
}

// Start builds the Node's disks and boots it with its serial console written
// to Dir/console.log. The caller must Stop it.
func Start(spec Spec) (*Node, error) {
	if err := os.MkdirAll(spec.Dir, 0o755); err != nil {
		return nil, err
	}
	cidata, err := nocloudDrive(spec)
	if err != nil {
		return nil, err
	}
	dataDisk, err := dataDiskOf(spec)
	if err != nil {
		return nil, err
	}
	name := "naru15-" + spec.Config.Name
	n := &Node{Name: spec.Config.Name, dir: spec.Dir, cidata: cidata}
	if size := spec.Config.ExtraDisk; size > 0 {
		n.extra = filepath.Join(spec.Dir, "extra.img")
		if err := os.WriteFile(n.extra, nil, 0o644); err != nil {
			return nil, err
		}
		if err := os.Truncate(n.extra, size); err != nil {
			return nil, err
		}
	}
	if _, err := qemuArgs(spec, name, cidata, dataDisk, ""); err != nil {
		return nil, err
	}
	n.extraFirst = spec.ExtraDiskFirst
	n.argv = func(console string) []string {
		s := spec
		s.ExtraDiskFirst = n.extraFirst
		s.NoSeed = n.noSeed
		args, _ := qemuArgs(s, name, n.cidata, dataDisk, console)
		return args
	}
	if err := n.launch(); err != nil {
		return nil, err
	}
	return n, nil
}

// nocloudDrive is the file the Node's NoCloud drive is: the seed as it is, or the 4 MiB volume of the
// user-data and network-config the Spec names or the Config renders.
func nocloudDrive(spec Spec) (string, error) {
	if spec.Seed != "" {
		if _, err := os.Stat(spec.Seed); err != nil {
			return "", fmt.Errorf("the installation seed: %w", err)
		}
		return spec.Seed, nil
	}
	naruYAML := spec.NaruYAML
	if len(naruYAML) == 0 {
		var err error
		if naruYAML, err = spec.Config.NaruYAML(); err != nil {
			return "", err
		}
	}
	networkConfig := spec.NetworkConfig
	if len(networkConfig) == 0 {
		networkConfig = spec.Config.NetworkConfig()
	}
	cidata := filepath.Join(spec.Dir, "cidata.img")
	if err := BuildCidata(cidata, "naru15-"+spec.Config.Name, naruYAML, networkConfig); err != nil {
		return "", err
	}
	return cidata, nil
}

// dataDiskOf is the Node's data disk: a blank sparse disk of the data disk's size, or the file system
// with the Config's inputs.
func dataDiskOf(spec Spec) (string, error) {
	if !spec.BlankData {
		return BuildDataDiskWith(spec.Dir, spec.Config.Inputs.Dir, spec.Config.Inputs.Extension.StoreDir)
	}
	data := filepath.Join(spec.Dir, "data.img")
	if err := os.WriteFile(data, nil, 0o644); err != nil {
		return "", err
	}
	return data, os.Truncate(data, dataDiskBytes)
}

// launch starts the QEMU process of the Node's next boot, with the serial console written to a file
// of its own: console.log for the first boot, console-2.log for the second.
func (n *Node) launch() error {
	n.boots++
	n.console = filepath.Join(n.dir, "console.log")
	if n.boots > 1 {
		n.console = filepath.Join(n.dir, fmt.Sprintf("console-%d.log", n.boots))
	}
	n.done = make(chan struct{})
	n.once = sync.Once{}
	n.waitErr = nil
	cmd := exec.Command("qemu-system-x86_64", n.argv(n.console)...)
	// QEMU dies with the process that started it, however that process ends.
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	if out, err := os.Create(filepath.Join(n.dir, "qemu.log")); err == nil {
		cmd.Stdout, cmd.Stderr = out, out
	}
	if err := startOnLockedThread(cmd); err != nil {
		return fmt.Errorf("start qemu: %w", err)
	}
	n.cmd = cmd
	done := n.done
	go func() {
		n.waitErr = cmd.Wait()
		close(done)
	}()
	return nil
}

// launcher is a goroutine locked to one thread for the life of the process, which starts every
// QEMU. Pdeathsig fires when the thread that forked the child exits, and Go ends a thread when a
// goroutine locked to it exits, so a child started from any other goroutine could be killed early.
var launcher = sync.OnceValue(func() chan<- func() {
	jobs := make(chan func())
	go func() {
		runtime.LockOSThread()
		for job := range jobs {
			job()
		}
	}()
	return jobs
})

// startOnLockedThread starts cmd from the launcher's thread.
func startOnLockedThread(cmd *exec.Cmd) error {
	res := make(chan error, 1)
	launcher() <- func() { res <- cmd.Start() }
	return <-res
}

// ExtraDisk is the path of the Node's extra disk, which is empty when it has none.
func (n *Node) ExtraDisk() string { return n.extra }

// SwapDisks makes the Node's next boot attach its extra disk and data disk in the other order.
func (n *Node) SwapDisks() { n.extraFirst = !n.extraFirst }

// DetachSeed makes the Node's next boot, and every one after it, start without its NoCloud drive,
// as an operator detaches the seed CD-ROM of an admitted host.
func (n *Node) DetachSeed() { n.noSeed = true }

// Reboot kills the Node's QEMU process, as a power cut does, and starts it again on the same boot
// disk, data disk, NoCloud drive and firmware variables. Its Console is then the new boot's. It must
// not be called while a WaitFor is in progress.
func (n *Node) Reboot() error {
	n.Stop()
	return n.launch()
}

// RebootGracefully presses the Node's ACPI power button (the monitor's system_powerdown), which init
// takes as a request to power off: it stops the services, syncs and unmounts the data disk, and powers
// the machine down, which ends the QEMU process. It then starts the Node again as Reboot does, so a write the Node completed before
// the call is on its disks. It gives up, with the Node stopped, when the Node has not shut down
// within timeout. It must not be called while a WaitFor is in progress.
func (n *Node) RebootGracefully(timeout time.Duration) error {
	conn, err := net.DialTimeout("unix", MonitorSocketPath(n.dir), 5*time.Second)
	if err != nil {
		return fmt.Errorf("connect to the QEMU monitor: %w", err)
	}
	_, err = conn.Write([]byte("system_powerdown\n"))
	// The monitor acts on the command when it reads it; closing the connection first loses nothing,
	// but give it a moment so that a refused command is not cut off.
	time.Sleep(500 * time.Millisecond)
	_ = conn.Close()
	if err != nil {
		n.Stop()
		return fmt.Errorf("press the power button: %w", err)
	}
	select {
	case <-n.done:
	case <-time.After(timeout):
		n.Stop()
		return errors.New("the Node did not shut down after the power button")
	}
	n.Stop()
	return n.launch()
}

// SetLink takes the link of the Node's NIC on the shared network down or up (the monitor's set_link),
// as a pulled cable does: the Node keeps running and its second NIC, which the test host reaches it
// by, keeps its link.
func (n *Node) SetLink(up bool) error {
	state := "off"
	if up {
		state = "on"
	}
	conn, err := net.DialTimeout("unix", MonitorSocketPath(n.dir), 5*time.Second)
	if err != nil {
		return fmt.Errorf("connect to the QEMU monitor: %w", err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.Write([]byte("set_link net0 " + state + "\n")); err != nil {
		return fmt.Errorf("set the link %s: %w", state, err)
	}
	// The monitor acts on the command when it reads it; give it a moment before the close.
	time.Sleep(500 * time.Millisecond)
	return nil
}

// ReplaceUserData writes a new NoCloud drive with the user-data and network-config, which the Node's
// next boot reads: an operator who edits spec in the hypervisor's console and restarts the machine.
// The instance ID is the same, so the data disk is kept. A Node that started from an installation seed
// boots from the new drive too, not from the seed.
func (n *Node) ReplaceUserData(userData, networkConfig []byte) error {
	file := filepath.Join(n.dir, "cidata.img")
	if err := BuildCidata(file, "naru15-"+n.Name, userData, networkConfig); err != nil {
		return err
	}
	n.cidata = file
	return nil
}

// ResetData stops the Node, replaces its data disk with a new one that carries only the inputs tree
// and the extension store of inputs, and boots it again: a control host that lost its disk, whose signer and orch state
// are gone. The boot disk, the NoCloud drive and the variable store are kept.
func (n *Node) ResetData(inputs fixture.Inputs) error {
	n.Stop()
	if _, err := BuildDataDiskWith(n.dir, inputs.Dir, inputs.Extension.StoreDir); err != nil {
		return err
	}
	return n.launch()
}

// qemuArgs is the QEMU command line of a Node, laid out as Proxmox lays out a guest: a q35
// machine under OVMF, the boot and data disks on a virtio-scsi controller, the NoCloud drive as a
// CD-ROM on the AHCI bus, one virtio NIC, and the serial console written to console.
func qemuArgs(spec Spec, name, cidata, dataDisk, console string) ([]string, error) {
	if _, err := os.Stat(spec.Disk); err != nil {
		return nil, fmt.Errorf("the boot disk is missing; make disk builds it: %w", err)
	}
	vars := filepath.Join(spec.Dir, "OVMF_VARS.fd")
	// The variable store is copied once: a Node that boots again keeps its own.
	if _, err := os.Stat(vars); err != nil {
		if err := copyInto(OVMFVars, vars); err != nil {
			return nil, fmt.Errorf("copy the OVMF variable store: %w", err)
		}
	}
	if _, err := os.Stat(OVMFCode); err != nil {
		return nil, err
	}
	// A guest with kvmclock takes its wall clock from the host, whatever the RTC says, so a Node whose
	// RTC is set to start in the past does without it.
	cpu := "host"
	if spec.RTCBase != "" {
		cpu = "host,-kvmclock"
	}
	args := []string{
		"-name", name + ",process=" + name,
		"-enable-kvm", "-cpu", cpu, "-smp", strconv.Itoa(cpus(spec.Config)), "-m", strconv.Itoa(memoryMiB(spec.Config)),
		"-machine", "q35",
		"-drive", "if=pflash,format=raw,unit=0,readonly=on,file=" + OVMFCode,
		"-drive", "if=pflash,format=raw,unit=1,file=" + vars,
		"-device", "virtio-scsi-pci,id=scsihw0",
		"-drive", "if=none,id=boot,format=raw," + bootDiskAccess(spec) + "file=" + spec.Disk,
		"-device", "scsi-hd,bus=scsihw0.0,drive=boot,bootindex=0",
	}
	args = append(args, dataAndExtraDisks(spec, dataDisk)...)
	if !spec.NoSeed {
		args = append(args,
			"-drive", "if=none,id=cidata,format=raw,media=cdrom,readonly=on,file="+cidata,
			"-device", "ide-cd,bus=ide.1,drive=cidata",
		)
	}
	args = append(args,
		"-netdev", "socket,id=net0,mcast="+spec.Mcast+",localaddr=127.0.0.1",
		"-device", "virtio-net-pci,netdev=net0,mac="+spec.Config.MAC(),
	)
	// A Node the test host reaches has a second NIC on QEMU's user-mode network, whose forwards from
	// 127.0.0.1 are how the test host reaches the Node's APIs without privilege. The network has no
	// route off the host and the Nodes' network is untouched.
	if spec.Config.HostNIC {
		var netdev strings.Builder
		netdev.WriteString("user,id=net1")
		if !spec.Config.HostReach {
			netdev.WriteString(",restrict=on")
		}
		if spec.Config.APIHostPort != 0 {
			netdev.WriteString(fmt.Sprintf(",hostfwd=tcp:127.0.0.1:%d-%s:%s", spec.Config.APIHostPort, HostNICAddress, wire.NodeAPIPort))
		}
		if spec.Config.HostAPIHostPort != 0 {
			netdev.WriteString(fmt.Sprintf(",hostfwd=tcp:127.0.0.1:%d-%s:%s", spec.Config.HostAPIHostPort, HostNICAddress, wire.HostAPIPort))
		}
		if spec.Config.RouteHostPort != 0 {
			netdev.WriteString(fmt.Sprintf(",hostfwd=tcp:127.0.0.1:%d-%s:%s", spec.Config.RouteHostPort, HostNICAddress, RoutePort))
		}
		for _, f := range spec.Config.ExtraForwards {
			netdev.WriteString(fmt.Sprintf(",hostfwd=tcp:127.0.0.1:%d-%s:%s", f.HostPort, HostNICAddress, f.GuestPort))
		}
		args = append(args,
			"-netdev", netdev.String(),
			"-device", "virtio-net-pci,netdev=net1,mac="+spec.Config.HostMAC(),
		)
	}
	if spec.Capture {
		args = append(args, "-object", "filter-dump,id=cap0,netdev=net0,file="+CapturePath(spec.Dir))
	}
	if spec.RTCBase != "" {
		args = append(args, "-rtc", "base="+spec.RTCBase+",clock=vm")
	}
	args = append(args, serialArgs(spec, console)...)
	return append(args, "-display", "none", "-monitor", "unix:"+MonitorSocketPath(spec.Dir)+",server=on,wait=off", "-no-reboot"), nil
}

// serialArgs is QEMU's serial port: written to the file console, or a server socket nobody reads.
func serialArgs(spec Spec, console string) []string {
	if spec.SerialSocket {
		return []string{"-chardev", "socket,id=serial0,path=" + SerialSocketPath(spec.Dir) + ",server=on,wait=off", "-serial", "chardev:serial0"}
	}
	return []string{"-serial", "file:" + console}
}

// CapturePath is the capture of a Node's shared network in dir, when its Spec has Capture.
func CapturePath(dir string) string { return filepath.Join(dir, "net0.pcap") }

// SerialSocketPath is the socket of a Node's serial port, when its Spec has SerialSocket. It is in
// the temporary directory and named for dir, not inside dir: dir carries the test's name, and a unix
// socket path may have no more than 107 bytes, which a long test name and TMPDIR pass, and QEMU then
// never starts.
func SerialSocketPath(dir string) string { return socketPath("serial", dir) }

// MonitorSocketPath is the socket of a Node's QEMU monitor, which RebootGracefully sends system_powerdown to. It is
// named as SerialSocketPath is, for the same limit.
func MonitorSocketPath(dir string) string { return socketPath("monitor", dir) }

func socketPath(kind, dir string) string {
	sum := sha256.Sum256([]byte(dir))
	return filepath.Join(os.TempDir(), "naru-"+kind+"-"+hex.EncodeToString(sum[:8])+".sock")
}

// dataAndExtraDisks is the drives and devices of the data disk and, when the Node has one, the extra
// disk, in the order the kernel finds them: the extra disk first when the Spec says so. Both are
// virtio-blk disks when the Config says so, which the kernel names vda and vdb in that order
// without the race its SCSI scan has.
func dataAndExtraDisks(spec Spec, dataDisk string) []string {
	device := func(id string) []string {
		serial := ""
		if id == "extra" && spec.Config.ExtraDiskSerial != "" {
			serial = ",serial=" + spec.Config.ExtraDiskSerial
		}
		if spec.Config.VirtioDisks {
			return []string{"-device", "virtio-blk-pci,drive=" + id + serial}
		}
		return []string{"-device", "scsi-hd,bus=scsihw0.0,drive=" + id + serial}
	}
	data := append([]string{"-drive", "if=none,id=data,format=raw,file=" + dataDisk}, device("data")...)
	if spec.Config.ExtraDisk <= 0 {
		return data
	}
	extra := append([]string{"-drive", "if=none,id=extra,format=raw,file=" + filepath.Join(spec.Dir, "extra.img")}, device("extra")...)
	if spec.ExtraDiskFirst {
		return append(extra, data...)
	}
	return append(data, extra...)
}

// cpus is the virtual CPUs of the Node's VM.
func cpus(c Config) int {
	if c.CPUs > 0 {
		return c.CPUs
	}
	return 2
}

// memoryMiB is the memory of the Node's VM.
func memoryMiB(c Config) int {
	if c.MemoryMiB > 0 {
		return c.MemoryMiB
	}
	return 3072
}

// bootDiskAccess is the drive options that make the boot disk read-only, unless the Spec says the
// Node may write it.
func bootDiskAccess(spec Spec) string {
	if spec.WritableDisk {
		return ""
	}
	return "readonly=on,"
}

// Console is what the Node has written to its serial console so far.
func (n *Node) Console() string {
	b, _ := os.ReadFile(n.console)
	return string(b)
}

// QEMULog is what the QEMU process of the Node's latest boot wrote to its stdout and stderr.
func (n *Node) QEMULog() string {
	b, _ := os.ReadFile(filepath.Join(n.dir, "qemu.log"))
	return string(b)
}

// WaitFor returns once the console contains every line-fragment of want in
// order on one line, or an error when the timeout passes or QEMU exits first.
func (n *Node) WaitFor(ctx context.Context, timeout time.Duration, want ...string) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	for {
		if hasLine(n.Console(), want) {
			return nil
		}
		select {
		case <-n.done:
			if hasLine(n.Console(), want) {
				return nil
			}
			return fmt.Errorf("qemu exited (%v) before the console had %q", n.waitErr, want)
		case <-ctx.Done():
			return errors.New("timed out waiting for the console to have " + fmt.Sprintf("%q", want))
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// Pid is the process ID of the Node's QEMU process, the one a power-off is a kill of.
func (n *Node) Pid() int { return n.cmd.Process.Pid }

// ConsolePath is the file the Node's serial console is written to, for the boot now running.
func (n *Node) ConsolePath() string { return n.console }

// CapturePath is where the Node's capture is, when its Spec had Capture.
func (n *Node) CapturePath() string { return CapturePath(n.dir) }

// Done is closed once the Node's QEMU process has exited, whoever ended it.
func (n *Node) Done() <-chan struct{} { return n.done }

// Stop ends the QEMU process and waits for it.
func (n *Node) Stop() {
	n.once.Do(func() {
		_ = n.cmd.Process.Kill()
		<-n.done
		_ = os.Remove(SerialSocketPath(n.dir))
		_ = os.Remove(MonitorSocketPath(n.dir))
	})
}

// hasLine reports whether one line of console contains every fragment in order.
func hasLine(console string, fragments []string) bool { return judge.HasLine(console, fragments) }
