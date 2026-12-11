package distro

import (
	"context"
	"crypto/ed25519"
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

	"golang.org/x/crypto/ssh"
)

// Spec says what a host boots.
type Spec struct {
	// Seed is what cloud-init does at the first boot; its Index places the host on the fleet network.
	Seed Seed
	// Dir receives the host's disks, its seed and its console log.
	Dir string
	// Image is the pinned Debian cloud image (tooling/debian/fetch.sh), the backing file of the
	// host's root disk.
	Image string
	// Inputs is the inputs disk (InputsDisk), which every host of a run attaches read-only.
	Inputs string
	// Mcast is the multicast address and port, "230.78.0.1:5000", of the fleet network. QEMU's
	// socket backend carries it over the loopback, with no privilege.
	Mcast string
	// MemoryMiB and CPUs size the host; 0 is 3072 MiB and 2 CPUs.
	MemoryMiB, CPUs int
	// Capture records every frame of the fleet network the host sends and receives, as a pcap file
	// at CapturePath.
	Capture bool
	// Key is the test host's SSH key, whose public half the Seed authorises.
	Key ed25519.PrivateKey
}

// VM is one running host.
type VM struct {
	// Name is the host's name, its Seed's Hostname.
	Name string
	// Index is its number on the fleet network.
	Index int
	// Shell reaches it as root.
	*Shell

	dir   string
	argv  []string
	boots int

	console string
	cmd     *exec.Cmd
	done    chan struct{}
	waitErr error
	once    sync.Once
}

// Start makes the host's disks and seed and boots it. It returns once QEMU runs; Provision waits for
// cloud-init. The caller must Stop it.
func Start(spec Spec) (*VM, error) {
	if err := os.MkdirAll(spec.Dir, 0o755); err != nil {
		return nil, err
	}
	root, state, seed := filepath.Join(spec.Dir, "root.qcow2"), filepath.Join(spec.Dir, "state.img"), filepath.Join(spec.Dir, "seed.iso")
	if err := Overlay(spec.Image, root); err != nil {
		return nil, err
	}
	if err := StateDisk(state); err != nil {
		return nil, err
	}
	if err := spec.Seed.Write(seed); err != nil {
		return nil, err
	}
	port, err := freePort()
	if err != nil {
		return nil, err
	}
	sshAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	shell, err := NewShell(sshAddr, spec.Key, spec.Seed.HostKey.Public().(ed25519.PublicKey))
	if err != nil {
		return nil, err
	}
	vm := &VM{
		Name: spec.Seed.Hostname, Index: spec.Seed.Index, Shell: shell, dir: spec.Dir,
		argv: qemuArgs(spec, disks{root: root, state: state, seed: seed}, port),
	}
	if err := vm.launch(); err != nil {
		return nil, err
	}
	return vm, nil
}

// disks are the files a host's QEMU attaches beside the inputs disk.
type disks struct{ root, state, seed string }

// qemuArgs is the QEMU command line of a host, but for its serial console: a q35 machine with the
// host's CPU, which a VMM inside it needs, the root, state and inputs disks on virtio, the seed as
// a CD-ROM, the fleet NIC on the multicast network and the harness NIC on QEMU's user-mode network,
// whose one forward is the test host's loopback port sshPort to the host's SSH. The user-mode network
// is restricted: the host reaches nothing through it.
func qemuArgs(spec Spec, d disks, sshPort int) []string {
	name := spec.Seed.Hostname
	mem, cpus := spec.MemoryMiB, spec.CPUs
	if mem == 0 {
		mem = 3072
	}
	if cpus == 0 {
		cpus = 2
	}
	args := []string{
		"-name", name + ",process=mvm-fleet-" + name,
		"-enable-kvm", "-cpu", "host", "-smp", strconv.Itoa(cpus), "-m", strconv.Itoa(mem),
		"-machine", "q35",
		"-drive", "if=none,id=root,format=qcow2,file=" + d.root, "-device", "virtio-blk-pci,drive=root,bootindex=0",
		"-drive", "if=none,id=state,format=raw,file=" + d.state, "-device", "virtio-blk-pci,drive=state",
		"-drive", "if=none,id=inputs,format=raw,readonly=on,file=" + spec.Inputs, "-device", "virtio-blk-pci,drive=inputs",
		"-drive", "if=none,id=seed,format=raw,media=cdrom,readonly=on,file=" + d.seed, "-device", "ide-cd,bus=ide.1,drive=seed",
		"-netdev", "socket,id=net0,mcast=" + spec.Mcast + ",localaddr=127.0.0.1",
		"-device", "virtio-net-pci,netdev=net0,mac=" + fleetMAC(spec.Seed.Index),
		"-netdev", fmt.Sprintf("user,id=net1,restrict=on,net=10.0.2.0/24,hostfwd=tcp:127.0.0.1:%d-%s:22", sshPort, HarnessAddress),
		"-device", "virtio-net-pci,netdev=net1,mac=" + harnessMAC(spec.Seed.Index),
	}
	if spec.Capture {
		args = append(args, "-object", "filter-dump,id=cap0,netdev=net0,file="+CapturePath(spec.Dir))
	}
	return append(args, "-display", "none", "-monitor", "unix:"+monitorPath(spec.Dir)+",server=on,wait=off")
}

// CapturePath is the capture of a host's fleet network in dir, when its Spec has Capture.
func CapturePath(dir string) string { return filepath.Join(dir, "net0.pcap") }

// monitorPath is the socket of a host's QEMU monitor. It is in the temporary directory and named
// for dir, not inside dir: dir carries the test's name, and a unix socket path has at most 107 bytes.
func monitorPath(dir string) string {
	sum := sha256.Sum256([]byte(dir))
	return filepath.Join(os.TempDir(), "mvm-fleet-monitor-"+hex.EncodeToString(sum[:8])+".sock")
}

// launch starts the QEMU process of the host's next boot, with the serial console written to a file
// of its own: console.log for the first boot, console-2.log for the second.
func (v *VM) launch() error {
	v.boots++
	v.console = filepath.Join(v.dir, "console.log")
	if v.boots > 1 {
		v.console = filepath.Join(v.dir, fmt.Sprintf("console-%d.log", v.boots))
	}
	v.done, v.once, v.waitErr = make(chan struct{}), sync.Once{}, nil
	cmd := exec.Command("qemu-system-x86_64", append(append([]string{}, v.argv...), "-serial", "file:"+v.console)...)
	// QEMU dies with the process that started it, however that process ends.
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	if out, err := os.Create(filepath.Join(v.dir, "qemu.log")); err == nil {
		cmd.Stdout, cmd.Stderr = out, out
	}
	if err := startOnLockedThread(cmd); err != nil {
		return fmt.Errorf("start qemu: %w", err)
	}
	v.cmd = cmd
	done := v.done
	go func() {
		v.waitErr = cmd.Wait()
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

func startOnLockedThread(cmd *exec.Cmd) error {
	res := make(chan error, 1)
	launcher() <- func() { res <- cmd.Start() }
	return <-res
}

// Provision waits for the host to answer over SSH and for cloud-init to finish, and fails, with
// cloud-init's report and the tail of its output, when cloud-init did not finish cleanly.
func (v *VM) Provision(ctx context.Context) error {
	ready := make(chan error, 1)
	go func() { ready <- v.Ready(ctx) }()
	select {
	case err := <-ready:
		if err != nil {
			return fmt.Errorf("%s: %w", v.Name, err)
		}
	case <-v.done:
		return fmt.Errorf("%s: qemu exited (%v) before the host answered over SSH", v.Name, v.waitErr)
	}
	// cloud-init exits 2 for a recoverable error, such as a deprecated key, and 1 when a module failed.
	var exit *ssh.ExitError
	if r := v.Run(ctx, "cloud-init status --wait --long", nil); r.Err != nil && !(errors.As(r.Err, &exit) && exit.ExitStatus() == 2) {
		tail := v.Run(ctx, "tail -n 60 /var/log/cloud-init-output.log", nil)
		return fmt.Errorf("%s: cloud-init did not finish cleanly: %w\n%s\n%s", v.Name, r.Err, r.Stdout, tail.Stdout)
	}
	return nil
}

// Console is what the host has written to its serial console in the boot now running.
func (v *VM) Console() string {
	b, _ := os.ReadFile(v.console)
	return string(b)
}

// QEMULog is what the QEMU process of the host's latest boot wrote to its stdout and stderr.
func (v *VM) QEMULog() string {
	b, _ := os.ReadFile(filepath.Join(v.dir, "qemu.log"))
	return string(b)
}

// Journal is the messages of the units on the host's journal since its boot, one a line, as the
// daemons wrote them: their JSON log lines and their printed lines.
func (v *VM) Journal(ctx context.Context, units ...string) string {
	var cmd strings.Builder
	cmd.WriteString("journalctl -b --no-pager -o cat")
	for _, u := range units {
		cmd.WriteString(" -u " + Quote(u))
	}
	return v.Run(ctx, cmd.String(), nil).Stdout
}

// Done is closed once the host's QEMU process has exited, whoever ended it.
func (v *VM) Done() <-chan struct{} { return v.done }

// Pid is the process ID of the host's QEMU process.
func (v *VM) Pid() int { return v.cmd.Process.Pid }

// CapturePath is where the host's capture is, when its Spec had Capture.
func (v *VM) CapturePath() string { return CapturePath(v.dir) }

// Stop ends the QEMU process, as a power cut does, and waits for it.
func (v *VM) Stop() {
	v.once.Do(func() {
		_ = v.cmd.Process.Kill()
		<-v.done
		_ = os.Remove(monitorPath(v.dir))
	})
}

// PowerCycle ends the host's QEMU process, as a power cut does, and boots it again on the same
// disks, then waits until it answers over SSH. Its Console is then the new boot's.
func (v *VM) PowerCycle(ctx context.Context) error {
	v.Stop()
	if err := v.launch(); err != nil {
		return err
	}
	return v.Ready(ctx)
}

// Reboot has systemd reboot the host, which stops its units first, and waits until it answers over
// SSH from a new boot.
func (v *VM) Reboot(ctx context.Context) error {
	before := v.Run(ctx, "cat /proc/sys/kernel/random/boot_id", nil)
	if before.Err != nil {
		return before.Err
	}
	// The session ends with the host's sshd, so the command's own result says nothing.
	_ = v.Run(ctx, "systemctl reboot", nil)
	for {
		if r := v.Run(ctx, "cat /proc/sys/kernel/random/boot_id", nil); r.Err == nil && r.Stdout != before.Stdout {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("%s did not answer from a new boot: %w", v.Name, ctx.Err())
		case <-time.After(2 * time.Second):
		}
	}
}

// SetLink takes the link of the host's fleet NIC down or up (the monitor's set_link), as a pulled
// cable does: the host keeps running and the test host still reaches it over the harness NIC.
func (v *VM) SetLink(up bool) error {
	state := "off"
	if up {
		state = "on"
	}
	conn, err := net.DialTimeout("unix", monitorPath(v.dir), 5*time.Second)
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

func freePort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer func() { _ = ln.Close() }()
	addr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		return 0, errors.New("the listener has no TCP address")
	}
	return addr.Port, nil
}

// HasLine reports whether one line of text contains every fragment in order.
func HasLine(text string, fragments ...string) bool {
	for line := range strings.SplitSeq(text, "\n") {
		rest, ok := line, true
		for _, f := range fragments {
			i := strings.Index(rest, f)
			if i < 0 {
				ok = false
				break
			}
			rest = rest[i+len(f):]
		}
		if ok {
			return true
		}
	}
	return false
}
