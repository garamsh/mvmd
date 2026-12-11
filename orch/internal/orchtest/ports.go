package orchtest

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
)

// portBlockSize is how many ports one test process holds for etcd.
const portBlockSize = 500

// block is the range of ports this process holds: lock is never closed, so the lock is released only
// when the process exits.
var block struct {
	sync.Mutex
	lock  *os.File
	first int
	next  int
}

// EtcdPorts returns n loopback TCP ports that nothing listens on, for etcd to bind later: a member
// waiting for a restore binds its ports only when the restore arrives, seconds after they are chosen.
// The ports are outside the kernel's ephemeral range, which other processes' connections and
// listeners on port 0 draw from, and inside a block this process holds a lock file for, which another
// test process choosing ports this way skips.
func EtcdPorts(t testing.TB, n int) []int {
	t.Helper()
	block.Lock()
	defer block.Unlock()
	if block.lock == nil {
		var err error
		if block.lock, block.first, err = holdBlock(os.Getpid()); err != nil {
			t.Fatalf("hold a port block: %v", err)
		}
	}
	var ports []int
	for tried := 0; len(ports) < n; tried++ {
		if tried == portBlockSize {
			t.Fatalf("fewer than %d free ports in the block from %d", n, block.first)
		}
		p := block.first + block.next%portBlockSize
		block.next++
		if l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p)); err == nil {
			_ = l.Close()
			ports = append(ports, p)
		}
	}
	return ports
}

// holdBlock locks the first block outside the ephemeral range that no other holder has, trying them
// from the one start picks, and returns the lock and the block's first port. A process passes its ID,
// so that test processes started together try different blocks first.
func holdBlock(start int) (*os.File, int, error) {
	lo, hi := ephemeralRange()
	var firsts []int
	for p := 1024; p+portBlockSize <= lo; p += portBlockSize {
		firsts = append(firsts, p)
	}
	for p := hi + 1; p+portBlockSize <= 65536; p += portBlockSize {
		firsts = append(firsts, p)
	}
	if len(firsts) == 0 {
		return nil, 0, fmt.Errorf("no block of %d ports outside the ephemeral range %d-%d", portBlockSize, lo, hi)
	}
	errs := []error{errors.New("another process holds every block")}
	for i := range firsts {
		first := firsts[(start+i)%len(firsts)]
		f, err := os.OpenFile(filepath.Join(os.TempDir(), fmt.Sprintf("mvmd-etcd-ports-%d.lock", first)), os.O_RDONLY|os.O_CREATE, 0o644)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
			_ = f.Close()
			if !errors.Is(err, syscall.EWOULDBLOCK) {
				errs = append(errs, err)
			}
			continue
		}
		return f, first, nil
	}
	return nil, 0, errors.Join(errs...)
}

// ephemeralRange is the kernel's range of ports for port 0 and outgoing connections, or Linux's
// default where it cannot be read.
func ephemeralRange() (lo, hi int) {
	b, err := os.ReadFile("/proc/sys/net/ipv4/ip_local_port_range")
	if err == nil {
		if _, err = fmt.Sscan(string(b), &lo, &hi); err == nil {
			return lo, hi
		}
	}
	return 32768, 60999
}
