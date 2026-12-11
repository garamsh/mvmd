package distro

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// Shell is the test host's SSH connection to a host, as root: it runs commands, writes files and
// forwards the host's TCP ports and unix sockets to the test host. It dials again once after a
// connection breaks, so it outlives a reboot of the host.
type Shell struct {
	addr   string
	config *ssh.ClientConfig

	mu        sync.Mutex
	client    *ssh.Client
	listeners []net.Listener
}

// Result is what a command printed and how it ended.
type Result struct {
	Stdout, Stderr string
	Err            error
}

// NewShell returns the shell of the host whose SSH server is at addr, logging in as root with key
// and accepting only hostKey.
func NewShell(addr string, key ed25519.PrivateKey, hostKey ed25519.PublicKey) (*Shell, error) {
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		return nil, err
	}
	pinned, err := ssh.NewPublicKey(hostKey)
	if err != nil {
		return nil, err
	}
	return &Shell{addr: addr, config: &ssh.ClientConfig{
		User:            "root",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: ssh.FixedHostKey(pinned),
		Timeout:         10 * time.Second,
	}}, nil
}

// conn is the connection, dialled when there is none.
func (s *Shell) conn() (*ssh.Client, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.client != nil {
		return s.client, nil
	}
	c, err := ssh.Dial("tcp", s.addr, s.config)
	if err != nil {
		return nil, err
	}
	s.client = c
	return c, nil
}

// drop forgets c, a connection that broke, so the next call dials anew.
func (s *Shell) drop(c *ssh.Client) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.client == c {
		_ = c.Close()
		s.client = nil
	}
}

// session opens a session, on a new connection when the one held broke.
func (s *Shell) session() (*ssh.Session, error) {
	for attempt := 0; ; attempt++ {
		c, err := s.conn()
		if err != nil {
			return nil, err
		}
		sess, err := c.NewSession()
		if err == nil || attempt == 1 {
			return sess, err
		}
		s.drop(c)
	}
}

// Run runs command with sh -c on the host, with stdin as its input when not nil. It returns when the
// command ends or ctx does; an ended ctx closes the session.
func (s *Shell) Run(ctx context.Context, command string, stdin []byte) Result {
	sess, err := s.session()
	if err != nil {
		return Result{Err: fmt.Errorf("ssh to %s: %w", s.addr, err)}
	}
	defer func() { _ = sess.Close() }()
	var stdout, stderr lockedBuffer
	sess.Stdout, sess.Stderr = &stdout, &stderr
	if stdin != nil {
		sess.Stdin = bytes.NewReader(stdin)
	}
	done := make(chan error, 1)
	go func() { done <- sess.Run(command) }()
	select {
	case err = <-done:
	case <-ctx.Done():
		_ = sess.Close()
		err = ctx.Err()
	}
	if err != nil {
		err = fmt.Errorf("%s: %w", command, err)
	}
	return Result{Stdout: stdout.String(), Stderr: stderr.String(), Err: err}
}

// lockedBuffer is a buffer a session's output goroutine writes while Run reads it: Run returns on an
// ended ctx without waiting for that goroutine, which can still be copying.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// Ready waits until the host answers a command, or until ctx ends.
func (s *Shell) Ready(ctx context.Context) error {
	var last error
	for {
		probe, cancel := context.WithTimeout(ctx, 15*time.Second)
		r := s.Run(probe, "true", nil)
		cancel()
		if r.Err == nil {
			return nil
		}
		last = r.Err
		if c, err := s.conn(); err == nil {
			s.drop(c)
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("the host's SSH never answered: %w", last)
		case <-time.After(2 * time.Second):
		}
	}
}

// WriteFile writes data to path on the host with the mode and the owner ("root", "mvm-orchd:mvm-orchd"),
// making the directories above it.
func (s *Shell) WriteFile(ctx context.Context, path string, mode os.FileMode, owner string, data []byte) error {
	user, group, ok := strings.Cut(owner, ":")
	if !ok {
		group = user
	}
	cmd := fmt.Sprintf("install -D -m %04o -o %s -g %s /dev/stdin %s", mode.Perm(), Quote(user), Quote(group), Quote(path))
	return s.Run(ctx, cmd, data).Err
}

// ReadFile reads path on the host.
func (s *Shell) ReadFile(ctx context.Context, path string) ([]byte, error) {
	r := s.Run(ctx, "cat "+Quote(path), nil)
	if r.Err != nil {
		return nil, fmt.Errorf("%w: %s", r.Err, strings.TrimSpace(r.Stderr))
	}
	return []byte(r.Stdout), nil
}

// dial opens a connection from the host to addr over network "tcp" or "unix", on a new SSH connection
// when the one held broke.
func (s *Shell) dial(network, addr string) (net.Conn, error) {
	for attempt := 0; ; attempt++ {
		c, err := s.conn()
		if err != nil {
			return nil, err
		}
		conn, err := c.Dial(network, addr)
		if err == nil || attempt == 1 {
			return conn, err
		}
		s.drop(c)
	}
}

// Forward listens on a loopback port of the test host and carries each connection to addr, a TCP
// address as the host reaches it, such as "127.0.0.1:7500". It returns the loopback address.
func (s *Shell) Forward(addr string) (string, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	s.serve(ln, "tcp", addr)
	return ln.Addr().String(), nil
}

// ForwardUnix listens on a unix socket of the test host in dir and carries each connection to the
// host's unix socket at path. It returns the socket's path, which is short: a socket path has at
// most 107 bytes.
func (s *Shell) ForwardUnix(dir, path string) (string, error) {
	local := filepath.Join(dir, fmt.Sprintf("fwd-%d.sock", time.Now().UnixNano()%1e9))
	ln, err := net.Listen("unix", local)
	if err != nil {
		return "", err
	}
	s.serve(ln, "unix", path)
	return local, nil
}

func (s *Shell) serve(ln net.Listener, network, addr string) {
	s.mu.Lock()
	s.listeners = append(s.listeners, ln)
	s.mu.Unlock()
	go func() {
		for {
			local, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = local.Close() }()
				remote, err := s.dial(network, addr)
				if err != nil {
					return
				}
				defer func() { _ = remote.Close() }()
				go func() { _, _ = io.Copy(remote, local); closeWrite(remote) }()
				_, _ = io.Copy(local, remote)
			}()
		}
	}()
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}

// Close ends the forwards and the connection.
func (s *Shell) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, ln := range s.listeners {
		_ = ln.Close()
	}
	s.listeners = nil
	if s.client != nil {
		_ = s.client.Close()
		s.client = nil
	}
}

// Quote is s as one word of sh.
func Quote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
