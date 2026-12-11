package distro_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os/exec"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"

	"github.com/garamsh/mvmd/tooling/qemu/internal/distro"
)

// sshServer is an SSH server in the test that serves key with exec, by sh -c on the test host, and
// direct-tcpip, accepting the client key alone. It stands in for a host's sshd.
func sshServer(t *testing.T, key, client ed25519.PrivateKey) string {
	t.Helper()
	signer, err := ssh.NewSignerFromKey(key)
	require.NoError(t, err)
	allowed, err := ssh.NewPublicKey(client.Public())
	require.NoError(t, err)
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if bytes.Equal(k.Marshal(), allowed.Marshal()) {
			return nil, nil
		}
		return nil, errors.New("unknown key")
	}}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveSSH(c, cfg)
		}
	}()
	return ln.Addr().String()
}

func serveSSH(c net.Conn, cfg *ssh.ServerConfig) {
	_, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		switch nc.ChannelType() {
		case "session":
			ch, reqs, err := nc.Accept()
			if err == nil {
				go serveExec(ch, reqs)
			}
		case "direct-tcpip":
			var p struct {
				Host       string
				Port       uint32
				OriginHost string
				OriginPort uint32
			}
			if ssh.Unmarshal(nc.ExtraData(), &p) != nil {
				_ = nc.Reject(ssh.ConnectionFailed, "bad request")
				continue
			}
			target, err := net.Dial("tcp", net.JoinHostPort(p.Host, strconv.Itoa(int(p.Port))))
			if err != nil {
				_ = nc.Reject(ssh.ConnectionFailed, err.Error())
				continue
			}
			ch, reqs, err := nc.Accept()
			if err != nil {
				continue
			}
			go ssh.DiscardRequests(reqs)
			go func() { _, _ = io.Copy(ch, target); _ = ch.CloseWrite() }()
			go func() { _, _ = io.Copy(target, ch); _ = target.Close() }()
		default:
			_ = nc.Reject(ssh.UnknownChannelType, "unsupported")
		}
	}
}

func serveExec(ch ssh.Channel, reqs <-chan *ssh.Request) {
	defer func() { _ = ch.Close() }()
	for req := range reqs {
		if req.Type != "exec" {
			_ = req.Reply(false, nil)
			continue
		}
		_ = req.Reply(true, nil)
		command := string(req.Payload[4:])
		cmd := exec.Command("sh", "-c", command)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = ch, ch, ch.Stderr()
		status := uint32(0)
		if err := cmd.Run(); err != nil {
			status = 1
			var exit *exec.ExitError
			if errors.As(err, &exit) {
				status = uint32(exit.ExitCode())
			}
		}
		payload := make([]byte, 4)
		binary.BigEndian.PutUint32(payload, status)
		_, _ = ch.SendRequest("exit-status", false, payload)
		return
	}
}

func keys(t *testing.T) (host, client ed25519.PrivateKey) {
	t.Helper()
	host, err := distro.NewHostKey()
	require.NoError(t, err)
	client, err = distro.NewHostKey()
	require.NoError(t, err)
	return host, client
}

func TestShellRun_ReturnsTheOutputsAndTheExitStatusAndFeedsTheInput(t *testing.T) {
	host, client := keys(t)
	sh, err := distro.NewShell(sshServer(t, host, client), client, host.Public().(ed25519.PublicKey))
	require.NoError(t, err)
	t.Cleanup(sh.Close)

	ok := sh.Run(t.Context(), "cat; echo err >&2", []byte("in"))
	require.NoError(t, ok.Err)
	assert.Equal(t, "in", ok.Stdout)
	assert.Equal(t, "err\n", ok.Stderr)

	failed := sh.Run(t.Context(), "exit 3", nil)
	var exit *ssh.ExitError
	require.ErrorAs(t, failed.Err, &exit)
	assert.Equal(t, 3, exit.ExitStatus())
}

func TestShellRun_RefusesAHostWhoseKeyIsNotThePinnedOne(t *testing.T) {
	host, client := keys(t)
	other, err := distro.NewHostKey()
	require.NoError(t, err)
	addr := sshServer(t, host, client)

	wrong, err := distro.NewShell(addr, client, other.Public().(ed25519.PublicKey))
	require.NoError(t, err)
	t.Cleanup(wrong.Close)
	right, err := distro.NewShell(addr, client, host.Public().(ed25519.PublicKey))
	require.NoError(t, err)
	t.Cleanup(right.Close)

	assert.ErrorContains(t, wrong.Run(t.Context(), "true", nil).Err, "host key mismatch")
	assert.NoError(t, right.Run(t.Context(), "true", nil).Err, "the control: the same server under the pinned key is reached")
}

func TestShellRun_EndsWithTheContext(t *testing.T) {
	host, client := keys(t)
	sh, err := distro.NewShell(sshServer(t, host, client), client, host.Public().(ed25519.PublicKey))
	require.NoError(t, err)
	t.Cleanup(sh.Close)
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()

	start := time.Now()
	r := sh.Run(ctx, "sleep 30", nil)

	require.ErrorIs(t, r.Err, context.DeadlineExceeded)
	assert.Less(t, time.Since(start), 10*time.Second)
}

func TestShellForward_CarriesALoopbackConnectionToTheHostsAddress(t *testing.T) {
	host, client := keys(t)
	sh, err := distro.NewShell(sshServer(t, host, client), client, host.Public().(ed25519.PublicKey))
	require.NoError(t, err)
	t.Cleanup(sh.Close)
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = echo.Close() })
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(c, c); _ = c.Close() }()
		}
	}()

	local, err := sh.Forward(echo.Addr().String())
	require.NoError(t, err)
	c, err := net.Dial("tcp", local)
	require.NoError(t, err)
	defer func() { _ = c.Close() }()
	_, err = c.Write([]byte("ping"))
	require.NoError(t, err)
	got := make([]byte, 4)
	_, err = io.ReadFull(c, got)

	require.NoError(t, err)
	assert.Equal(t, "ping", string(got))
	assert.NotEqual(t, echo.Addr().String(), local, "the connection went through the forward")
}

func TestHasLine_NeedsEveryFragmentInOrderOnOneLine(t *testing.T) {
	text := "a pairing code ABCD here\nwaits for admission\n"

	assert.True(t, distro.HasLine(text, "pairing", "ABCD"))
	assert.False(t, distro.HasLine(text, "ABCD", "pairing"), "out of order")
	assert.False(t, distro.HasLine(text, "ABCD", "admission"), "on two lines")
}
