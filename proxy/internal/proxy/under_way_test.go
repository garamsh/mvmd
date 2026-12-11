package proxy_test

import (
	"bufio"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/mvmd/lib/routeapi"
)

// echoBackend is a Machine's tcp service that sends back each byte it reads, on each connection.
func echoBackend(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

// upgradeEchoBackend is a Machine's http service that upgrades each request and then sends back
// each line it reads.
func upgradeEchoBackend(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		_ = rw.Flush()
		for {
			line, err := rw.ReadString('\n')
			if err != nil {
				return
			}
			_, _ = rw.WriteString(line)
			_ = rw.Flush()
		}
	})}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })
	return l.Addr().(*net.TCPAddr).Port
}

// held is a Machine's http service that answers each request only once released.
type held struct {
	port    int
	arrived chan struct{}
	release chan struct{}
}

func heldBackend(t *testing.T) *held {
	t.Helper()
	h := &held{arrived: make(chan struct{}, 8), release: make(chan struct{})}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.arrived <- struct{}{}
		select {
		case <-h.release:
		case <-r.Context().Done():
		}
		_, _ = io.WriteString(w, "answered")
	})}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })
	h.port = l.Addr().(*net.TCPAddr).Port
	return h
}

// line is a connection carrying lines, through TLS or an upgraded HTTP connection.
type line struct {
	c  net.Conn
	br *bufio.Reader
}

// echoes sends a line and reports whether the same line came back within 5 seconds.
func (l line) echoes() error {
	if err := l.c.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	if _, err := io.WriteString(l.c, "ping\n"); err != nil {
		return err
	}
	got, err := l.br.ReadString('\n')
	if err != nil {
		return err
	}
	if got != "ping\n" {
		return fmt.Errorf("got %q back", got)
	}
	return nil
}

// ended reads until the connection ends, for 5 seconds at most, and returns why it ended.
func (l line) ended() error {
	if err := l.c.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	_, err := io.Copy(io.Discard, l.br)
	if err == nil {
		return io.EOF
	}
	return err
}

// stream opens a connection to name's tcp service as a client presenting cert.
func (f *fixture) stream(name string, cert tls.Certificate) line {
	f.t.Helper()
	c, err := f.dialTLS(&tls.Config{ServerName: name, Certificates: []tls.Certificate{cert}})
	require.NoError(f.t, err)
	f.t.Cleanup(func() { _ = c.Close() })
	return line{c, bufio.NewReader(c)}
}

// upgrade opens a connection to name's http service as a client presenting cert, and upgrades it.
func (f *fixture) upgrade(name string, cert tls.Certificate) line {
	f.t.Helper()
	c, err := f.dialTLS(&tls.Config{ServerName: name, NextProtos: []string{"http/1.1"}, Certificates: []tls.Certificate{cert}})
	require.NoError(f.t, err)
	f.t.Cleanup(func() { _ = c.Close() })
	_, err = fmt.Fprintf(c, "GET /ws HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n", name)
	require.NoError(f.t, err)
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	require.NoError(f.t, err)
	require.Equal(f.t, http.StatusSwitchingProtocols, resp.StatusCode)
	return line{c, br}
}

func tcpCallerRoute(name, machine string, port int, caller string) routeapi.Route {
	r := callerRoute(name, machine, port, caller)
	r.Protocol = routeapi.RouteTCP
	return r
}

func TestProxy_ResetsTheCallerOnlyStreamsATableNoLongerAdmitsAndKeepsTheOthers(t *testing.T) {
	port := echoBackend(t)
	ca, other := newClientCA(t), newClientCA(t)
	f := newFixture(t, time.Hour, "")
	route := tcpCallerRoute(nameA, machineA, port, "garam")
	f.writeCallers(2, &routeapi.CallerTrust{Authorities: ca.pem()}, route)
	revoked := f.stream(nameA, ca.caller(t, 7, "garam"))
	kept := f.stream(nameA, ca.caller(t, 8, "garam"))
	require.NoError(t, revoked.echoes())
	require.NoError(t, kept.echoes())

	f.writeCallers(3, &routeapi.CallerTrust{Authorities: ca.pem(), Serials: []string{"7"}}, route)
	assert.ErrorIs(t, revoked.ended(), syscall.ECONNRESET, "the revoked certificate's stream is reset, not ended")
	assert.NoError(t, kept.echoes(), "control: the same caller's other certificate keeps its stream")
	assert.Contains(t, f.logs.String(), "ended a caller-only connection the table no longer admits")

	f.writeCallers(4, &routeapi.CallerTrust{Authorities: other.pem(), Serials: []string{"7"}}, route)
	assert.ErrorIs(t, kept.ended(), syscall.ECONNRESET, "a certificate the table's authorities no longer issue")
}

func TestProxy_KeepsACallerOnlyStreamOfANameNoLongerCallerOnlyAndEndsOneWhoseRouteIsGone(t *testing.T) {
	port := echoBackend(t)
	ca := newClientCA(t)
	f := newFixture(t, time.Hour, "")
	trust := &routeapi.CallerTrust{Authorities: ca.pem()}
	a, b := tcpCallerRoute(nameA, machineA, port, "garam"), tcpCallerRoute(nameB, machineB, port, "garam")
	f.writeCallers(2, trust, a, b)
	opened, gone := f.stream(nameA, ca.caller(t, 7, "garam")), f.stream(nameB, ca.caller(t, 7, "garam"))
	require.NoError(t, opened.echoes())
	require.NoError(t, gone.echoes())

	a.Caller = ""
	f.writeCallers(3, &routeapi.CallerTrust{Authorities: ca.pem(), Serials: []string{"7"}}, a)
	assert.NoError(t, opened.echoes(), "a name served to any client keeps a revoked caller's stream")
	assert.ErrorIs(t, gone.ended(), syscall.ECONNRESET)
}

func TestProxy_ClosesTheCallerOnlyUpgradedConnectionsATableNoLongerAdmitsAndKeepsTheOthers(t *testing.T) {
	port := upgradeEchoBackend(t)
	ca := newClientCA(t)
	f := newFixture(t, time.Hour, "")
	route := callerRoute(nameA, machineA, port, "garam")
	f.writeCallers(2, &routeapi.CallerTrust{Authorities: ca.pem()}, route)
	revoked := f.upgrade(nameA, ca.caller(t, 7, "garam"))
	kept := f.upgrade(nameA, ca.caller(t, 8, "garam"))
	require.NoError(t, revoked.echoes())
	require.NoError(t, kept.echoes())

	f.writeCallers(3, &routeapi.CallerTrust{Authorities: ca.pem(), Serials: []string{"7"}}, route)
	err := revoked.ended()
	var ne net.Error
	assert.False(t, errors.As(err, &ne) && ne.Timeout(), "the revoked certificate's connection ends before the read deadline: %v", err)
	assert.NoError(t, kept.echoes(), "control: the same caller's other certificate keeps its connection")
}

func TestProxy_AnswersACallerOnlyRequestUnderWay403WhenATableNoLongerAdmitsIt(t *testing.T) {
	h := heldBackend(t)
	ca := newClientCA(t)
	f := newFixture(t, time.Hour, "")
	route := callerRoute(nameA, machineA, h.port, "garam")
	f.writeCallers(2, &routeapi.CallerTrust{Authorities: ca.pem()}, route)
	send := func(serial int64) line {
		c, err := f.dialTLS(&tls.Config{ServerName: nameA, NextProtos: []string{"http/1.1"}, Certificates: []tls.Certificate{ca.caller(t, serial, "garam")}})
		require.NoError(t, err)
		t.Cleanup(func() { _ = c.Close() })
		_, err = fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: %s\r\n\r\n", nameA)
		require.NoError(t, err)
		return line{c, bufio.NewReader(c)}
	}
	answer := func(l line) int {
		require.NoError(t, l.c.SetReadDeadline(time.Now().Add(5*time.Second)))
		resp, err := http.ReadResponse(l.br, nil)
		require.NoError(t, err)
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	revoked, kept := send(7), send(8)
	for range 2 {
		select {
		case <-h.arrived:
		case <-time.After(5 * time.Second):
			t.Fatal("a request did not reach the Machine")
		}
	}

	f.writeCallers(3, &routeapi.CallerTrust{Authorities: ca.pem(), Serials: []string{"7"}}, route)
	assert.Equal(t, http.StatusForbidden, answer(revoked), "answered before the Machine was released")
	close(h.release)
	assert.Equal(t, http.StatusOK, answer(kept), "control: the other certificate's request is answered by the Machine")
}

// Each round opens streams while a table revoking their certificate is loaded, so some finish
// their handshake under the table before and join the set the proxy re-checks around the load;
// none may outlive it. Run it with -race.
func TestProxy_LeavesNoStreamOpenedAroundARevokingTableOpen(t *testing.T) {
	port := echoBackend(t)
	ca := newClientCA(t)
	f := newFixture(t, time.Hour, "")
	route := tcpCallerRoute(nameA, machineA, port, "garam")
	const rounds, perRound = 20, 8
	for round := range rounds {
		serial := int64(100 + round)
		cert := ca.caller(t, serial, "garam")
		f.writeCallers(int64(10+2*round), &routeapi.CallerTrust{Authorities: ca.pem()}, route)
		var (
			mu    sync.Mutex
			conns []line
			wg    sync.WaitGroup
		)
		start := make(chan struct{})
		for range perRound {
			wg.Go(func() {
				<-start
				c, err := f.dialTLS(&tls.Config{ServerName: nameA, Certificates: []tls.Certificate{cert}})
				if err != nil {
					return
				}
				mu.Lock()
				conns = append(conns, line{c, bufio.NewReader(c)})
				mu.Unlock()
			})
		}
		close(start)
		f.writeCallers(int64(11+2*round), &routeapi.CallerTrust{Authorities: ca.pem(), Serials: []string{strconv.FormatInt(serial, 16)}}, route)
		wg.Wait()
		for i, l := range conns {
			assert.Error(t, l.echoes(), "round %d: stream %d of a revoked certificate is still open", round, i)
			_ = l.c.Close()
		}
	}
}
