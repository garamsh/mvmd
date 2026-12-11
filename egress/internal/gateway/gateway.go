// Package gateway is the egress gateway: an HTTP forward proxy that knows a workspace by the
// source address of its connection, carries a CONNECT tunnel only to a destination host the
// workspace may reach and only to an address it checked, and records each tunnel and refusal
// (ADR 0081 items 3, 4, 8, 9 and 14; ADR 0083 items 1 and 2).
package gateway

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/garamsh/mvmd/lib/egressapi"
)

// Config is what a Gateway is made from. A nil function is the default named beside it.
type Config struct {
	// Log takes one line for each tunnel and each refusal.
	Log *slog.Logger
	// Listen opens the listener at the table's address: DefaultListen.
	Listen func(addr netip.Addr) (net.Listener, error)
	// Resolve returns the addresses of a destination name: DefaultResolve, the host's resolvers.
	Resolve func(ctx context.Context, host string) ([]netip.Addr, error)
	// Dial connects to the address the gateway checked: DefaultDial.
	Dial func(ctx context.Context, to netip.AddrPort) (net.Conn, error)
	// HostAddrs returns the host's own addresses, which no destination may resolve to:
	// DefaultHostAddrs.
	HostAddrs func() ([]netip.Addr, error)
}

// ErrInvalid is a table that did not check; the gateway keeps the table it had.
var ErrInvalid = errors.New("the table does not check")

// Gateway carries workspaces' CONNECT tunnels by the table it was last given.
type Gateway struct {
	conf   Config
	ctx    context.Context
	cancel context.CancelFunc
	conns  sync.WaitGroup

	rules atomic.Pointer[egressapi.Rules]

	mu       sync.Mutex // held while a table is set; guards listener
	listener net.Listener
}

// New returns a Gateway that holds no table: it listens nowhere and so carries nothing until
// SetTable gives it one (ADR 0081 item 9).
func New(conf Config) *Gateway {
	if conf.Log == nil {
		conf.Log = slog.Default()
	}
	if conf.Listen == nil {
		conf.Listen = DefaultListen
	}
	if conf.Resolve == nil {
		conf.Resolve = DefaultResolve
	}
	if conf.Dial == nil {
		conf.Dial = DefaultDial
	}
	if conf.HostAddrs == nil {
		conf.HostAddrs = DefaultHostAddrs
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Gateway{conf: conf, ctx: ctx, cancel: cancel}
}

// SetTable replaces the gateway's whole table. A table that does not check is refused with
// ErrInvalid, and one whose listen address cannot be opened with the listener's error; either way
// the gateway keeps the table and the listener it had. A table with a new listen address opens the
// new listener before it closes the old one. A tunnel already carried goes on under the table it
// was checked against.
func (g *Gateway) SetTable(t egressapi.Table) error {
	rules, err := t.Check()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.ctx.Err() != nil {
		return errors.New("the gateway is closed")
	}
	if old := g.rules.Load(); old == nil || old.Listen() != rules.Listen() {
		l, err := g.conf.Listen(rules.Listen())
		if err != nil {
			return fmt.Errorf("listen at %v: %w", rules.Listen(), err)
		}
		if g.listener != nil {
			_ = g.listener.Close()
		}
		g.listener = l
		g.conns.Go(func() { g.accept(l) })
	}
	g.rules.Store(&rules)
	return nil
}

// Health returns whether the gateway holds a table, where it listens and how many workspaces the
// table holds.
func (g *Gateway) Health() egressapi.Health {
	g.mu.Lock()
	defer g.mu.Unlock()
	r := g.rules.Load()
	if r == nil {
		return egressapi.Health{}
	}
	h := egressapi.Health{Table: true, Workspaces: r.Workspaces()}
	if ap, err := netip.ParseAddrPort(g.listener.Addr().String()); err == nil {
		h.Listen = ap
	}
	return h
}

// Close stops listening, ends every connection the gateway holds and waits for them.
func (g *Gateway) Close() error {
	g.mu.Lock()
	g.cancel()
	var err error
	if g.listener != nil {
		err = g.listener.Close()
	}
	g.mu.Unlock()
	g.conns.Wait()
	return err
}

// acceptRetry is how long the gateway waits after an accept that failed before it accepts again.
const acceptRetry = 100 * time.Millisecond

// accept serves each connection l accepts until l is closed.
func (g *Gateway) accept(l net.Listener) {
	for {
		c, err := l.Accept()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			// Out of descriptors, or a connection reset before it was taken: the next may work.
			g.conf.Log.Error("egress accept", "listen", l.Addr().String(), "err", err)
			time.Sleep(acceptRetry)
			continue
		}
		g.conns.Go(func() { g.serve(c) })
	}
}
