package gateway_test

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/mvmd/egress/internal/gateway"
)

func TestCheckAddress(t *testing.T) {
	own := []netip.Addr{netip.MustParseAddr("198.51.100.7"), netip.MustParseAddr("2001:db8::7")}
	forbidden := []netip.Prefix{netip.MustParsePrefix("10.88.0.0/16"), netip.MustParsePrefix("fd00:88::/64")}
	tests := []struct {
		addr string
		ok   bool
	}{
		{"192.0.2.10", true},
		{"2001:db8::10", true},
		{"10.89.0.1", true},
		{"0.0.0.0", false},
		{"::", false},
		{"127.0.0.1", false},
		{"127.1.2.3", false},
		{"::1", false},
		{"::ffff:127.0.0.1", false},
		{"169.254.169.254", false},
		{"fe80::1", false},
		{"fe80::1%eth0", false},
		{"224.0.0.1", false},
		{"239.1.1.1", false},
		{"ff02::1", false},
		{"ff05::2", false},
		{"255.255.255.255", false},
		{"198.51.100.7", false},
		{"::ffff:198.51.100.7", false},
		{"2001:db8::7", false},
		{"10.88.0.5", false},
		{"::ffff:10.88.0.5", false},
		{"fd00:88::5", false},
	}
	for _, tt := range tests {
		t.Run(tt.addr, func(t *testing.T) {
			err := gateway.CheckAddress(netip.MustParseAddr(tt.addr), own, forbidden)
			assert.Equal(t, tt.ok, err == nil, "err: %v", err)
		})
	}
	assert.Error(t, gateway.CheckAddress(netip.Addr{}, nil, nil))
}

func TestDefaultDial_RefusesLoopback(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })
	accepted := make(chan struct{}, 2)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			accepted <- struct{}{}
			_ = c.Close()
		}
	}()
	to := netip.MustParseAddrPort(l.Addr().String())

	c, err := net.Dial("tcp", to.String())
	require.NoError(t, err, "control: the listener takes a plain connection")
	_ = c.Close()
	<-accepted

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err = gateway.DefaultDial(ctx, to)
	require.Error(t, err)
	_, err = gateway.DefaultDial(ctx, netip.AddrPortFrom(netip.MustParseAddr("::ffff:127.0.0.1"), to.Port()))
	require.Error(t, err)
	select {
	case <-accepted:
		t.Fatal("DefaultDial reached a loopback listener")
	case <-time.After(100 * time.Millisecond):
	}
}

// 192.0.2.1 (TEST-NET-1) is on no interface of the machine the test runs on.
func TestListenFreebind_BindsAnAddressNoInterfaceHolds(t *testing.T) {
	absent := netip.MustParseAddr("192.0.2.1")
	_, err := net.Listen("tcp4", netip.AddrPortFrom(absent, 0).String())
	require.Error(t, err, "control: a plain listen at an address no interface holds fails")

	l, err := gateway.ListenFreebind(netip.AddrPortFrom(absent, 0))
	require.NoError(t, err)
	assert.Equal(t, absent.String(), netip.MustParseAddrPort(l.Addr().String()).Addr().String())
	require.NoError(t, l.Close())
}
