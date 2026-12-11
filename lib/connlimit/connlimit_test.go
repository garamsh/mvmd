package connlimit_test

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/mvmd/lib/connlimit"
)

var (
	a = netip.MustParseAddr("192.0.2.1")
	b = netip.MustParseAddr("192.0.2.2")
)

// source is the address of the i-th of many clients.
func source(i int) netip.Addr {
	return netip.AddrFrom4([4]byte{198, 51, byte(i >> 8), byte(i)})
}

func TestAcquire_RefusesASourceAtItsLimitAndNotAnother(t *testing.T) {
	l := connlimit.New(10, 2)
	require.True(t, l.Acquire(a))
	require.True(t, l.Acquire(a))

	assert.False(t, l.Acquire(a), "a third connection from one address is refused")
	assert.True(t, l.Acquire(b), "control: another address under the total is accepted")
}

func TestAcquire_RefusesEveryAddressAtTheTotal(t *testing.T) {
	l := connlimit.New(3, 2)
	for i := range 3 {
		require.True(t, l.Acquire(source(i)), "client %d is under both limits", i)
	}

	assert.False(t, l.Acquire(source(3)), "a new address is refused at the total")
	assert.False(t, l.Acquire(source(0)), "an address under its own limit is refused at the total")
}

func TestRelease_GivesTheSlotBack(t *testing.T) {
	t.Run("of the address", func(t *testing.T) {
		l := connlimit.New(10, 1)
		require.True(t, l.Acquire(a))
		require.False(t, l.Acquire(a))

		l.Release(a)
		assert.True(t, l.Acquire(a))
	})
	t.Run("of the total", func(t *testing.T) {
		l := connlimit.New(1, 1)
		require.True(t, l.Acquire(a))
		require.False(t, l.Acquire(b))

		l.Release(a)
		assert.True(t, l.Acquire(b))
	})
}

func TestAcquire_ConcurrentCallersTakeNoMoreThanTheLimit(t *testing.T) {
	const perSource, callers = 5, 200
	l := connlimit.New(1000, perSource)
	var taken atomic.Int32
	var wg sync.WaitGroup
	for range callers {
		wg.Go(func() {
			if l.Acquire(a) {
				taken.Add(1)
			}
		})
	}
	wg.Wait()
	assert.Equal(t, int32(perSource), taken.Load())

	for range perSource {
		l.Release(a)
	}
	for range perSource {
		assert.True(t, l.Acquire(a), "every slot taken was given back")
	}
}
