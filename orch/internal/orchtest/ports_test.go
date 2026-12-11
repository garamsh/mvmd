package orchtest

import (
	"fmt"
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHoldBlock_GivesEveryStartABlockOutsideTheEphemeralRange(t *testing.T) {
	lo, hi := ephemeralRange()
	for start := range 200 {
		f, first, err := holdBlock(start)
		require.NoError(t, err)
		_ = f.Close()
		assert.True(t, first+portBlockSize <= lo || first > hi, "start %d: block from %d is outside %d-%d", start, first, lo, hi)
	}
}

func TestHoldBlock_GivesASecondHolderStartingAtTheSameBlockAnotherBlock(t *testing.T) {
	f1, first1, err := holdBlock(0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = f1.Close() })

	f2, first2, err := holdBlock(0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = f2.Close() })

	assert.NotEqual(t, first1, first2, "the block the first holder has is skipped")
}

func TestEtcdPorts_SkipsPortsSomethingListensOn(t *testing.T) {
	lo, hi := ephemeralRange()
	held := map[int]bool{}
	after := EtcdPorts(t, 1)[0]
	for p := after + 1; p <= after+10; p++ {
		l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
		require.NoError(t, err)
		t.Cleanup(func() { _ = l.Close() })
		held[p] = true
	}

	ports := EtcdPorts(t, 2)

	require.Len(t, ports, 2)
	for _, p := range ports {
		assert.False(t, held[p], "port %d is held by a listener", p)
		assert.True(t, p < lo || p > hi, "port %d is outside %d-%d", p, lo, hi)
		l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
		require.NoError(t, err, "port %d is free", p)
		_ = l.Close()
	}
}
