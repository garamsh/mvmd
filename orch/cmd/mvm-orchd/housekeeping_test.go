package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.etcd.io/etcd/api/v3/v3rpc/rpctypes"
	clientv3 "go.etcd.io/etcd/client/v3"

	"github.com/garamsh/mvmd/orch/internal/orchtest"
)

func TestHousekeep_ALeaderRestartedUnderTheNoSpaceAlarmIsElectedAgainWithNoOneDisarmingIt(t *testing.T) {
	const quota = 8 << 20
	c := orchtest.Start(t, orchtest.Options{Members: 1, QuotaBytes: quota})
	c.Leader(t, []int{0}, 30*time.Second)

	cl := c.Members[0].Etcd()
	value := strings.Repeat("x", 256<<10)
	var err error
	for n := 0; err == nil && n < 100; n++ {
		_, err = cl.Put(t.Context(), "/churn/"+strconv.Itoa(n), value)
	}
	require.True(t, errors.Is(err, rpctypes.ErrNoSpace), "the setup: the writes filled the quota: %v", err)
	// What the writes took can be freed: etcd takes a delete and a compaction under the alarm.
	del, err := cl.Delete(t.Context(), "/churn/", clientv3.WithPrefix())
	require.NoError(t, err)
	_, err = cl.Compact(t.Context(), del.Header.Revision, clientv3.WithCompactPhysical())
	require.NoError(t, err)

	require.NoError(t, c.Members[0].Stop())
	o := c.Restart(t, 0)
	_, err = o.Etcd().Grant(t.Context(), 5)
	require.ErrorIs(t, err, rpctypes.ErrNoSpace, "the setup: the alarm outlived the restart and refuses an election its lease")
	require.False(t, o.IsLeader())

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		housekeep(ctx, slog.New(slog.NewTextHandler(io.Discard, nil)), o, quota, time.Hour, 200*time.Millisecond)
	}()
	defer func() { cancel(); <-done }()

	assert.Eventually(t, o.IsLeader, 30*time.Second, 200*time.Millisecond, "a member leads again")
	alarms, err := o.Etcd().AlarmList(t.Context())
	require.NoError(t, err)
	assert.Empty(t, alarms.Alarms)
}
