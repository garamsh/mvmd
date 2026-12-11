package member_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.etcd.io/etcd/api/v3/v3rpc/rpctypes"
	clientv3 "go.etcd.io/etcd/client/v3"

	"github.com/garamsh/mvmd/orch/internal/member"
	"github.com/garamsh/mvmd/orch/internal/orchtest"
)

func TestStart_AMemberThatRejoinsEmptyCatchesUpOnMoreWritesThanTheQuotaHoldsWithoutTheNoSpaceAlarm(t *testing.T) {
	const quota = 8 << 20
	c := orchtest.Start(t, orchtest.Options{Members: 3, QuotaBytes: quota})
	lead := c.Leader(t, []int{0, 1, 2}, 30*time.Second)
	out := (lead + 1) % 3
	cl := c.Members[lead].Etcd()
	before := idsOf(t, c, lead)
	removeStopped(t, c, out, lead)
	// The members that stayed spend the quota, free it and disarm, as their housekeeper does; the log a
	// new member replays holds every one of those writes.
	value := strings.Repeat("x", 400<<10)
	var rev int64
	for {
		resp, err := cl.Put(t.Context(), "/churn", value)
		if errors.Is(err, rpctypes.ErrNoSpace) {
			break
		}
		require.NoError(t, err)
		rev = resp.Header.Revision
	}
	_, err := cl.Compact(t.Context(), rev, clientv3.WithCompactPhysical())
	require.NoError(t, err)
	h := &member.Housekeeper{Client: cl, Quota: quota, Now: time.Now, Log: quiet}
	require.Eventually(t, func() bool {
		if h.Pass(t.Context()) != nil {
			return false
		}
		alarms, err := cl.AlarmList(t.Context())
		return err == nil && len(alarms.Alarms) == 0
	}, 30*time.Second, time.Second, "the setup: the members that stayed take writes again")

	c.Restart(t, out)

	assertRejoinedAsNew(t, c, lead, before)
	_, err = c.Members[out].Etcd().Put(t.Context(), "/after", value)
	require.NoError(t, err, "the rejoined member takes a write")
	alarms, err := cl.AlarmList(t.Context())
	require.NoError(t, err)
	assert.Empty(t, alarms.Alarms)
}
