//go:build qemu_real

package fleet_test

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/mvmd/tooling/qemu/internal/distro"
	"github.com/garamsh/mvmd/tooling/qemu/internal/fixture"
)

// The tests of orch's etcd housekeeping (naru ADR 0088) run three control hosts with the leader's
// departure time, pass interval and etcd retention and quota set short in mvm-orchd's flags.

const (
	removedMember = "removed a member that stayed unreachable"
	discardedDir  = "discarded the member directory of a member the cluster removed"
	notAnswering  = "a member does not answer"
	defragmented  = "defragmented a member"
	disarmed      = "disarmed the no-space alarm of a member"
)

// orchdHas reports whether one line orchd printed on control host i in this boot has every fragment
// in order.
func (f *fleet) orchdHas(i int, fragments ...string) bool {
	return distro.HasLine(f.orchdLog(i), fragments...)
}

// orchdHasAfter is orchdHas over what orchd printed after the first from bytes of its journal, so a
// check for "X was not removed" does not match a removal of an earlier pass.
func (f *fleet) orchdHasAfter(i, from int, fragments ...string) bool {
	log := f.orchdLog(i)
	return distro.HasLine(log[min(from, len(log)):], fragments...)
}

// housekeepingArgs are mvm-orchd's flags of housekeeping: departAfter, interval, the etcd quota in
// bytes and the compaction retention, each left out when empty or 0.
func housekeepingArgs(departAfter, interval string, quota int, retention string) func(int) []string {
	return func(int) []string {
		var args []string
		if departAfter != "" {
			args = append(args, "--depart-after="+departAfter)
		}
		if interval != "" {
			args = append(args, "--housekeeping-interval="+interval)
		}
		if quota > 0 {
			args = append(args, fmt.Sprintf("--etcd-quota-bytes=%d", quota))
		}
		if retention != "" {
			args = append(args, "--etcd-compaction-retention="+retention)
		}
		return args
	}
}

// restart boots control host i again after its power was cut, on the same disks and flags.
func (f *fleet) restart(i int) {
	ctx, cancel := context.WithTimeout(context.Background(), bootTimeout)
	defer cancel()
	require.NoError(f.t, f.node(i).PowerCycle(ctx), "boot %s again", hostName(i))
}

// removeAndRejoin stops control host out, waits for the leader among the others to remove it after
// the departure time and not before, and boots it again: it must discard its old data directory, join
// afresh and take a write.
func removeAndRejoin(t *testing.T, f *fleet, out int) {
	t.Helper()
	var alive []int
	for _, i := range f.controls() {
		if i != out {
			alive = append(alive, i)
		}
	}
	f.node(out).Stop()

	var leader int
	eventually(t, "a member that answers leads", func() bool { leader = f.leader(alive); return leader != 0 })
	// The control: the leader has seen the member out, and it has not removed it, since the departure time has not passed.
	eventually(t, "the leader sees the member out", func() bool { return f.orchdHas(leader, notAnswering, orchName(out)) })
	assert.False(t, f.orchdHas(leader, removedMember, orchName(out)), "a member is not removed before the departure time")
	f.must(f.orchAs(f.root, leader, "enroll-key", "create"), "the two members left take a write")
	// After it, the leader removes that member, and no other: the others answer, and the cluster had three.
	// Record the journal's length before polling so the alive-member check covers only this removal.
	logAt := len(f.orchdLog(leader))
	eventually(t, "the leader removes the member that stayed out", func() bool {
		return f.orchdHas(leader, removedMember, orchName(out))
	})
	for _, i := range alive {
		assert.False(t, f.orchdHasAfter(leader, logAt, removedMember, orchName(i)), "orch-%d answers and is not removed", i)
	}

	// The member starts again with its old data directory, which the cluster has forgotten: it wipes it and joins afresh.
	f.restart(out)
	eventually(t, "the removed member discards its member directory", func() bool { return f.orchdHas(out, discardedDir) })
	eventually(t, "the member serves again as a member of the cluster", func() bool {
		return f.orchAs(f.root, out, "host", "pending").Err == nil
	})
	f.must(f.orchAs(f.root, out, "enroll-key", "create"), "the rejoined member takes a write through the cluster")
}

func housekeepingFleet(t *testing.T, join bool) *fleet {
	t.Helper()
	f := newFleet(t, fleetOpts{controls: 3, orchJoin: join, orchArgs: housekeepingArgs("90s", "5s", 0, "")})
	f.startOrch()
	eventually(t, "a member leads", func() bool { return f.leader(f.controls()) != 0 })
	return f
}

// TestFleet_TheLeaderRemovesAMemberThatStaysOutOnlyWhileTheOthersAnswerAndItRejoinsEmptyWhenItStarts runs
// it on a cluster whose members all started with a static initial cluster, for a member that is not the
// leader; and on a cluster that grew from host 1 alone, for host 1 itself, which has no join flag, and
// then for host 3, which joined.
func TestFleet_TheLeaderRemovesAMemberThatStaysOutOnlyWhileTheOthersAnswerAndItRejoinsEmptyWhenItStarts(t *testing.T) {
	t.Run("a member of a static initial cluster", func(t *testing.T) {
		f := housekeepingFleet(t, false)
		removeAndRejoin(t, f, f.leader(f.controls())%3+1)
	})
	t.Run("a first member that started alone, then a member that joined", func(t *testing.T) {
		f := housekeepingFleet(t, true)
		removeAndRejoin(t, f, 1)
		eventually(t, "a member leads again", func() bool { return f.leader(f.controls()) != 0 })
		removeAndRejoin(t, f, 3)
	})
}

// bloatedProfile sets the host profile with a registry authority repeated until the profile is about
// 400 KiB, set through control host via: every set is a revision of that size, which compaction and
// defragmentation must give back.
func (f *fleet) bloatedProfile(via, n int) result {
	f.t.Helper()
	ca := string(f.hostCA.CertPEM)
	bundle := strings.Repeat(ca, (400<<10)/len(ca))
	profile := filepath.Join(f.dir, fmt.Sprintf("bloated-%d.yaml", n))
	f.must(nrun("gen", "host-profile", "--firecracker-sha256", firecrackerSHA256,
		"--machine-pool", "10.77.0.0/16", "--orch-url", "https://"+nodeIP(1)+":"+orchPort, "--orch-ca-sha256", f.caSHA,
		"--registry", "host="+fixture.RegistryAddr+",ca="+f.file("registry-ca.pem", bundle),
		"--host-management-prefix", managementPrefix, "--host-egress-interface", distro.FleetNIC, "--host-tunnel-port", "51820", "--out", profile), "gen host-profile")
	return f.orchAs(f.root, via, "host", "profile", "set", "-f", profile)
}

const spaceExceeded = "database space exceeded"

func refusedForSpace(r result) bool {
	return r.Err != nil && strings.Contains(r.Stdout+r.Stderr, spaceExceeded)
}

// churn sets a bloated profile of about 400 KiB every 6 seconds, which keeps the live data well under the quota,
// until bytes have been written (and, with waitForDefrag, a defragmentation seen), and reports whether a member logged a defragmentation by then. A write that fails
// fails the test: without compaction the quota is spent and the sets fail with "database space exceeded". The
// 6-second interval keeps the write rate low enough that the housekeeping probes can complete between writes.
func (f *fleet) churn(bytes int, waitForDefrag bool) bool {
	f.t.Helper()
	deadline := time.Now().Add(15 * time.Minute)
	tick := time.NewTicker(6 * time.Second)
	defer tick.Stop()
	defragSeen := func() bool {
		for _, i := range f.controls() {
			if f.orchdHas(i, defragmented) {
				return true
			}
		}
		return false
	}
	for n, written := 0, 0; written < bytes || waitForDefrag && !defragSeen(); n++ {
		require.True(f.t, time.Now().Before(deadline), "after %d bytes written the churn did not end", written)
		<-tick.C
		f.must(f.bloatedProfile(1, n), "a write while the quota is smaller than what has been written")
		written += 400 << 10
	}
	for _, i := range f.controls() {
		assert.False(f.t, f.orchdHas(i, spaceExceeded), "no member ran out of space")
	}
	return defragSeen()
}

// The database of a member that takes these writes levels off at about 93% of an 8 MiB quota with about a third of
// it free pages, since etcd reuses what compaction frees; that is over the high-water mark of ShouldDefrag, so the
// housekeeper defragments it.
func TestFleet_TheHousekeeperKeepsEtcdUnderItsQuotaThroughMoreWritesThanTheQuotaHoldsAndDefragmentsAtTheHighWaterMark(t *testing.T) {
	const quota = 8 << 20
	f := newFleet(t, fleetOpts{controls: 3, orchArgs: housekeepingArgs("", "5s", quota, "30s")})
	f.startOrch()
	eventually(t, "a member leads", func() bool { return f.leader(f.controls()) != 0 })

	assert.True(t, f.churn(2*quota, true), "the housekeeper defragmented a member that was over the high-water mark")
}

// The control: the same writes into a quota eight times as large leave the database under the high-water mark, with
// the same share of free pages, and no member defragments it.
func TestFleet_TheHousekeeperDoesNotDefragmentADatabaseBelowTheHighWaterMark(t *testing.T) {
	const quota = 64 << 20
	f := newFleet(t, fleetOpts{controls: 3, orchArgs: housekeepingArgs("", "5s", quota, "30s")})
	f.startOrch()
	eventually(t, "a member leads", func() bool { return f.leader(f.controls()) != 0 })

	assert.False(t, f.churn(16<<20, false), "no member defragmented a database under the high-water mark")
}

func TestFleet_TheHousekeeperDisarmsTheNoSpaceAlarmOnceCompactionAndDefragmentationFreeTheDatabase(t *testing.T) {
	const quota = 8 << 20
	f := newFleet(t, fleetOpts{controls: 3, orchArgs: housekeepingArgs("", "5s", quota, "20s")})
	f.startOrch()
	eventually(t, "a member leads", func() bool { return f.leader(f.controls()) != 0 })

	// Revisions of 400 KiB, faster than the 20 seconds that must pass before compaction may drop one, fill the quota.
	require.True(t, f.fill(1, 40), "the writes filled the quota and etcd raised its no-space alarm: the premise of the test")

	eventually(t, "the leader disarms the alarm of a member whose database is free again", func() bool {
		l := f.leader(f.controls())
		return l != 0 && f.orchdHas(l, disarmed)
	})
	eventually(t, "the cluster takes a write again", func() bool { return f.orchAs(f.root, 1, "enroll-key", "create").Err == nil })
}

// fill sets bloated profiles through control host via until one is refused for want of space, and
// reports whether one was within max.
func (f *fleet) fill(via, max int) bool {
	f.t.Helper()
	for n := range max {
		r := f.bloatedProfile(via, n)
		if refusedForSpace(r) {
			return true
		}
		f.must(r, "a write before the quota is spent")
	}
	return false
}

// TestFleet_AMemberThatWasOutWhileTheQuotaWasSpentIsRemovedAndRejoinsAfterTheAlarmIsDisarmed fills the
// quota of a cluster, stops a member while the no-space alarm is armed, and expects the leader to
// remove it despite the alarm, to defragment and disarm once it is gone, and the member to rejoin.
func TestFleet_AMemberThatWasOutWhileTheQuotaWasSpentIsRemovedAndRejoinsAfterTheAlarmIsDisarmed(t *testing.T) {
	const quota = 8 << 20
	f := newFleet(t, fleetOpts{controls: 3, orchArgs: housekeepingArgs("60s", "5s", quota, "20s")})
	f.startOrch()
	eventually(t, "a member leads", func() bool { return f.leader(f.controls()) != 0 })
	require.True(t, f.fill(1, 40), "the writes filled the quota and etcd raised its no-space alarm: the premise of the test")

	out := f.leader(f.controls())%3 + 1
	var alive []int
	for _, i := range f.controls() {
		if i != out {
			alive = append(alive, i)
		}
	}
	f.node(out).Stop()

	var leader int
	eventually(t, "a member that answers leads", func() bool { leader = f.leader(alive); return leader != 0 })
	// A write in the seconds after the stop may time out while etcd still waits on the member; the
	// alarm is judged by the first answer that is a success or a refusal.
	var r result
	eventually(t, "the leader answers a write while the member is out", func() bool {
		r = f.orchAs(f.root, leader, "enroll-key", "create")
		return r.Err == nil || refusedForSpace(r) || f.orchdHas(leader, removedMember, orchName(out))
	})
	if !f.orchdHas(leader, removedMember, orchName(out)) {
		assert.True(t, refusedForSpace(r), "the alarm holds while the member is out: %s", r.Stdout+r.Stderr)
	}
	eventually(t, "the leader removes the member although the alarm is armed", func() bool {
		return f.orchdHas(leader, removedMember, orchName(out))
	})
	eventually(t, "the leader disarms the alarm once the member is gone and the database is free", func() bool {
		return f.orchdHas(leader, defragmented) && f.orchdHas(leader, disarmed)
	})
	eventually(t, "the two members take a write again", func() bool { return f.orchAs(f.root, leader, "enroll-key", "create").Err == nil })

	f.restart(out)
	eventually(t, "the removed member discards its member directory", func() bool { return f.orchdHas(out, discardedDir) })
	eventually(t, "the member serves again as a member of the cluster", func() bool {
		return f.orchAs(f.root, out, "host", "pending").Err == nil
	})
	// The member rejoins empty and applies the log it missed, which arms no alarm of its own: the first write is taken.
	f.must(f.orchAs(f.root, out, "enroll-key", "create"), "the rejoined member takes a write through the cluster")
}
