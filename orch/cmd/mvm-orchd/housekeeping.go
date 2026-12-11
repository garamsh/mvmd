package main

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"go.etcd.io/etcd/api/v3/v3rpc/rpctypes"
	clientv3 "go.etcd.io/etcd/client/v3"

	"github.com/garamsh/mvmd/lib/orchapi"
	invetcd "github.com/garamsh/mvmd/orch/internal/inventory/etcd"
	"github.com/garamsh/mvmd/orch/internal/leader"
	"github.com/garamsh/mvmd/orch/internal/member"
	"github.com/garamsh/mvmd/orch/internal/orchd"
)

// housekeepEvery is the default pause between the leader's housekeeping passes.
const housekeepEvery = time.Minute

// quotaEvent is the event type of a member whose live data is over half its quota.
const quotaEvent = "etcd.quota"

// housekeep runs the leader's etcd housekeeping (naru ADR 0088) every `every` until ctx ends. A
// member that does not lead does nothing while another does, so one member at a time is defragmented
// or removed. While none leads, as while a no-space alarm refuses the election its lease, each member
// frees its own database and disarms its alarm (naru ADR 0139).
func housekeep(ctx context.Context, log *slog.Logger, o *orchd.Orchd, quota int64, departAfter, every time.Duration) {
	var kv clientv3.KV
	h := &member.Housekeeper{Quota: quota, Departure: departAfter, Now: time.Now, Log: log}
	// The fence is a write guarded by the election key, which fails once another leader holds it.
	h.Fence = func(ctx context.Context) error {
		_, err := leader.Guard(kv).Txn(ctx).Commit()
		return err
	}
	h.Report = func(ctx context.Context, name string, detail map[string]string) error {
		return invetcd.New(leader.Guard(kv)).AppendEvent(ctx, orchapi.Event{Time: time.Now(), Type: quotaEvent, Subject: name, Detail: detail})
	}
	unled := &member.Housekeeper{Quota: quota, Departure: departAfter, Now: time.Now, Log: log}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		cl := o.Etcd()
		led, ok := o.Term()
		if cl == nil || !ok {
			h.Forget()
			if cl != nil {
				if err := unledPass(ctx, unled, cl); err != nil && ctx.Err() == nil {
					log.Error("etcd housekeeping without a leader failed", "err", err.Error())
				}
			}
			continue
		}
		unled.Forget()
		h.Client, kv = cl, cl
		if err := h.Pass(led); err != nil && ctx.Err() == nil {
			log.Error("etcd housekeeping failed", "err", err.Error())
		}
	}
}

// heldTimeout bounds the question whether a member leads, which an etcd without a quorum never answers.
const heldTimeout = 10 * time.Second

// noQuorum reports whether err is how etcd answers a linearizable read it has no quorum for.
func noQuorum(err error) bool {
	return errors.Is(err, context.DeadlineExceeded) || errors.Is(err, rpctypes.ErrTimeout) || errors.Is(err, rpctypes.ErrNoLeader)
}

// unledPass runs h's Unled when no member leads.
func unledPass(ctx context.Context, h *member.Housekeeper, cl *clientv3.Client) error {
	hctx, cancel := context.WithTimeout(ctx, heldTimeout)
	held, err := leader.Held(hctx, cl)
	cancel()
	// The election loop reports a lost quorum too, and nothing here can act without one.
	if noQuorum(err) {
		h.Log.Warn("no etcd quorum, so no housekeeping without a leader", "err", err.Error())
		return nil
	}
	if err != nil {
		return err
	}
	if held {
		h.Forget()
		return nil
	}
	h.Client = cl
	return h.Unled(ctx, cl.Endpoints()[0])
}
