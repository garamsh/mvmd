// Package orchd composes one mvm-orchd member: its etcd member, leader election, inventory, groups
// and networks APIs, the Machine API on its own listener, the groups engine and the network
// reconciler, and snapshots.
package orchd

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	clientv3 "go.etcd.io/etcd/client/v3"
	"go.uber.org/zap"

	"github.com/garamsh/mvmd/lib/identity"
	"github.com/garamsh/mvmd/lib/routeapi"
	"github.com/garamsh/mvmd/orch/internal/api"
	"github.com/garamsh/mvmd/orch/internal/auth"
	"github.com/garamsh/mvmd/orch/internal/crlsync"
	"github.com/garamsh/mvmd/orch/internal/exposures"
	exposuresetcd "github.com/garamsh/mvmd/orch/internal/exposures/etcd"
	"github.com/garamsh/mvmd/orch/internal/groups"
	groupsetcd "github.com/garamsh/mvmd/orch/internal/groups/etcd"
	"github.com/garamsh/mvmd/orch/internal/groupsvc"
	"github.com/garamsh/mvmd/orch/internal/inventory"
	invetcd "github.com/garamsh/mvmd/orch/internal/inventory/etcd"
	"github.com/garamsh/mvmd/orch/internal/leader"
	"github.com/garamsh/mvmd/orch/internal/machines"
	machinesetcd "github.com/garamsh/mvmd/orch/internal/machines/etcd"
	"github.com/garamsh/mvmd/orch/internal/machineserver"
	"github.com/garamsh/mvmd/orch/internal/member"
	"github.com/garamsh/mvmd/orch/internal/netrec"
	"github.com/garamsh/mvmd/orch/internal/networks"
	netetcd "github.com/garamsh/mvmd/orch/internal/networks/etcd"
	"github.com/garamsh/mvmd/orch/internal/ratelimit"
	"github.com/garamsh/mvmd/orch/internal/restore"
	"github.com/garamsh/mvmd/orch/internal/routes"
	routesetcd "github.com/garamsh/mvmd/orch/internal/routes/etcd"
	"github.com/garamsh/mvmd/orch/internal/snapshot"
	"github.com/garamsh/mvmd/orch/internal/trust"
)

// DefaultLeaderTTL is the lease of the leader: a stopped leader is replaced within about this long.
const DefaultLeaderTTL = 10 * time.Second

// Config is one member's settings.
type Config struct {
	member.Config
	// Listen is the API's address.
	Listen string
	// MachineAPIListen is the Machine API's address, and MachineZone the zone its stable names are
	// under. The Machine API is served only when both are set.
	MachineAPIListen string
	MachineZone      string
	// ForbiddenPrefixes are the prefixes no Machine reaches, --forbidden-prefix: a create whose
	// egress rule overlaps one is 422 egress-forbidden (ADR 0088, MA-54).
	ForbiddenPrefixes []netip.Prefix
	// ClientCA verifies the certificates of the API's and the Machine API's callers, with CAStore,
	// the re-signings of its authorities the member has taken since (naru ADR 0123), when it is set.
	ClientCA string
	CAStore  string
	// HostAuthority, when set, is the file the member keeps its signer's host authority in, which
	// the API, not the Machine API, verifies its callers against beside ClientCA and CAStore (ADR
	// 0097). The member reads it from Deps.Authorities at start and every HostAuthorityInterval,
	// DefaultHostAuthorityInterval when zero.
	HostAuthority         string
	HostAuthorityInterval time.Duration
	// TrustPools are the member's pools of authorities by the flag that names them, each its files
	// as trust.Config reads them. The member warns of each that ends within a year (naru ADR 0121);
	// none warns of none.
	TrustPools map[string][]string
	// SnapshotDir holds the sealed snapshots; SnapshotInterval and SnapshotKeep default to every
	// 6 hours and 8 files.
	SnapshotDir      string
	SnapshotInterval time.Duration
	SnapshotKeep     int
	LeaderTTL        time.Duration
	// CRLSyncInterval is how often the member syncs the revocation list; it defaults to
	// crlsync.DefaultInterval.
	CRLSyncInterval time.Duration
	// GroupInterval is the pause between the groups engine's passes; it defaults to groups.DefaultInterval.
	GroupInterval time.Duration
	// NetworkInterval is the pause between the network reconciler's passes; it defaults to
	// netrec.DefaultInterval.
	NetworkInterval time.Duration
	// MachineInterval is the pause between the Machine reconciler's passes; it defaults to
	// machines.DefaultInterval. HostReserve is what each host keeps for itself, apart from what the
	// reconciler places, taken as given.
	MachineInterval time.Duration
	HostReserve     machines.Reserve
	Limits          inventory.Config
	// Restore, when the data directory holds no etcd member, starts no etcd: the member serves only
	// PUT /v1/restore until a snapshot is restored into it. With a member in the directory it is
	// ignored.
	Restore bool
}

// Deps are the parts the binary's main chooses.
type Deps struct {
	Signer inventory.Signer
	// Credentials is the signer a caller registers and renews through on the Machine API.
	Credentials machineserver.Credentials
	// HostCredentials is the signer a host renews its certificate through (naru ADR 0122).
	HostCredentials api.HostCredentials
	// PersonCredentials is the signer a person renews its certificate through (naru ADR 0124).
	PersonCredentials api.PersonCredentials
	Auth              auth.Authenticator
	Sealer            snapshot.Sealer
	// CRL is the revocation list in force, which the routing push gives the proxies with the
	// authorities they check callers against. Without it no caller-only route is pushed.
	CRL func(ctx context.Context) (*identity.CRL, error)
	// NewHosts returns the engine's view of the hosts, given the inventory it reads them from. With
	// it the leader runs the groups engine; without it, and without a Reconciler, no group is
	// reconciled.
	NewHosts func(inv inventory.Service) groups.Hosts
	// NewNetworkHosts returns the network reconciler's view of the hosts. With it the leader runs
	// the network reconciler beside the groups engine; without it no host is told its networks.
	NewNetworkHosts func(inv inventory.Service) netrec.Hosts
	// NewExposureHosts returns the exposures' view of the hosts. With it the API serves address
	// pools and exposures, and the leader keeps each exposure's lease on a host renewed; without it
	// those endpoints answer 501.
	NewExposureHosts func(inv inventory.Service) ExposureHosts
	// NewPrefixHosts returns the recorder's view of the hosts' Machine prefixes. With it the leader
	// records each admitted host's prefixes beside the groups engine; without it none is recorded, and
	// the admission of a joined host waits for every admitted host's prefix.
	NewPrefixHosts func(inv inventory.Service) inventory.PrefixHosts
	// NewMachineHosts returns the Machine reconciler's view of the hosts. With it the leader places
	// the Machine API's Machines on hosts and runs them there, and every member reaches their
	// guests; without it every Machine stays pending.
	NewMachineHosts func(inv inventory.Service) machines.Hosts
	// NewRouteHosts returns the routing push's view of the hosts. With it the leader pushes the
	// routing table to every host that reports a proxy, and a Machine's delete waits for the proxies
	// to stop forwarding to its address; without it no table is pushed and a delete does not wait.
	NewRouteHosts func(inv inventory.Service) routes.Hosts
	// NewTrustHosts returns the hosts as the leader reads when each host's pool of authorities ends
	// (naru ADR 0121). With it the leader warns of a host's pool too; without it, of the members' alone.
	NewTrustHosts func(inv inventory.Service) trust.Hosts
	// BootSets, with NewBootSetHosts, turns on the adding of the boot sets the groups' node
	// versions need to the hosts that lack them. The leader runs it beside the groups engine.
	BootSets        groups.ReleaseStore
	NewBootSetHosts func(inv inventory.Service) groups.BootSetHosts
	// Reconciler replaces the groups engine, for a test of the leader seam.
	Reconciler Reconciler
	Clock      inventory.Clock
	Log        *slog.Logger
	// CRLPeer, with RevocationKey, turns on the sync of the revocation list between the signers: it
	// is the local signer. Without it the list is not synced.
	CRLPeer       crlsync.Peer
	RevocationKey ed25519.PublicKey
	// Metrics is the registry the API's request counter is registered on; nil counts none.
	Metrics prometheus.Registerer
	// Renewal, when set, runs beside the API until the member stops: the check that renews the
	// member's certificate and takes its authorities' re-signings (naru ADR 0123).
	Renewal Runner
	// Authorities is the local signer's GET /v1/ca, which Config.HostAuthority is taken from and
	// RevocationKey verifies.
	Authorities AuthoritySource
}

// Runner is what runs until its context ends.
type Runner interface {
	Run(ctx context.Context)
}

// ExposureHosts is what the exposures need of the hosts: a lease on an address, and the addresses
// of the microVMs a backend may be.
type ExposureHosts interface {
	exposures.Hosts
	exposures.Members
}

// Orchd is a running member.
type Orchd struct {
	metrics *api.Metrics
	// clients is the pool the Machine API verifies its callers against and the proxies are told.
	clients *identity.FilePool
	name    string
	addr    string
	leading atomic.Bool
	// term is the context of the current leadership, which carries its fencing token.
	term   atomic.Pointer[context.Context]
	cancel context.CancelFunc
	wg     sync.WaitGroup
	log    *slog.Logger
	cfg    Config
	deps   Deps
	runCtx context.Context
	// handler is the API's current handler: the one that waits for a restore, then the full one.
	handler atomic.Pointer[handlerBox]
	// machineHandler is the Machine API's, which answers 503 until the member has its data, and
	// machineAddr its address, empty when the member serves no Machine API.
	machineHandler atomic.Pointer[handlerBox]
	machineAddr    string
	restoring      atomic.Bool
	// mu guards member and stopped, so a restore that finishes after Stop starts nothing.
	mu      sync.Mutex
	member  *member.Member
	stopped bool
}

// handlerBox lets an atomic pointer hold an http.Handler.
type handlerBox struct{ http.Handler }

// Start runs the member and returns once its etcd has a quorum and its API listens. A member
// started with Restore over an empty data directory returns once its API listens and runs etcd when
// a snapshot has been restored into it.
func Start(ctx context.Context, c Config, d Deps) (*Orchd, error) {
	if c.LeaderTTL == 0 {
		c.LeaderTTL = DefaultLeaderTTL
	}
	if c.SnapshotInterval == 0 {
		c.SnapshotInterval = snapshot.DefaultInterval
	}
	pair, callers, clients, callersCA, err := serverTLS(c)
	if err != nil {
		return nil, err
	}
	var hostCA *hostAuthority
	if c.HostAuthority != "" {
		if d.Authorities == nil || d.RevocationKey == nil {
			return nil, errors.New("a host authority file needs the signer's authorities and the revocation key")
		}
		hostCA = &hostAuthority{src: d.Authorities, key: d.RevocationKey, file: c.HostAuthority, log: d.Log}
		// The API trusts what the file holds from its first handshake: what this take wrote,
		// or else what an earlier run's did.
		hostCA.report(hostCA.take(ctx))
	}
	// A joined host's mvm-hostd trusts the authority orch's callers' certificates chain to.
	c.Limits.OrchCA = string(callersCA)
	if d.RevocationKey != nil {
		// A joined host is also told the key that signs the list, to check its clients against it.
		if c.Limits.RevocationPublicKey, err = identity.EncodeRevocationPublic(d.RevocationKey); err != nil {
			return nil, err
		}
	}
	awaitRestore := c.Restore && !member.HasData(c.DataDir)
	if c.Restore && !awaitRestore {
		d.Log.Warn("--restore ignored: the data directory holds a member", "data_dir", c.DataDir)
	}
	var m *member.Member
	if awaitRestore {
		if err := c.restoreConfig().Check(); err != nil {
			return nil, err
		}
	} else if m, err = member.Start(ctx, c.Config); err != nil {
		return nil, err
	}
	l, err := tls.Listen("tcp", c.Listen, api.TLSConfig(pair, callers))
	if err != nil {
		if m != nil {
			m.Close()
		}
		return nil, err
	}
	var machineL net.Listener
	if c.MachineAPIListen != "" && c.MachineZone != "" {
		if machineL, err = tls.Listen("tcp", c.MachineAPIListen, machineserver.TLSConfig(pair, clients)); err != nil {
			_ = l.Close()
			if m != nil {
				m.Close()
			}
			return nil, err
		}
	} else {
		d.Log.Warn("no machine zone or machine API address: the Machine API is not served")
	}
	runCtx, cancel := context.WithCancel(context.Background())
	var metrics *api.Metrics
	if d.Metrics != nil {
		metrics = api.NewMetrics(d.Metrics)
	}
	o := &Orchd{metrics: metrics, clients: clients, name: c.Name, addr: l.Addr().String(), cancel: cancel, log: d.Log, cfg: c, deps: d, runCtx: runCtx}
	o.machineHandler.Store(&handlerBox{machineserver.Unavailable("this orch member waits for its data")})
	if awaitRestore {
		o.handler.Store(&handlerBox{api.NewRestoring(api.RestoreDeps{Restorer: o, Auth: d.Auth, Metrics: o.metrics, Log: d.Log})})
	} else {
		o.assemble(m)
	}
	o.wg.Go(func() {
		if err := api.Serve(runCtx, l, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { o.handler.Load().ServeHTTP(w, r) }), api.ReadTimeout, api.WriteTimeout); err != nil {
			d.Log.Error("api stopped", "err", err.Error())
		}
	})
	if d.Renewal != nil {
		o.wg.Go(func() {
			d.Renewal.Run(runCtx)
		})
	}
	if hostCA != nil {
		o.wg.Go(func() {
			hostCA.run(runCtx, cmp.Or(c.HostAuthorityInterval, DefaultHostAuthorityInterval))
		})
	}
	if machineL != nil {
		o.machineAddr = machineL.Addr().String()
		o.wg.Go(func() {
			if err := api.Serve(runCtx, machineL, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { o.machineHandler.Load().ServeHTTP(w, r) }), machineserver.ReadTimeout, machineserver.WriteTimeout); err != nil {
				d.Log.Error("machine api stopped", "err", err.Error())
			}
		})
	}
	return o, nil
}

func (c Config) restoreConfig() restore.Config {
	return restore.Config{Name: c.Name, DataDir: c.DataDir, PeerURL: c.PeerURL, InitialCluster: c.InitialCluster}
}

// Restore restores the plain snapshot in r into a member that waits for one, starts etcd on it and
// brings the member up. Only one restore is ever made; a failed one that left nothing behind may be
// sent again.
func (o *Orchd) Restore(ctx context.Context, r io.Reader, sha256Hex string) error {
	if !o.restoring.CompareAndSwap(false, true) {
		return api.ErrRestored
	}
	if err := restore.Apply(o.cfg.restoreConfig(), r, sha256Hex, zap.NewNop()); err != nil {
		o.restoring.Store(false)
		return err
	}
	m, err := member.Start(ctx, o.cfg.Config)
	if err != nil {
		return fmt.Errorf("start etcd on the restored data: %w", err)
	}
	if !o.assemble(m) {
		m.Close()
		return errors.New("the member is stopping")
	}
	o.log.Info("restored a snapshot", "member", o.name)
	return nil
}

// assemble builds the services over m, starts what runs beside the API and switches the API to
// them. It reports false when the member has been stopped.
func (o *Orchd) assemble(m *member.Member) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.stopped {
		return false
	}
	c, d := o.cfg, o.deps
	o.member = m
	taker := &snapshot.Taker{Source: snapshot.ClientSource(m.Client()), Sealer: d.Sealer, Dir: c.SnapshotDir, Keep: c.SnapshotKeep, Now: d.Clock.Now, Log: d.Log}
	invStore := invetcd.New(m.Client())
	svc := inventory.NewService(invStore, addressSpace{networks: netetcd.New(m.Client()), pools: exposuresetcd.New(m.Client())}, d.Signer, d.Clock, c.Limits)
	groupStore := groupsetcd.New(m.Client())
	// The engine and the leader's own inventory writes go through the guard of the leader's term;
	// the API keeps the plain client, since any member serves an operator's write (naru ADR 0071).
	leaderKV := leader.Guard(m.Client())
	leaderInv := invetcd.New(leaderKV)
	var hosts groups.Hosts
	if d.NewHosts != nil {
		hosts = d.NewHosts(svc)
	}
	if d.Reconciler == nil && hosts != nil {
		d.Reconciler = groups.New(groups.Config{
			Hosts: hosts, Store: groupsetcd.New(leaderKV), Clock: groupClock{d.Clock}, Events: groupsetcd.NewEvents(leaderInv), Interval: c.GroupInterval,
		})
	}
	networkStore := netetcd.New(m.Client())
	var reconcilers []Reconciler
	if d.Reconciler != nil {
		reconcilers = append(reconcilers, d.Reconciler)
	}
	if d.NewNetworkHosts != nil {
		reconcilers = append(reconcilers, netrec.New(netrec.Config{Hosts: d.NewNetworkHosts(svc), Networks: networkStore, Interval: c.NetworkInterval, Log: d.Log,
			MeshPool: func(ctx context.Context) (netip.Prefix, error) { return inventory.MeshPool(ctx, invStore) }}))
	}
	if d.NewPrefixHosts != nil {
		reconcilers = append(reconcilers, inventory.NewRecorder(leaderInv, d.NewPrefixHosts(svc), d.Clock, c.NetworkInterval, d.Log))
	}
	var exposureSvc api.Exposures
	if d.NewExposureHosts != nil {
		eh := d.NewExposureHosts(svc)
		exposureSvc = exposures.New(exposuresetcd.New(m.Client()), networkStore, eh, invStore, invStore, d.Clock)
		reconcilers = append(reconcilers, exposures.NewReconciler(exposures.Config{
			Hosts: eh, Exposures: exposuresetcd.New(leaderKV), Networks: networkStore, Events: invStore, Clock: d.Clock, Log: d.Log,
		}))
	}
	if d.BootSets != nil && d.NewBootSetHosts != nil {
		reconcilers = append(reconcilers, groups.NewBootSets(groups.BootSetConfig{
			Hosts: d.NewBootSetHosts(svc), Store: groupsetcd.New(leaderKV), Releases: d.BootSets, Clock: groupClock{d.Clock},
			Events: groupsetcd.NewEvents(leaderInv), Interval: c.GroupInterval, Log: d.Log,
		}))
	}
	machineStore := machinesetcd.New(m.Client())
	var machineHosts machines.Hosts
	var guests machines.Guests
	if d.NewMachineHosts != nil {
		machineHosts = d.NewMachineHosts(svc)
		guests = machineHosts
	}
	machineSvc := machines.NewService(machineStore, d.Clock, c.MachineZone, guests, c.ForbiddenPrefixes)
	var gate machines.Routes
	if d.NewRouteHosts != nil {
		push := routes.New(routes.Config{
			Source: machineStore, Hosts: d.NewRouteHosts(svc), Acks: routesetcd.New(leaderKV), Zone: c.MachineZone, Clock: d.Clock,
			Interval: cmp.Or(c.NetworkInterval, netrec.DefaultInterval), Fleet: leaderInv, Log: d.Log,
			Wake:        func(ctx context.Context) <-chan struct{} { return machinesetcd.WatchRouting(ctx, m.Client(), d.Log) },
			CallerTrust: callerTrust(o.clients, d.CRL),
		})
		reconcilers, gate = append(reconcilers, push), push
	}
	if d.NewTrustHosts != nil {
		reconcilers = append(reconcilers, trust.New(trust.Config{Hosts: d.NewTrustHosts(svc), Events: leaderInv, Clock: d.Clock, Log: d.Log}))
	}
	if machineHosts != nil {
		reconcilers = append(reconcilers, machines.NewReconciler(machines.ReconcilerConfig{
			Store: machinesetcd.New(leaderKV), Hosts: machineHosts, Clock: d.Clock, Interval: c.MachineInterval, Reserve: c.HostReserve,
			Wake:  func(ctx context.Context) <-chan struct{} { return machinesetcd.Watch(ctx, m.Client(), d.Log) },
			Fleet: leaderInv, Log: d.Log,
			MeshPool: func(ctx context.Context) (netip.Prefix, error) { return inventory.MeshPool(ctx, invStore) },
			Routes:   gate,
		}))
	}
	limits := c.Limits.WithDefaults()
	serveMachines := machineserver.New(machineserver.Deps{Machines: machineSvc, Auth: d.Auth, Credentials: d.Credentials,
		Sources:       ratelimit.New(d.Clock, limits.SourceRate, limits.SourceBurst),
		Registrations: ratelimit.New(d.Clock, registrationRate, registrationBurst), Log: d.Log})
	if !o.claimZone(machineStore, serveMachines) {
		o.wg.Go(func() {
			for !o.claimZone(machineStore, serveMachines) {
				select {
				case <-o.runCtx.Done():
					return
				case <-time.After(time.Second):
				}
			}
		})
	}
	o.handler.Store(&handlerBox{api.New(api.Deps{Inventory: svc, Machines: machineSvc, Exposures: exposureSvc, Groups: groupsvc.New(groupStore, hosts, invStore, d.Clock), Networks: networks.New(networkStore, groupStore, exposuresetcd.New(m.Client()), invStore, invStore, d.Clock), Signer: d.Signer, HostCredentials: d.HostCredentials, PersonCredentials: d.PersonCredentials, Auth: d.Auth, Snapshots: taker, Metrics: o.metrics, Log: d.Log})})

	o.wg.Add(4)
	go func() {
		defer o.wg.Done()
		if len(c.TrustPools) == 0 {
			return
		}
		_ = trust.New(trust.Config{Member: c.Name, Pools: c.TrustPools, Events: invStore, Clock: d.Clock, Log: d.Log}).Run(o.runCtx)
	}()
	go func() {
		defer o.wg.Done()
		if d.Sealer == nil {
			d.Log.Warn("no recovery public key: scheduled snapshots are off")
			return
		}
		taker.Run(o.runCtx, c.SnapshotInterval)
	}()
	go func() {
		defer o.wg.Done()
		if d.CRLPeer == nil {
			d.Log.Warn("no revocation list peer: the signers' lists are not synced")
			return
		}
		(&crlsync.Syncer{Store: crlsync.EtcdStore{Client: m.Client()}, Peer: d.CRLPeer, Key: d.RevocationKey, Interval: c.CRLSyncInterval, Log: d.Log, Events: invStore, Now: d.Clock.Now}).Run(o.runCtx)
	}()
	go func() {
		defer o.wg.Done()
		leader.Run(o.runCtx, m.Client(), c.Name, c.LeaderTTL, d.Log, o.lead(d, reconcilers, func(ctx context.Context) { dropStoredConfigs(ctx, d, leaderInv) }))
	}()
	return true
}

// registrationRate and registrationBurst bound the caller registrations a member passes to its
// signer from every source together, per second and at once: a registration is an operator's
// rare act, and each costs the signer a signature and a revocation list.
const (
	registrationRate  = 1
	registrationBurst = 30
)

// zoneWait bounds one attempt to read or claim the cluster's machine zone.
const zoneWait = 5 * time.Second

// claimZone gives the Machine API listener its handler by the cluster's zone, since every member is
// started with the same --machine-zone (machines.md §The API). A member started with the zone the
// cluster records, or the first to record one, serves serve. A member started with another zone
// answers 503 and logs why, so it never names a Machine under a second zone. A member started with
// none serves no Machine API, and logs when the cluster has a zone. It reports false when etcd did
// not answer, and the listener keeps answering 503.
func (o *Orchd) claimZone(store *machinesetcd.Store, serve http.Handler) bool {
	ctx, cancel := context.WithTimeout(o.runCtx, zoneWait)
	defer cancel()
	own := o.cfg.MachineZone
	zone, err := store.ClaimZone(ctx, own)
	switch {
	case err != nil:
		o.log.Warn("reading the cluster's machine zone failed; trying again", "err", err.Error())
		return false
	case own == "":
		if zone != "" {
			o.log.Error("the cluster serves the Machine API, and this member, started without --machine-zone, serves none", "cluster_zone", zone)
		}
	case zone != own:
		o.log.Error("refusing to serve the Machine API: this member's machine zone is not the cluster's", "zone", own, "cluster_zone", zone)
		o.machineHandler.Store(&handlerBox{machineserver.Unavailable(fmt.Sprintf("this orch member's machine zone %s is not the cluster's %s", own, zone))})
	default:
		o.machineHandler.Store(&handlerBox{serve})
	}
	return true
}

// groupClock gives the engine the deployment's clock and real waits.
type groupClock struct{ inventory.Clock }

func (groupClock) After(d time.Duration) <-chan time.Time { return time.After(d) }

// dropStoredConfigs is the one-shot migration naru ADR 0066 asks of a new leader: host records written
// before it carry a naru.yaml with the profile's credential in it, and the rewrite drops it. It is
// idempotent, so a leader that finds nothing to do says nothing; one that fails tries again a few
// times, and the next leader runs it if all fail.
func dropStoredConfigs(ctx context.Context, d Deps, store inventory.Store) {
	for attempt := range 3 {
		n, err := store.DropStoredConfigs(ctx)
		if err == nil {
			if n > 0 {
				d.Log.Info("dropped the stored host configuration from host records", "records", n)
			}
			return
		}
		d.Log.Error("dropping the stored host configuration failed", "err", err.Error(), "attempt", attempt+1)
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
}

// lead is what the leader does: note itself, run onLead, then run the reconcilers until leadership
// ends. onLead runs before the reconcilers start.
func (o *Orchd) lead(d Deps, reconcilers []Reconciler, onLead func(context.Context)) func(context.Context) {
	return func(ctx context.Context) {
		o.leading.Store(true)
		o.term.Store(&ctx)
		defer o.leading.Store(false)
		d.Log.Info("leading", "member", o.name)
		onLead(ctx)
		var wg sync.WaitGroup
		for _, r := range reconcilers {
			wg.Go(func() {
				o.keepRunning(ctx, d, r)
			})
		}
		wg.Wait()
		<-ctx.Done()
	}
}

// keepRunning runs the reconciler again after a failure, while the member still leads.
func (o *Orchd) keepRunning(ctx context.Context, d Deps, r Reconciler) {
	for ctx.Err() == nil {
		if err := r.Run(ctx); err != nil && ctx.Err() == nil {
			d.Log.Error("reconciler failed", "err", err.Error())
			select {
			case <-ctx.Done():
			case <-time.After(time.Second):
			}
		}
	}
}

// serverTLS is the pair the API and the Machine API present, the pool the API verifies callers
// against, the pool the Machine API does, and the PEM of ClientCA, the authority a joined host is
// told. Only the API's pool holds the signer's host authority: a host calls no other.
func serverTLS(c Config) (*identity.FilePair, *identity.FilePool, *identity.FilePool, []byte, error) {
	pair, err := identity.NewFilePair(c.Cert, c.Key)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	callers, err := identity.NewFilePool(c.ClientCA, c.CAStore, c.HostAuthority)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	clients, err := identity.NewFilePool(c.ClientCA, c.CAStore)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	pem, err := os.ReadFile(c.ClientCA)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	return pair, callers, clients, pem, nil
}

// callerTrust is what a proxy checks a caller against: the authorities this member verifies its
// callers with, and what the revocation list revokes of them. A nil crl gives none.
func callerTrust(clients *identity.FilePool, crl func(context.Context) (*identity.CRL, error)) func(context.Context) (routeapi.CallerTrust, error) {
	if crl == nil {
		return nil
	}
	return func(ctx context.Context) (routeapi.CallerTrust, error) {
		list, err := crl(ctx)
		if err != nil {
			return routeapi.CallerTrust{}, err
		}
		pem, err := clients.PEM()
		if err != nil {
			return routeapi.CallerTrust{}, err
		}
		return routeapi.CallerTrust{Authorities: string(pem), Serials: list.Serials, Revoked: list.Callers}, nil
	}
}

// Addr is the address the API listens on.
func (o *Orchd) Addr() string { return o.addr }

// MachineAPIAddr is the address the Machine API listens on, empty when the member serves none.
func (o *Orchd) MachineAPIAddr() string { return o.machineAddr }

// Etcd is the member's etcd client, for a test that reads what orch stored. It is nil while the
// member waits for a restore.
func (o *Orchd) Etcd() *clientv3.Client {
	if m := o.etcdMember(); m != nil {
		return m.Client()
	}
	return nil
}

func (o *Orchd) etcdMember() *member.Member {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.member
}

// Term returns the context of the leadership this member holds, which ends with it and carries its
// fencing token, or false while the member does not lead.
func (o *Orchd) Term() (context.Context, bool) {
	if !o.leading.Load() {
		return nil, false
	}
	if t := o.term.Load(); t != nil {
		return *t, true
	}
	return nil, false
}

// IsLeader reports whether this member currently leads.
func (o *Orchd) IsLeader() bool { return o.leading.Load() }

// Leader returns the name of the member that leads, as etcd records it.
func (o *Orchd) Leader(ctx context.Context) (string, error) {
	return leader.Current(ctx, o.Etcd())
}

// Stop ends the member and waits for its goroutines. It resigns nothing: the lease lapses.
func (o *Orchd) Stop() error {
	o.mu.Lock()
	already := o.stopped
	o.stopped = true
	m := o.member
	o.mu.Unlock()
	if already {
		return nil
	}
	o.cancel()
	o.wg.Wait()
	if m != nil {
		m.Close()
	}
	return nil
}

// Name is the member's name.
func (o *Orchd) Name() string { return o.name }
