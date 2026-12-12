// Command mvm-orchd is one member of orch (docs/architecture/naru/orch.md): an embedded etcd, one
// elected leader, and the HTTPS API that enrolls and admits hosts. It is the composition site.
package main

import (
	"cmp"
	"context"
	"flag"
	"fmt"
	"log/slog"
	"math"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/garamsh/mvmd/lib/identity"
	"github.com/garamsh/mvmd/lib/wire"
	"github.com/garamsh/mvmd/orch/internal/auth"
	"github.com/garamsh/mvmd/orch/internal/crlsync"
	"github.com/garamsh/mvmd/orch/internal/groups"
	"github.com/garamsh/mvmd/orch/internal/groups/release"
	"github.com/garamsh/mvmd/orch/internal/hostclient"
	"github.com/garamsh/mvmd/orch/internal/inventory"
	"github.com/garamsh/mvmd/orch/internal/machines"
	"github.com/garamsh/mvmd/orch/internal/member"
	"github.com/garamsh/mvmd/orch/internal/netrec"
	"github.com/garamsh/mvmd/orch/internal/orchd"
	"github.com/garamsh/mvmd/orch/internal/renewal"
	"github.com/garamsh/mvmd/orch/internal/routes"
	"github.com/garamsh/mvmd/orch/internal/signer"
	"github.com/garamsh/mvmd/orch/internal/snapshot"
	"github.com/garamsh/mvmd/orch/internal/trust"
)

type realClock struct{}

func (realClock) Now() time.Time { return time.Now() }

func main() {
	var (
		name        = flag.String("name", "", "this member's name in the etcd cluster")
		dataDir     = flag.String("data-dir", "/var/lib/naru/orch/etcd", "etcd's data directory")
		peerURL     = flag.String("peer-url", "", "https URL this member's etcd listens on for its peers")
		clientURL   = flag.String("client-url", "", "https URL this member's etcd serves clients on")
		initial     = flag.String("initial-cluster", "", "name=peer-url,... of the members of a new cluster")
		state       = flag.String("initial-cluster-state", member.StateNew, "new, or existing when this member joins a cluster")
		join        = flag.String("join", "", "client URL of a running member: with --initial-cluster-state existing, this member adds itself to that cluster and takes --initial-cluster from it")
		restore     = flag.Bool("restore", false, "with no etcd member in --data-dir, serve only PUT /v1/restore and start etcd on the snapshot it receives")
		listen      = flag.String("listen", "0.0.0.0:7500", "address of the HTTPS API")
		machineAddr = flag.String("machine-api-addr", "0.0.0.0:"+wire.MachineAPIPort, "address of the Machine API, served only with --machine-zone")
		machineZone = flag.String("machine-zone", "", "the zone Machines' stable names m-<id>.<zone> are under, such as garam.run, where orch takes no alias; empty serves no Machine API")
		certFile    = flag.String("cert", "/var/lib/naru/orch/tls/orch.crt", "orch's certificate, followed by the authority's")
		keyFile     = flag.String("key", "/var/lib/naru/orch/tls/orch.key", "orch's key")
		caFile      = flag.String("ca", "/var/lib/naru/orch/tls/ca.crt", "the orch, operator and host authorities; orch verifies its callers against them")
		renewedCert = flag.String("renewed-cert", "/var/lib/naru/orch/renewed/orch.crt", "where the member keeps the certificate it renewed under --key, followed by the authority's, and presents it from: --cert's content until it renews; on the data disk, beside etcd-ca.pem, the authorities etcd trusts, and signer-host-ca.pem, the signer's host authority the API trusts")
		caStore     = flag.String("ca-store", "/var/lib/naru/orch/renewed/ca-store.pem", "where the member keeps the re-signings of the authorities of --ca and --host-ca it has taken, which it trusts beside them")
		sock        = flag.String("signer-socket", "/run/mvm-signer/signer.sock", "mvm-signer's unix socket")
		snapDir     = flag.String("snapshot-dir", "/var/lib/naru/orch/snapshots", "where sealed snapshots are kept")
		revoke      = flag.String("revocation-public-key", "/var/lib/naru/orch/tls/revocation.pub", "the Ed25519 public key (PKIX, PEM) that verifies the revocation list")
		recovery    = flag.String("recovery-public-key", "", "the recovery key's public half; without it no snapshot is written")
		snapEvery   = flag.Duration("snapshot-interval", snapshot.DefaultInterval, "how often a snapshot is taken")
		maxAge      = flag.Duration("revocation-max-age", identity.DefaultMaxAge, "how long a revocation list that cannot be refreshed is used before callers are refused with 503")
		crlEvery    = flag.Duration("revocation-sync-interval", crlsync.DefaultInterval, "how often the revocation list is synced between the signers")
		snapKeep    = flag.Int("snapshot-keep", snapshot.DefaultKeep, "how many snapshots are kept")
		hostCert    = flag.String("host-client-cert", "", "the certificate orch presents to the hosts' APIs; defaults to --cert")
		hostKey     = flag.String("host-client-key", "", "the key of --host-client-cert; defaults to --key")
		hostCA      = flag.String("host-ca", "", "the authority that issued the hosts' API certificates; defaults to --ca")
		groupEach   = flag.Duration("group-interval", groups.DefaultInterval, "the pause between the groups engine's passes")
		netEach     = flag.Duration("network-interval", netrec.DefaultInterval, "the pause between the network reconciler's passes")
		machineEach = flag.Duration("machine-interval", machines.DefaultInterval, "the pause between the Machine reconciler's passes")
		reserveCPU  = flag.Uint("host-reserve-cpu", uint(machines.DefaultReserve.CPU), "the CPUs each host keeps for itself, apart from the Machines placed on it")
		reserveMem  = flag.Uint64("host-reserve-memory", machines.DefaultReserve.Memory, "the memory in bytes each host keeps for itself, apart from the Machines placed on it")
		departAfter = flag.Duration("depart-after", member.DepartAfter, "how long the leader sees a member unreachable before it removes the member so that it rejoins empty")
		houseEvery  = flag.Duration("housekeeping-interval", housekeepEvery, "the pause between the leader's etcd housekeeping passes")
		etcdQuota   = flag.Int64("etcd-quota-bytes", 0, "the etcd backend quota; 0 derives it from the size of the data disk")
		etcdKeep    = flag.String("etcd-compaction-retention", "", "how much history etcd keeps, as a duration; empty keeps "+member.CompactionRetention)
		bsStore     = flag.String("boot-set-store", "", "https URL or directory of the release assets the Node boot sets are added from; empty adds none")
		bsRoot      = flag.String("boot-set-trust-root", "", "the Sigstore trusted_root.json that verifies a release; defaults to the public-good root built in")
		bsIdentity  = flag.String("boot-set-identity", release.DefaultIdentity, "the certificate identity a release is signed by; a trailing * is a prefix of at least https://github.com/<owner>/<repo>/; \"{version}\" is the version asked for; the default is the release workflow of garamsh/naru at that version's tag; empty is an error")
		bsIssuer    = flag.String("boot-set-issuer", release.DefaultIssuer, "the OIDC issuer of the certificate a release is signed with")
		metricsAddr = flag.String("metrics-addr", "", "address that serves /metrics over plain HTTP; empty serves none")
	)
	var forbidden wire.ForbiddenPrefixes
	flag.Var(&forbidden, "forbidden-prefix", "a prefix no Machine reaches, such as the hosts' LAN, IPv4 or IPv6, masked: a create whose egress rule overlaps one is refused egress-forbidden (ADR 0088); repeated; each host's --forbidden-prefix holds it too")
	flag.Parse()
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	slog.SetDefault(log)
	if err := run(log, runFlags{
		name: *name, dataDir: *dataDir, peerURL: *peerURL, clientURL: *clientURL, initial: *initial, state: *state, join: *join, restore: *restore,
		listen: *listen, cert: *certFile, key: *keyFile, ca: *caFile, renewedCert: *renewedCert, caStore: *caStore, sock: *sock,
		snapDir: *snapDir, revoke: *revoke, recovery: *recovery, snapEvery: *snapEvery, snapKeep: *snapKeep, maxAge: *maxAge, crlEvery: *crlEvery,
		hostCert: *hostCert, hostKey: *hostKey, hostCA: *hostCA, groupEach: *groupEach, netEach: *netEach, departAfter: *departAfter, houseEvery: *houseEvery, quota: *etcdQuota, keep: *etcdKeep, metricsAddr: *metricsAddr,
		machineAddr: *machineAddr, machineZone: *machineZone, machineEach: *machineEach, forbidden: forbidden,
		reserve:  machines.Reserve{CPU: uint32(min(*reserveCPU, math.MaxUint32)), Memory: *reserveMem},
		bootSets: release.Config{Location: *bsStore, TrustRoot: *bsRoot, Identity: *bsIdentity, Issuer: *bsIssuer},
	}); err != nil {
		log.Error("mvm-orchd stopped", "err", err.Error())
		os.Exit(1)
	}
}

type runFlags struct {
	name, dataDir, peerURL, clientURL, initial, state, listen    string
	cert, key, ca, sock, snapDir, revoke, recovery               string
	renewedCert, caStore                                         string
	snapEvery, maxAge, crlEvery, groupEach, netEach, machineEach time.Duration
	reserve                                                      machines.Reserve
	departAfter, houseEvery                                      time.Duration
	quota                                                        int64
	keep                                                         string
	hostCert, hostKey, hostCA                                    string
	snapKeep                                                     int
	metricsAddr                                                  string
	machineAddr, machineZone                                     string
	forbidden                                                    []netip.Prefix
	join                                                         string
	restore                                                      bool
	bootSets                                                     release.Config
}

func run(log *slog.Logger, f runFlags) error {
	required := map[string]string{"name": f.name, "peer-url": f.peerURL, "client-url": f.clientURL}
	if f.join == "" {
		required["initial-cluster"] = f.initial
	}
	for flagName, v := range required {
		if v == "" {
			return fmt.Errorf("--%s is required", flagName)
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	sg := signer.New(f.sock)
	revokeKey, err := readRevocationKey(f.revoke)
	if err != nil {
		return err
	}
	revocations := newRevocations(sg, revokeKey, f.maxAge, log)
	authn := auth.Revocations{List: revocations}
	sealer, err := newSealer(f.recovery)
	if err != nil {
		return err
	}
	renew := renewal.Config{
		FirstCert: f.cert, Key: f.key, CertFile: f.renewedCert, CA: f.ca, Store: f.caStore,
		EtcdCA: filepath.Join(filepath.Dir(f.renewedCert), "etcd-ca.pem"), Signer: sg, Revocations: revocations, Log: log,
	}
	if f.hostCA != f.ca {
		renew.HostCA = f.hostCA
	}
	if err := renewal.Prepare(ctx, renew); err != nil {
		return fmt.Errorf("choose the member's certificate: %w", err)
	}
	hostCert, hostKey := hostPair(f)
	hostHTTP, err := newHostHTTP(hostCert, hostKey, cmp.Or(f.hostCA, f.ca), f.caStore)
	if err != nil {
		return err
	}
	bootSets, err := newBootSets(f.bootSets)
	if err != nil {
		return err
	}
	var reg *prometheus.Registry
	var registerer prometheus.Registerer
	if f.metricsAddr != "" {
		reg = newRegistry(f.name)
		registerer = reg
	}
	mcfg := member.Config{
		Name: f.name, DataDir: f.dataDir, PeerURL: f.peerURL, ClientURL: f.clientURL,
		InitialCluster: f.initial, State: f.state, Join: f.join, Cert: f.renewedCert, Key: f.key, CA: renew.EtcdCA, Log: log,
		QuotaBytes: f.quota, CompactionRetention: f.keep,
	}
	quota, err := mcfg.BackendQuota()
	if err != nil {
		return err
	}
	o, err := orchd.Start(ctx, orchd.Config{
		Config: mcfg,
		Listen: f.listen, MachineAPIListen: f.machineAddr, MachineZone: f.machineZone, ForbiddenPrefixes: f.forbidden, ClientCA: f.ca, CAStore: f.caStore, HostAuthority: filepath.Join(filepath.Dir(f.renewedCert), "signer-host-ca.pem"), TrustPools: trustPools(f.ca, f.hostCA, f.caStore, renew.EtcdCA), SnapshotDir: f.snapDir, SnapshotInterval: f.snapEvery, SnapshotKeep: f.snapKeep, CRLSyncInterval: f.crlEvery,
		GroupInterval: f.groupEach, NetworkInterval: f.netEach, MachineInterval: f.machineEach, HostReserve: f.reserve, Restore: f.restore,
	}, orchd.Deps{
		Signer: sg, Credentials: sg, HostCredentials: sg, PersonCredentials: sg, Authorities: sg, Auth: authn, Sealer: sealer, Clock: realClock{}, Log: log, CRLPeer: sg, RevocationKey: revokeKey, Metrics: registerer,
		Renewal:        renewal.New(renew),
		CRL:            revocations.Current,
		NewHosts:       func(inv inventory.Service) groups.Hosts { return hostclient.New(inv, hostHTTP, revocations) },
		NewPrefixHosts: func(inv inventory.Service) inventory.PrefixHosts { return hostclient.New(inv, hostHTTP, revocations) },
		NewMachineHosts: func(inv inventory.Service) machines.Hosts {
			return hostclient.NewMachineHosts(inv, hostHTTP, revocations)
		},
		BootSets:        bootSets,
		NewBootSetHosts: func(inv inventory.Service) groups.BootSetHosts { return hostclient.New(inv, hostHTTP, revocations) },
		NewNetworkHosts: func(inv inventory.Service) netrec.Hosts {
			return hostclient.NewNetHosts(inv, hostclient.DialNetAPI(hostHTTP, revocations))
		},
		NewExposureHosts: func(inv inventory.Service) orchd.ExposureHosts {
			return hostclient.NewExposureHosts(inv, hostclient.DialExposureAPI(hostHTTP, revocations))
		},
		NewRouteHosts: func(inv inventory.Service) routes.Hosts {
			return hostclient.NewRouteHosts(inv, hostclient.DialRouteAPI(hostHTTP, revocations))
		},
		NewTrustHosts: func(inv inventory.Service) trust.Hosts {
			return hostclient.NewRouteHosts(inv, hostclient.DialRouteAPI(hostHTTP, revocations))
		},
	})
	if err != nil {
		return err
	}
	go housekeep(ctx, log, o, quota, f.departAfter, f.houseEvery)
	if reg != nil {
		go serveMetrics(ctx, log, f.metricsAddr, reg)
	}
	log.Info("mvm-orchd serving", "member", f.name, "api", o.Addr())
	<-ctx.Done()
	return o.Stop()
}

// hostPair is the pair orch presents to the hosts' APIs: its own, as it renews it, when
// --host-client-cert and --host-client-key are absent or name --cert and --key, as init gives
// them, and the operator's other pair as it stands otherwise.
func hostPair(f runFlags) (cert, key string) {
	cert, key = cmp.Or(f.hostCert, f.cert), cmp.Or(f.hostKey, f.key)
	if cert == f.cert && key == f.key {
		cert = f.renewedCert
	}
	return cert, key
}

// trustPools are the member's pools of authorities by flag, each read with the store: --ca, and
// --host-ca when it names another file. etcd-ca is the file etcd trusts, which etcd reads once, at
// start: it stops trusting an authority when the pool does, unless the member is restarted after
// the store took the re-signing (naru ADR 0123).
func trustPools(ca, hostCA, store, etcdCA string) map[string][]string {
	pools := map[string][]string{"ca": {ca, store}, "etcd-ca": {etcdCA}}
	if hostCA != "" && hostCA != ca {
		pools["host-ca"] = []string{hostCA, store}
	}
	return pools
}

// newBootSets is the store the boot sets are added from, or nil when none is set. A store whose
// identity or trust root cannot be built is an error at start and not a store that trusts its releases.
func newBootSets(c release.Config) (groups.ReleaseStore, error) {
	if c.Location == "" {
		return nil, nil
	}
	return release.New(c)
}
