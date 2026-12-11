//go:build qemu_real

package tests_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"path"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/mvmd/lib/machineapi"
	"github.com/garamsh/mvmd/lib/orchapi"
	"github.com/garamsh/mvmd/lib/wire"
	"github.com/garamsh/mvmd/tooling/qemu/internal/fixture"
	"github.com/garamsh/mvmd/tooling/qemu/internal/node"
	"github.com/garamsh/mvmd/tooling/qemu/internal/route"
	"github.com/garamsh/mvmd/tooling/qemu/internal/seed"
)

// The Machines scenarios (#389, goal #378): a use drives the Machine API through machineapi.Client
// alone, as the caller naructl caller credential issued, on a fleet of one control Node and two
// proxy hosts. Its Machine has a volume and an http service, and the client on the LAN, the test host
// through node 1's route to the management network, reaches it through the proxy exposure's address
// by its stable name and its alias, under the proxies' zone.
const (
	machineZone   = "m.naru94.example"
	machineCaller = "ws"
	machineName   = "ws-1"
	machineMount  = "/data"
	machineFile   = "/data/note"
	machinesMesh  = "10.99.0.8/29"
	// aliasDomain is the domain the operator grants the caller, outside the zone, where naru takes no
	// alias (naru ADR 0120).
	aliasDomain = "naru389.example"
	aliasHost   = "ws.naru389.example"
	// entryAnswer is what the test image's probe answers on 8080 at /.
	entryAnswer = "naru91-entry-answer\n"
)

// machineFleet is the fleet of the Machines scenarios with what the caller and the LAN client hold.
type machineFleet struct {
	*fleet
	ids  map[int]string
	node map[string]int
	api  *machineapi.Client
	// trust is the zone's certificate and the alias's, which the LAN client checks the proxy's by.
	trust *x509.CertPool
	alias struct{ cert, key string }
}

// newMachineFleet boots the fleet with the Machine API on, sets the host profile with a mesh pool,
// admits both hosts and grants them the proxy role, applies the proxy exposure, has root issue the
// caller's pair, and creates the Machine through the client. It returns once the Machine runs and
// answers by its stable name through the exposure's address.
func newMachineFleet(t *testing.T) *machineFleet {
	t.Helper()
	zoneCert, zoneKey := zonePair(t)
	f := newFleet(t, fleetOpts{harnessHosts: true, controls: 1, hosts: 2, vmMiB: 1024,
		forward: []string{wire.MachineAPIPort, seedRoutePort},
		userData: func(c node.Config, file string) error {
			if err := withLANInterface(c, file); err != nil {
				return err
			}
			if c.Index != lanClient {
				return addProxy(file, zoneCert, zoneKey)
			}
			// The test host is on no network of the Nodes: node 1 routes its connections to the
			// management network, where the exposure's address is.
			return seed.Append(file, map[string]any{
				"name": "naru389-lanroute", "binary": path.Join(fixture.GuestRoot, "bin/naru-mvmroute"),
				"args": []string{"--listen", node.HostNICAddress + ":" + seedRoutePort, "--prefix", managementPrefix},
			}, "spec", "services")
		},
		orchExtra: func(int) map[string]any { return map[string]any{"machineZone": machineZone} },
	})
	f.startOrch()
	profile := filepath.Join(f.dir, "host-profile.yaml")
	f.must(nrun("gen", "host-profile", "--firecracker-sha256", inputs.FirecrackerSHA256,
		"--machine-pool", "10.77.0.0/16", "--mesh-pool", machinesMesh,
		"--orch-url", "https://"+nodeIP(1)+":"+orchPort, "--orch-ca-sha256", f.caSHA,
		"--host-management-prefix", managementPrefix, "--host-egress-interface", "eth0", "--host-tunnel-port", "51820",
		"--out", profile), "gen host-profile")
	f.must(f.orch("host", "profile", "set", "-f", profile), "host profile set")
	m := &machineFleet{fleet: f, ids: f.enrollAndAdmit("eu-1"), node: map[string]int{}}
	for i, id := range m.ids {
		m.node[id] = i
		f.must(f.orch("host", "grant-proxy", id), "host grant-proxy")
	}
	f.must(f.orch("network", "apply", "-f", f.networkFile(netA, prefixA)), "network apply "+netA)
	f.must(f.orch("address-pool", "apply", "-f", f.file("pool.yaml", "name: lan\ncidrs: ["+lbPool+"]\nnetworks: ["+netA+"]\n")), "address-pool apply")
	f.must(f.orch("proxy-exposure", "apply", "-f", f.file("edge-a.yaml", "id: edge-a\npool: lan\nrequestedAddress: "+edgeA+"\nports: [443, 80]\n")), "proxy-exposure apply")
	eventually(t, "a proxy host announces the exposure's address", func() bool {
		e, ok := f.proxyExposureOf("edge-a")
		return ok && e.Phase == orchapi.ExposureAnnounced && m.node[e.Host] != 0
	})

	m.trust = x509.NewCertPool()
	require.True(t, m.trust.AppendCertsFromPEM([]byte(zoneCert)))
	m.alias.cert, m.alias.key = selfSigned(t, aliasHost)
	require.True(t, m.trust.AppendCertsFromPEM([]byte(m.alias.cert)))
	m.api = m.callerClient()

	ctx := t.Context()
	_, created, err := m.api.CreateMachine(ctx, machineName, machineapi.Spec{
		Image: inputs.Image.Repository + "@" + inputs.Image.Digest, CPU: 1, MemoryBytes: 256 << 20, RootDiskBytes: 1 << 30,
		Volumes:  []machineapi.Volume{{Name: "data", SizeBytes: 64 << 20, MountPath: machineMount}},
		Services: []machineapi.Service{{Name: "web", Port: 8080, Protocol: machineapi.ServiceHTTP}},
	})
	require.NoError(t, err, "create the Machine")
	require.True(t, created, "the create made the Machine")
	running := m.awaitRunning("the Machine runs")
	require.Equal(t, machineapi.StableName(running.ID, "", machineZone), running.Status.Address.Name, "its address is its stable name in the zone")
	eventually(t, "the LAN client reaches the Machine by its stable name through the exposure", func() bool {
		return m.answers(running.Status.Address.Name)
	})
	return m
}

// callerClient has root issue the caller's pair with naructl caller credential, and returns the
// Machine API's client of node 1's orch with it.
func (m *machineFleet) callerClient() *machineapi.Client {
	t := m.t
	crt, key := filepath.Join(m.dir, "caller.crt"), filepath.Join(m.dir, "caller.key")
	m.must(nrun("caller", "credential", "--name", machineCaller, "--admin", m.root.file, "--passphrase-file", m.pass,
		"--host-ca", m.c.Root.HostCA, "--endpoint", m.c.API.Addr, "--cert-out", crt, "--key-out", key), "caller credential")
	pair, err := tls.LoadX509KeyPair(crt, key)
	require.NoError(t, err)
	pool := x509.NewCertPool()
	require.True(t, pool.AppendCertsFromPEM([]byte(m.orchCA)))
	hc := &http.Client{Timeout: time.Minute, Transport: &http.Transport{TLSClientConfig: &tls.Config{
		Certificates: []tls.Certificate{pair}, RootCAs: pool, MinVersion: tls.VersionTLS13,
	}}}
	api, err := machineapi.New("https://"+m.forward(1, wire.MachineAPIPort), hc)
	require.NoError(t, err)
	return api
}

// selfSigned is a throwaway certificate for name and its key, PEM.
func selfSigned(t *testing.T, name string) (cert, key string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	require.NoError(t, err)
	kd, err := x509.MarshalPKCS8PrivateKey(k)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}))
}

// answers reports whether the Machine answers the LAN client at name: an HTTPS request through
// node 1's route to the exposure's address on 443, with name as its SNI and Host, on a connection
// of its own.
func (m *machineFleet) answers(name string) bool {
	via := m.c.Forwards[m.c.Nodes[lanClient-1].Name][seedRoutePort]
	cl := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			return route.Dial(via, net.JoinHostPort(edgeA, "443"))
		},
		TLSClientConfig: &tls.Config{RootCAs: m.trust, MinVersion: tls.VersionTLS12},
	}}
	resp, err := cl.Get("https://" + name + "/")
	if err != nil {
		return false
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	return err == nil && resp.StatusCode == http.StatusOK && string(b) == entryAnswer
}

// awaitRunning waits for the caller to see the Machine running, and returns it as the caller sees it.
func (m *machineFleet) awaitRunning(what string) machineapi.Machine {
	var got machineapi.Machine
	eventually(m.t, what, func() bool {
		var err error
		got, err = m.api.Machine(m.t.Context(), machineName)
		return err == nil && got.Status.Phase == machineapi.PhaseRunning
	})
	return got
}

// operatorView is the Machine as naructl machine get shows the operator: its binding and its move.
func (m *machineFleet) operatorView() (orchapi.Machine, bool) {
	r := m.orch("machine", "get", machineCaller+"/"+machineName)
	var om orchapi.Machine
	return om, r.Err == nil && json.Unmarshal([]byte(r.Stdout), &om) == nil
}

// boundTo is the host Node the operator sees the Machine bound to with no move, or 0.
func (m *machineFleet) boundTo() int {
	om, ok := m.operatorView()
	if !ok || om.Binding == nil || om.Move != nil {
		return 0
	}
	return m.node[om.Binding.Host]
}

// awaitBound waits for the operator to see the Machine bound to host Node i with no move; a wait
// that fails logs the last view, with the move's step and reason.
func (m *machineFleet) awaitBound(i int, what string) {
	var last string
	m.t.Cleanup(func() {
		if m.t.Failed() && last != "" {
			m.t.Logf("%s: the operator's last view of the Machine: %s", what, last)
		}
	})
	eventually(m.t, what, func() bool {
		r := m.orch("machine", "get", machineCaller+"/"+machineName)
		last = strings.TrimSpace(r.Stdout + r.Stderr)
		return m.boundTo() == i
	})
	last = ""
}

// runsOn reports whether mvmd of host Node i runs a microVM of the Machine id, m-<id>-<epoch>, as
// the host's own API lists it. An API that does not answer is an error, not an absence.
func (m *machineFleet) runsOn(i int, id string) (bool, error) {
	r := hctl(m.hostOfNode(i).Reader, []string{"microvm", "list"})
	if r.Err != nil {
		return false, fmt.Errorf("microvm list of node %d: %w: %s", i, r.Err, r.Stderr)
	}
	for line := range strings.SplitSeq(r.Stdout, "\n") {
		if fs := strings.Fields(line); len(fs) > 1 && strings.HasPrefix(fs[0], "m-"+id+"-") && fs[1] == "running" {
			return true, nil
		}
	}
	return false, nil
}

// requireRuns asserts whether host Node i runs the Machine id, which its API must answer.
func (m *machineFleet) requireRuns(i int, id string, want bool, what string) {
	m.t.Helper()
	got, err := m.runsOn(i, id)
	require.NoError(m.t, err, what)
	require.Equal(m.t, want, got, what)
}

// runsOnlyOn reports whether host Node i runs the Machine id and host Node not answers that it does
// not.
func (m *machineFleet) runsOnlyOn(i, not int, id string) bool {
	on, onErr := m.runsOn(i, id)
	off, offErr := m.runsOn(not, id)
	return onErr == nil && offErr == nil && on && !off
}

// other is the host Node that is not i.
func (m *machineFleet) other(i int) int {
	for _, h := range m.hosts() {
		if h != i {
			return h
		}
	}
	return 0
}

// unreachable runs act, which returns once the Machine answers again, while the LAN client asks for
// name every 200 ms, and returns how long the asks went unanswered.
func (m *machineFleet) unreachable(name string, act func()) time.Duration {
	// Deferred too: an act that fails the test stops the asks, and total's buffer lets them return.
	ctx, stop := context.WithCancel(m.t.Context())
	defer stop()
	total := make(chan time.Duration, 1)
	go func() {
		var sum time.Duration
		var downSince time.Time
		tick := time.NewTicker(200 * time.Millisecond)
		defer tick.Stop()
		for {
			at, ok := time.Now(), m.answers(name)
			switch {
			case !ok && downSince.IsZero():
				downSince = at
			case ok && !downSince.IsZero():
				sum += at.Sub(downSince)
				downSince = time.Time{}
			}
			select {
			case <-ctx.Done():
				if !downSince.IsZero() {
					sum += time.Since(downSince)
				}
				total <- sum
				return
			case <-tick.C:
			}
		}
	}()
	act()
	stop()
	return <-total
}

// phasesSince is every phase the caller's events report for the Machine after the cursor, oldest first.
func (m *machineFleet) phasesSince(cursor string) []machineapi.Phase {
	var phases []machineapi.Phase
	for range 100 {
		page, err := m.api.Events(m.t.Context(), cursor)
		require.NoError(m.t, err, "the caller's events")
		for _, e := range page.Events {
			if e.Machine == machineName && e.Type == machineapi.EventStatus {
				phases = append(phases, e.Status.Phase)
			}
		}
		if len(page.Events) == 0 || page.Cursor == cursor {
			break
		}
		cursor = page.Cursor
	}
	return phases
}

func TestFleet_AMachineKeepsItsNamesAndItsVolumeThroughAnOperatorMoveAndADrainBack(t *testing.T) {
	m := newMachineFleet(t)
	ctx := t.Context()

	// The alias: refused before the operator grants the caller its domain, the control, and reached
	// after.
	_, _, err := m.api.PutAlias(ctx, aliasHost, machineapi.AliasRequest{Machine: machineName, Certificate: m.alias.cert, Key: m.alias.key})
	var refusal *machineapi.Error
	require.ErrorAs(t, err, &refusal, "an alias outside every granted domain is refused")
	require.Equal(t, machineapi.CodeAliasDomainNotGranted, refusal.Code)
	m.must(m.orch("caller", "grant", "--name", machineCaller, "--alias-domain", aliasDomain), "caller grant")
	_, created, err := m.api.PutAlias(ctx, aliasHost, machineapi.AliasRequest{Machine: machineName, Certificate: m.alias.cert, Key: m.alias.key})
	require.NoError(t, err, "publish the alias")
	require.True(t, created)
	eventually(t, "the LAN client reaches the Machine by its alias through the exposure", func() bool { return m.answers(aliasHost) })

	content := []byte("naru389 " + time.Now().UTC().Format(time.RFC3339Nano) + "\n")
	require.NoError(t, m.api.WriteFile(ctx, machineName, machineFile, content), "write a file on the volume")
	before, err := m.api.Machine(ctx, machineName)
	require.NoError(t, err)
	list, err := m.api.Machines(ctx)
	require.NoError(t, err)
	name := before.Status.Address.Name

	var first int
	eventually(t, "the operator sees the Machine bound to a host", func() bool { first = m.boundTo(); return first != 0 })
	second := m.other(first)
	m.requireRuns(first, before.ID, true, "the setup: the Machine runs on its host")
	m.requireRuns(second, before.ID, false, "the setup: the other host runs none")

	// The operator moves it: it runs on the other host, and only there.
	moved := m.unreachable(name, func() {
		m.must(m.orch("machine", "move", machineCaller+"/"+machineName), "machine move")
		m.awaitBound(second, "the move ends with the Machine bound to the other host")
		m.awaitRunning("the Machine runs after the move")
		eventually(t, "the Machine answers by its stable name after the move", func() bool { return m.answers(name) })
	})
	eventually(t, "the move's clean up leaves the Machine on the other host alone", func() bool {
		return m.runsOnlyOn(second, first, before.ID)
	})

	// A drain of that host moves it back.
	drained := m.unreachable(name, func() {
		m.must(m.orch("host", "drain", m.ids[second]), "host drain")
		m.awaitBound(first, "the drain ends with the Machine bound to the first host again")
		m.awaitRunning("the Machine runs after the drain")
		eventually(t, "the Machine answers by its stable name after the drain", func() bool { return m.answers(name) })
	})
	m.must(m.orch("host", "undrain", m.ids[second]), "host undrain")
	eventually(t, "the drain's clean up leaves the Machine on the first host alone", func() bool {
		return m.runsOnlyOn(first, second, before.ID)
	})
	t.Logf("naru389-unreachable: the operator move %s, the drain back %s", moved.Round(time.Millisecond), drained.Round(time.Millisecond))

	// The caller's view: the same Machine at the same names with the same spec and its file, and the
	// moves only as phases in its events.
	got, err := m.api.ReadFile(ctx, machineName, machineFile)
	require.NoError(t, err, "read the file back")
	assert.Equal(t, string(content), string(got), "the volume moved with the Machine, twice")
	after, err := m.api.Machine(ctx, machineName)
	require.NoError(t, err)
	assert.Equal(t, before.Name, after.Name)
	assert.Equal(t, before.ID, after.ID)
	assert.Equal(t, before.Spec, after.Spec)
	assert.Equal(t, before.Status.Address, after.Status.Address, "no move changes the stable name")
	assert.Equal(t, before.Status.Generation, after.Status.Generation, "a move is no change of the spec")
	assert.Equal(t, machineapi.PhaseRunning, after.Status.Phase)
	assert.True(t, m.answers(aliasHost), "the alias reaches the Machine after both moves")
	phases := m.phasesSince(list.Cursor)
	assert.Equal(t, 2, countOf(phases, machineapi.PhaseMoving), "the caller's events show each move as moving: %v", phases)
	if assert.NotEmpty(t, phases) {
		assert.Equal(t, machineapi.PhaseRunning, phases[len(phases)-1], "and the Machine running at the end: %v", phases)
	}
}

// countOf is how many times phase is in phases, counting a run of it once.
func countOf(phases []machineapi.Phase, phase machineapi.Phase) int {
	n := 0
	for i, p := range phases {
		if p == phase && (i == 0 || phases[i-1] != phase) {
			n++
		}
	}
	return n
}

// fenceHold is how long the cut-off host's Machine is watched for a rebinding that must not come: longer
// than a move of the Machine between two hosts that answer takes in the scenario above.
const fenceHold = 2 * time.Minute

// The fence (#378 criterion 6, naru ADR 0109 items 5 and 6): naru fences no Machine of its own. A host cut
// off from orch but alive keeps running its Machine, which orch shows unknown and does not rebind, even
// when the operator asks for a move; the Machine stops with its host when the operator fences it
// (powers it off), and only after the operator's abandonment does a move with new, empty volumes run it
// on the other host. It never runs in two places.
func TestFleet_ACutOffHostsMachineStopsAtTheOperatorsFenceBeforeAnyRebinding(t *testing.T) {
	m := newMachineFleet(t)
	ctx := t.Context()
	require.NoError(t, m.api.WriteFile(ctx, machineName, machineFile, []byte("naru389\n")), "write a file on the volume")
	running, err := m.api.Machine(ctx, machineName)
	require.NoError(t, err)
	id, name := running.ID, running.Status.Address.Name
	var cut int
	eventually(t, "the operator sees the Machine bound to a host", func() bool { cut = m.boundTo(); return cut != 0 })
	left := m.other(cut)
	m.requireRuns(cut, id, true, "the setup: the Machine runs on its host")
	m.requireRuns(left, id, false, "the setup: the other host runs none")

	// The host's link to the management network goes down; the test host still reaches its API by its
	// second NIC.
	require.NoError(t, m.fleet.node(cut).SetLink(false))
	eventually(t, "the caller sees the Machine unknown: orch does not hear its host", func() bool {
		got, err := m.api.Machine(ctx, machineName)
		return err == nil && got.Status.Phase == machineapi.PhaseUnknown
	})
	m.requireRuns(cut, id, true, "the cut-off host still runs the Machine")
	m.must(m.orch("machine", "move", machineCaller+"/"+machineName), "machine move")
	for end := time.Now().Add(fenceHold); time.Now().Before(end); time.Sleep(2 * time.Second) {
		om, ok := m.operatorView()
		require.True(t, ok, "naructl machine get")
		require.NotNil(t, om.Binding)
		require.Equal(t, m.ids[cut], om.Binding.Host, "the Machine stays bound to the cut-off host")
		require.NotNil(t, om.Move, "the operator's move waits")
		require.Contains(t, []string{orchapi.MoveRequested, orchapi.MoveReserved}, om.Move.Step, "the move does not pass its stop: %+v", om.Move)
		m.requireRuns(left, id, false, "the other host runs no copy")
	}
	m.requireRuns(cut, id, true, "the cut-off host runs the Machine throughout")

	// The operator's fence: the host is powered off, and the Machine with it.
	m.fleet.node(cut).Stop()
	require.Error(t, hctl(m.hostOfNode(cut).Reader, []string{"microvm", "list"}).Err, "the fenced host answers nothing")
	m.must(m.orch("host", "abandon", m.ids[cut], "--fenced", "powered off through QEMU"), "host abandon")
	eventually(t, "the abandonment ends the waiting move and leaves the Machine lost", func() bool {
		om, ok := m.operatorView()
		return ok && om.Move == nil && om.Status.Phase == machineapi.PhaseLost
	})
	m.must(m.orch("machine", "move", machineCaller+"/"+machineName, "--abandon-volumes"), "machine move --abandon-volumes")
	m.awaitBound(left, "the move binds the Machine to the other host")
	after := m.awaitRunning("the Machine runs on the other host")
	m.requireRuns(left, id, true, "the other host runs it")
	assert.Equal(t, id, after.ID)
	assert.Equal(t, name, after.Status.Address.Name, "at the same stable name")
	_, err = m.api.ReadFile(ctx, machineName, machineFile)
	var refusal *machineapi.Error
	if assert.ErrorAs(t, err, &refusal, "the new volume does not hold the file") {
		assert.Equal(t, machineapi.CodeFileNotFound, refusal.Code)
	}
	eventually(t, "the LAN client reaches the Machine by its stable name on the other host", func() bool { return m.answers(name) })
}
