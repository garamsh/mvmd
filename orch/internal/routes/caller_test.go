package routes_test

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/mvmd/lib/machineapi"
	"github.com/garamsh/mvmd/lib/routeapi"
	"github.com/garamsh/mvmd/orch/internal/machines"
	"github.com/garamsh/mvmd/orch/internal/routes"
)

// callerOnly is a Machine whose db service is caller-only.
func callerOnly() machines.Record {
	m := machine("00000000000000aa", "10.200.0.5", machineapi.PhaseRunning)
	m.Spec.Services[1].CallerOnly = true
	return m
}

func TestTable_NamesTheCallerOfACallerOnlyServiceAndItsAliases(t *testing.T) {
	m := callerOnly()
	got, dropped := routes.Table(zone, []machines.Record{m}, []machines.Alias{
		{Hostname: "db.apps.example.test", MachineID: m.ID, Service: "db"},
		{Hostname: "web.apps.example.test", MachineID: m.ID},
	})
	require.Empty(t, dropped)
	callers := map[string]string{}
	for _, r := range got {
		callers[r.Hostname] = r.Caller
	}
	assert.Equal(t, map[string]string{
		"db.apps.example.test": "garam", "m-db--00000000000000aa." + zone: "garam",
		"web.apps.example.test": "", "m-00000000000000aa." + zone: "",
	}, callers)
}

func TestReconcile_SendsACallerOnlyRouteOnlyToAHostThatTakesItAndOnlyWithCallerTrust(t *testing.T) {
	trust := routeapi.CallerTrust{Authorities: "PEM", Serials: []string{"7"}}
	var trustErr error
	r := newRig(t)
	r.src.recs = []machines.Record{callerOnly()}
	r.hosts.callerRoutes = map[string]bool{"p1": true}
	r.push = routes.New(routes.Config{Source: r.src, Hosts: r.hosts, Acks: r.acks, Zone: zone, Clock: r.clock, Fleet: r.fleet,
		CallerTrust: func(context.Context) (routeapi.CallerTrust, error) { return trust, trustErr }})
	last := func(host string) (names []string, got *routeapi.CallerTrust) {
		sent := r.hosts.pushed[host]
		require.NotEmpty(t, sent)
		for _, route := range sent[len(sent)-1].Routes {
			names = append(names, route.Hostname)
		}
		return names, sent[len(sent)-1].Callers
	}
	web, db := "m-00000000000000aa."+zone, "m-db--00000000000000aa."+zone

	require.NoError(t, r.push.Reconcile(t.Context()))
	names, got := last("p1")
	assert.Equal(t, []string{web, db}, names)
	assert.Equal(t, &trust, got)
	names, got = last("p2")
	assert.Equal(t, []string{web}, names, "a host that does not take caller-only routes")
	assert.Nil(t, got)

	trustErr = errors.New("no revocation list")
	assert.ErrorIs(t, r.push.Reconcile(t.Context()), trustErr)
	names, got = last("p1")
	assert.Equal(t, []string{web}, names, "without caller trust")
	assert.Nil(t, got)
}
