package app_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	fencingmemory "github.com/garamsh/mvmd/daemon/internal/fencing/memory"
	"github.com/garamsh/mvmd/lib/runtimeapi/v1alpha2"
)

// A Machine's annotations survive the daemon restarting from its state
// directory, in every state the Machine is in: the wired daemon answers them
// byte for byte from Inspect and List (ADR 0073).
func TestAnnotations_TheWiredDaemonAnswersThemAfterARestart(t *testing.T) {
	ctx := context.Background()
	cfg := testConfig(t)
	clock := fencingmemory.NewClock("boot-1")
	annotations := map[string]string{
		"spec":  `{"image":"repo@sha256:0123","env":{"A":"b"}}`,
		"empty": "",
		"text":  "line\nbreak   ключ \xf0\x9f\x92\xa9",
	}

	first := startOnClock(t, cfg, clock, false)
	req := create("plain")
	req.Annotations = annotations
	created, err := first.client.CreateMachine(ctx, req)
	require.NoError(t, err)
	require.Equal(t, annotations, created.GetMachine().GetAnnotations(), "the setup: Create answered them")
	first.shutdown(t)

	second := startOnClock(t, cfg, clock, true)
	got, err := second.client.InspectMachine(ctx, &v1alpha2.InspectMachineRequest{MachineId: "plain"})
	require.NoError(t, err)
	assert.Equal(t, annotations, got.GetMachine().GetAnnotations(), "Inspect")
	listed, err := second.client.ListMachines(ctx, &v1alpha2.ListMachinesRequest{})
	require.NoError(t, err)
	require.Len(t, listed.GetMachines(), 1)
	assert.Equal(t, annotations, listed.GetMachines()[0].GetAnnotations(), "List")

	// The request is kept too: a repeat with other annotations is a conflict
	// after the restart, and the same one repeats.
	_, err = second.client.CreateMachine(ctx, req)
	assert.NoError(t, err, "control: the same request repeats")
	req.Annotations = map[string]string{"spec": "other"}
	_, err = second.client.CreateMachine(ctx, req)
	assert.Error(t, err)
	assert.Equal(t, v1alpha2.OutcomeKind_OUTCOME_KIND_CONFLICT, v1alpha2.KindOf(err))
}
