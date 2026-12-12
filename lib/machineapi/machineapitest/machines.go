package machineapitest

import (
	"context"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/mvmd/lib/machineapi"
)

// Create checks create's idempotency by name: 201 when it makes the Machine, 200 for the same
// spec with State left out of the comparison, and 409 for another spec, which leaves the Machine as
// it was. A Machine reports a cold move where the server offers one.
func Create(t *testing.T, c Config) {
	c = c.check(t)
	ctx := t.Context()
	name := unique("create")
	m := create(t, c.Caller, name, c.Spec)
	assert.Equal(t, name, m.Name)
	assert.True(t, machineapi.IsMachineID(m.ID), "the id %q is 16 lowercase hexadecimal digits", m.ID)
	assert.Equal(t, "m-"+m.ID+"."+c.Zone, m.Status.Address.Name, "the address is the stable name, one label of the Machine prefix")
	assert.Equal(t, machineapi.StateRunning, m.Spec.State, "an absent state is running")
	assert.Equal(t, machineapi.PhasePending, m.Status.Phase, "a create records the Machine, and placement follows")
	assert.NotZero(t, m.Status.Generation)
	assert.Contains(t, m.Status.Capabilities.Snapshot, machineapi.SnapshotVolumes)
	info, err := c.Caller.Info(ctx)
	require.NoError(t, err)
	if slices.Contains(info.Capabilities.Move, machineapi.MoveCold) {
		assert.Contains(t, m.Status.Capabilities.Move, machineapi.MoveCold, "a cold move where the server offers it")
	}

	again, created, err := c.Caller.CreateMachine(ctx, name, c.Spec)
	require.NoError(t, err, "the same spec")
	assert.False(t, created, "the same spec answers 200")
	assert.Equal(t, m.ID, again.ID, "and the same Machine")

	stopped := c.Spec
	stopped.State = machineapi.StateStopped
	again, created, err = c.Caller.CreateMachine(ctx, name, stopped)
	require.NoError(t, err, "the same spec with another state")
	assert.False(t, created, "the state is left out of the comparison")
	assert.Equal(t, machineapi.StateRunning, again.Spec.State, "and create does not change it")

	other := c.Spec
	other.CPU++
	_, _, err = c.Caller.CreateMachine(ctx, name, other)
	refused(t, err, http.StatusConflict, machineapi.CodeConflict, "another spec")
	got, err := c.Caller.Machine(ctx, name)
	require.NoError(t, err)
	assert.Equal(t, c.Spec.CPU, got.Spec.CPU, "the refused spec changed nothing")

	_, _, err = c.Caller.CreateMachine(ctx, "Not_A_Label", c.Spec)
	refused(t, err, http.StatusUnprocessableEntity, machineapi.CodeInvalid, "a name that is not a DNS label")
}

// StartStop checks that start and stop set the desired state, the phase follows it, and a repeat
// changes nothing: neither the generation nor the phase.
func StartStop(t *testing.T, c Config) {
	c = c.check(t)
	ctx := t.Context()
	name := unique("startstop")
	create(t, c.Caller, name, c.Spec)
	waitPhase(t, c, c.Caller, name, machineapi.PhaseRunning)

	_, err := c.Caller.StopMachine(ctx, name, machineapi.StopRequest{GraceSeconds: machineapi.MaxGraceSeconds + 1})
	refused(t, err, http.StatusUnprocessableEntity, machineapi.CodeInvalid, "a grace above the most a stop takes")
	m, err := c.Caller.StopMachine(ctx, name, machineapi.StopRequest{GraceSeconds: 5})
	require.NoError(t, err)
	assert.Equal(t, machineapi.StateStopped, m.Spec.State)
	m = waitPhase(t, c, c.Caller, name, machineapi.PhaseStopped)
	again, err := c.Caller.StopMachine(ctx, name, machineapi.StopRequest{})
	require.NoError(t, err, "a repeated stop")
	assert.Equal(t, m.Status.Generation, again.Status.Generation, "a repeated stop changes no generation")
	assert.Equal(t, machineapi.PhaseStopped, again.Status.Phase, "nor the phase")

	m, err = c.Caller.StartMachine(ctx, name)
	require.NoError(t, err)
	assert.Equal(t, machineapi.StateRunning, m.Spec.State)
	m = waitPhase(t, c, c.Caller, name, machineapi.PhaseRunning)
	assert.Greater(t, m.Status.Generation, again.Status.Generation, "a start that changes the state is a new generation")
	again, err = c.Caller.StartMachine(ctx, name)
	require.NoError(t, err, "a repeated start")
	assert.Equal(t, m.Status.Generation, again.Status.Generation, "a repeated start changes no generation")
	assert.Equal(t, machineapi.PhaseRunning, again.Status.Phase, "nor the phase")
}

// Delete checks that a delete is accepted, the name is held while the Machine is deleted, the
// Machine's snapshots stay, and the name is free once it is gone. It takes the delete to outlast
// one round trip, as a delete through a reconciler and a host does.
func Delete(t *testing.T, c Config) {
	c = c.check(t)
	ctx := t.Context()
	name, snap := unique("delete"), unique("delete-snap")
	m := create(t, c.Caller, name, c.Spec)
	waitPhase(t, c, c.Caller, name, machineapi.PhaseRunning)
	_, _, err := c.Caller.PutSnapshot(ctx, snap, machineapi.SnapshotRequest{Machine: name})
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Caller.DeleteSnapshot(context.Background(), snap) })
	waitSnapshot(t, c, c.Caller, snap)

	require.NoError(t, c.Caller.DeleteMachine(ctx, name))
	_, _, err = c.Caller.CreateMachine(ctx, name, c.Spec)
	refused(t, err, http.StatusConflict, machineapi.CodeDeleting, "a create while the Machine is deleted")

	waitGone(t, c, c.Caller, name)
	_, err = c.Caller.Snapshot(ctx, snap)
	require.NoError(t, err, "the Machine's snapshot outlives it")
	err = c.Caller.DeleteMachine(ctx, name)
	refused(t, err, http.StatusNotFound, machineapi.CodeNotFound, "a delete of a Machine that is gone")

	again := create(t, c.Caller, name, c.Spec)
	assert.NotEqual(t, m.ID, again.ID, "the name, once free, makes a new Machine")
}

// Events checks that a list's cursor and the events after it miss nothing and repeat nothing: each
// change of a Machine created after the list, its deletion included, is read once.
func Events(t *testing.T, c Config) {
	c = c.check(t)
	ctx := t.Context()
	list, err := c.Caller.Machines(ctx)
	require.NoError(t, err)
	require.NotEmpty(t, list.Cursor, "a list carries a cursor")

	name := unique("events")
	m := create(t, c.Caller, name, c.Spec)
	waitPhase(t, c, c.Caller, name, machineapi.PhaseRunning)
	first := of(t, c.Caller, list.Cursor, m.ID)
	require.NotEmpty(t, first.Events, "the events after the list's cursor hold the new Machine's")
	assert.Equal(t, machineapi.PhasePending, first.Events[0].Status.Phase, "the first of them is the create, which records the Machine pending")
	assert.Equal(t, machineapi.PhaseRunning, last(first).Status.Phase, "the last of them is the phase it reached")
	for _, e := range first.Events {
		assert.Equal(t, name, e.Machine)
		assert.Equal(t, machineapi.EventStatus, e.Type)
		assert.Contains(t, []machineapi.Phase{machineapi.PhasePending, machineapi.PhaseStarting, machineapi.PhaseRunning}, e.Status.Phase, "a change of a create")
	}
	for _, e := range of(t, c.Caller, first.Cursor, m.ID).Events {
		assert.NotContains(t, first.Events, e, "no event before the page's cursor is read again after it")
	}

	_, err = c.Caller.StopMachine(ctx, name, machineapi.StopRequest{})
	require.NoError(t, err)
	waitPhase(t, c, c.Caller, name, machineapi.PhaseStopped)
	second := of(t, c.Caller, first.Cursor, m.ID)
	require.NotEmpty(t, second.Events, "the stop is read from the page's cursor")
	assert.Equal(t, machineapi.PhaseStopped, last(second).Status.Phase)
	for _, e := range second.Events {
		assert.Contains(t, []machineapi.Phase{machineapi.PhaseStopping, machineapi.PhaseStopped}, e.Status.Phase, "a change of the stop: none before the cursor is read again")
	}

	require.NoError(t, c.Caller.DeleteMachine(ctx, name))
	waitGone(t, c, c.Caller, name)
	third := of(t, c.Caller, second.Cursor, m.ID)
	require.NotEmpty(t, third.Events)
	assert.Equal(t, machineapi.EventDeleted, last(third).Type, "the Machine's end is an event")

	_, err = c.Caller.Events(ctx, "not-a-cursor")
	refused(t, err, http.StatusBadRequest, machineapi.CodeInvalid, "a cursor the log never gave")

	whole := of(t, c.Caller, "", m.ID)
	require.NotEmpty(t, whole.Events, "events with no cursor are the whole log")
	assert.Equal(t, machineapi.PhasePending, whole.Events[0].Status.Phase, "from the create")
	assert.Equal(t, machineapi.EventDeleted, last(whole).Type, "to the end")
}

// of returns the events after since of the Machine id, with the page's cursor.
func of(t *testing.T, cl *machineapi.Client, since, id string) machineapi.EventPage {
	t.Helper()
	p, err := cl.Events(t.Context(), since)
	require.NoError(t, err)
	p.Events = slices.DeleteFunc(p.Events, func(e machineapi.Event) bool { return e.ID != id })
	return p
}

func last(p machineapi.EventPage) machineapi.Event { return p.Events[len(p.Events)-1] }

// Secrets checks that a read never answers an env value or a file's content, while create compares
// the values it was given and the guest has the files.
func Secrets(t *testing.T, c Config) {
	c = c.check(t)
	ctx := t.Context()
	spec := c.Spec
	spec.Env = map[string]string{"CONFORMANCE_TOKEN": "s3cret"}
	spec.Files = []machineapi.File{{Path: "/etc/conformance/token", Mode: 0o600, Content: []byte("s3cret")}}
	name := unique("secrets")
	m := create(t, c.Caller, name, spec)
	got, err := c.Caller.Machine(ctx, name)
	require.NoError(t, err)
	for what, s := range map[string]machineapi.Spec{"create": m.Spec, "read": got.Spec} {
		assert.Equal(t, map[string]string{"CONFORMANCE_TOKEN": machineapi.Redacted}, s.Env, "%s answers the env's names only", what)
		assert.Equal(t, []machineapi.File{{Path: "/etc/conformance/token", Mode: 0o600, SizeBytes: 6}}, s.Files, "%s answers a file's size, not its content", what)
	}

	_, created, err := c.Caller.CreateMachine(ctx, name, spec)
	require.NoError(t, err, "the same values")
	assert.False(t, created)
	changed := spec
	changed.Env = map[string]string{"CONFORMANCE_TOKEN": "other"}
	_, _, err = c.Caller.CreateMachine(ctx, name, changed)
	refused(t, err, http.StatusConflict, machineapi.CodeConflict, "another env value under the same name")

	waitPhase(t, c, c.Caller, name, machineapi.PhaseRunning)
	content, err := c.Caller.ReadFile(ctx, name, "/etc/conformance/token")
	require.NoError(t, err)
	assert.Equal(t, "s3cret", string(content), "the guest has the file")
}

// RunningOnly checks that exec and the file calls are refused while a Machine does not run, and
// answer once it does: an exec reads a file a write put in the guest. It checks the bounds of both:
// a timeout above MaxExecSeconds is 422, and a file above MaxGuestBytes is 413.
func RunningOnly(t *testing.T, c Config) {
	c = c.check(t)
	ctx := t.Context()
	spec := c.Spec
	spec.State = machineapi.StateStopped
	name := unique("running")
	create(t, c.Caller, name, spec)
	waitPhase(t, c, c.Caller, name, machineapi.PhaseStopped)
	file := c.Spec.Volumes[0].MountPath + "/conformance"
	exec := machineapi.ExecRequest{Command: []string{"cat", file}, TimeoutSeconds: 30}

	_, err := c.Caller.Exec(ctx, name, exec)
	refused(t, err, http.StatusConflict, machineapi.CodeNotRunning, "an exec in a stopped Machine")
	err = c.Caller.WriteFile(ctx, name, file, []byte("hello"))
	refused(t, err, http.StatusConflict, machineapi.CodeNotRunning, "a file write in a stopped Machine")
	_, err = c.Caller.ReadFile(ctx, name, file)
	refused(t, err, http.StatusConflict, machineapi.CodeNotRunning, "a file read in a stopped Machine")

	_, err = c.Caller.StartMachine(ctx, name)
	require.NoError(t, err)
	waitPhase(t, c, c.Caller, name, machineapi.PhaseRunning)
	require.NoError(t, c.Caller.WriteFile(ctx, name, file, []byte("hello")), "a file write in the running Machine")
	out, err := c.Caller.Exec(ctx, name, exec)
	require.NoError(t, err, "an exec in the running Machine")
	assert.Equal(t, int32(0), out.ExitCode)
	assert.False(t, out.TimedOut)
	assert.Equal(t, "hello", string(out.Stdout), "the exec reads the file the write put")
	content, err := c.Caller.ReadFile(ctx, name, file)
	require.NoError(t, err)
	assert.Equal(t, "hello", string(content))
	_, err = c.Caller.ReadFile(ctx, name, file+"-absent")
	refused(t, err, http.StatusNotFound, machineapi.CodeFileNotFound, "a file the guest has not")

	long := exec
	long.TimeoutSeconds = machineapi.MaxExecSeconds + 1
	_, err = c.Caller.Exec(ctx, name, long)
	refused(t, err, http.StatusUnprocessableEntity, machineapi.CodeInvalid, "a timeout above the most an exec runs")
	long.TimeoutSeconds = machineapi.MaxExecSeconds
	_, err = c.Caller.Exec(ctx, name, long)
	require.NoError(t, err, "control: the most an exec runs")
	err = c.Caller.WriteFile(ctx, name, file, make([]byte, machineapi.MaxGuestBytes+1))
	refused(t, err, http.StatusRequestEntityTooLarge, machineapi.CodeInvalid, "a file above the most a guest file holds")
	require.NoError(t, c.Caller.WriteFile(ctx, name, file, make([]byte, machineapi.MaxGuestBytes)), "control: the most a guest file holds")
}

// ExecTimeout checks that an exec past its timeout is a result and not an error: the command is
// ended with SIGKILL at its timeout and the answer is 200 with timedOut, signal 9, exit code 137 and
// the stdout the command wrote until then. The control is a command that ends within the same
// timeout, which is not marked.
func ExecTimeout(t *testing.T, c Config) {
	c = c.check(t)
	require.NotNil(t, c.Stall, "Config.Stall")
	ctx := t.Context()
	name := unique("timeout")
	create(t, c.Caller, name, c.Spec)
	waitPhase(t, c, c.Caller, name, machineapi.PhaseRunning)
	file := c.Spec.Volumes[0].MountPath + "/conformance"
	require.NoError(t, c.Caller.WriteFile(ctx, name, file, []byte("done")))

	ended, err := c.Caller.Exec(ctx, name, machineapi.ExecRequest{Command: []string{"cat", file}, TimeoutSeconds: 1})
	require.NoError(t, err, "control: a command that ends within its timeout")
	assert.Equal(t, machineapi.ExecResult{Stdout: []byte("done"), Stderr: []byte{}}, ended, "control: a command that ends within its timeout is not marked")

	const output = "written before the timeout"
	began := time.Now()
	out, err := c.Caller.Exec(ctx, name, machineapi.ExecRequest{Command: c.Stall(output), TimeoutSeconds: 1})
	took := time.Since(began)
	require.NoError(t, err, "an exec past its timeout is answered with its result, not an error")
	assert.True(t, out.TimedOut, "the result is marked timed out")
	assert.Equal(t, int32(9), out.Signal, "the command was ended with SIGKILL")
	assert.Equal(t, int32(137), out.ExitCode, "128 plus the signal, as a shell gives")
	assert.Equal(t, output, string(out.Stdout), "the result holds what the command wrote until its timeout")
	assert.GreaterOrEqual(t, took, time.Second, "the command ran until its timeout")
}

// FileWrites checks that a file write follows no link and creates the missing directories of its
// path: a link at the final component is replaced and its target keeps its content; a link at
// another component, one where a directory is missing, a file where the path needs a directory, and
// a directory at the path are 422 invalid, and nothing is written. A path with a .. component, and /
// itself, are 422 invalid too.
func FileWrites(t *testing.T, c Config) {
	c = c.check(t)
	require.NotNil(t, c.Symlink, "Config.Symlink")
	ctx := t.Context()
	name := unique("writes")
	create(t, c.Caller, name, c.Spec)
	waitPhase(t, c, c.Caller, name, machineapi.PhaseRunning)
	dir := c.Spec.Volumes[0].MountPath + "/writes"
	write := func(p, content string) error { return c.Caller.WriteFile(ctx, name, dir+p, []byte(content)) }
	holds := func(p, content, what string) {
		t.Helper()
		got, err := c.Caller.ReadFile(ctx, name, dir+p)
		require.NoError(t, err, what)
		assert.Equal(t, content, string(got), what)
	}
	absent := func(p, what string) {
		t.Helper()
		_, err := c.Caller.ReadFile(ctx, name, dir+p)
		refused(t, err, http.StatusNotFound, machineapi.CodeFileNotFound, what)
	}

	require.NoError(t, write("/a/b/c/token", "deep"), "a write below directories that do not exist")
	holds("/a/b/c/token", "deep", "the write made the directories of its path")
	refused(t, write("/a/b", "x"), http.StatusUnprocessableEntity, machineapi.CodeInvalid, "a write at a directory")

	require.NoError(t, write("/target", "old"))
	c.Symlink(t, name, dir+"/final", dir+"/target")
	require.NoError(t, write("/final", "new"), "a write at a link")
	holds("/target", "old", "a write at a link leaves the link's target")
	holds("/final", "new", "a write at a link replaces the link")

	require.NoError(t, write("/real/kept", "kept"))
	c.Symlink(t, name, dir+"/inner", dir+"/real")
	c.Symlink(t, name, dir+"/relative", "real")
	for _, link := range []string{"/inner", "/relative"} {
		refused(t, write(link+"/planted", "x"), http.StatusUnprocessableEntity, machineapi.CodeInvalid, "a write through the link "+link)
		refused(t, write(link+"/deeper/planted", "x"), http.StatusUnprocessableEntity, machineapi.CodeInvalid, "a write below the link "+link)
	}
	absent("/real/planted", "a write through a link writes nothing at its target")
	absent("/real/deeper/planted", "a write below a link makes nothing at its target")

	c.Symlink(t, name, dir+"/dangling", dir+"/elsewhere")
	refused(t, write("/dangling/made/token", "x"), http.StatusUnprocessableEntity, machineapi.CodeInvalid, "a write through a link where a directory is missing")
	absent("/elsewhere/made/token", "a write through a link where a directory is missing makes nothing")

	require.NoError(t, write("/plain", "plain"))
	refused(t, write("/plain/token", "x"), http.StatusUnprocessableEntity, machineapi.CodeInvalid, "a write where a file is in the way")
	holds("/plain", "plain", "the file in the way is left")

	require.NoError(t, write("/dots/kept", "kept"))
	refused(t, write("/dots/../dotted", "x"), http.StatusUnprocessableEntity, machineapi.CodeInvalid, "a write at a path with ..")
	absent("/dotted", "a write at a path with .. writes nothing where it leads")
	refused(t, write("/../escaped", "x"), http.StatusUnprocessableEntity, machineapi.CodeInvalid, "a write at a path with .. above the volume")
	refused(t, c.Caller.WriteFile(ctx, name, "/", []byte("x")), http.StatusUnprocessableEntity, machineapi.CodeInvalid, "a write at /")
}

// FileReads checks that a file read follows no link: a link at the path, at a directory of the path
// (absolute and relative), and a dangling one are 422 invalid, and the file the link names is
// unchanged and read by its own path. A directory at the path, a file where the path needs a
// directory, and a path with a .. component, and /, are 422 invalid too; a file that is not there
// is 404 file-not-found.
func FileReads(t *testing.T, c Config) {
	c = c.check(t)
	require.NotNil(t, c.Symlink, "Config.Symlink")
	ctx := t.Context()
	name := unique("reads")
	create(t, c.Caller, name, c.Spec)
	waitPhase(t, c, c.Caller, name, machineapi.PhaseRunning)
	dir := c.Spec.Volumes[0].MountPath + "/reads"
	read := func(p string) ([]byte, error) { return c.Caller.ReadFile(ctx, name, dir+p) }
	invalid := func(p, what string) {
		t.Helper()
		_, err := read(p)
		refused(t, err, http.StatusUnprocessableEntity, machineapi.CodeInvalid, what)
	}

	require.NoError(t, c.Caller.WriteFile(ctx, name, dir+"/real/kept", []byte("kept")))
	got, err := read("/real/kept")
	require.NoError(t, err, "a read of a regular file")
	assert.Equal(t, "kept", string(got))

	c.Symlink(t, name, dir+"/final", dir+"/real/kept")
	invalid("/final", "a read at a link to a file")
	c.Symlink(t, name, dir+"/inner", dir+"/real")
	c.Symlink(t, name, dir+"/relative", "real")
	for _, link := range []string{"/inner", "/relative"} {
		invalid(link+"/kept", "a read through the link "+link)
		invalid(link+"/deeper/kept", "a read below the link "+link)
	}
	invalid("/inner", "a read at a link to a directory")
	c.Symlink(t, name, dir+"/dangling", dir+"/elsewhere")
	invalid("/dangling", "a read at a dangling link")
	invalid("/dangling/kept", "a read through a dangling link")

	invalid("/real", "a read at a directory")
	invalid("/real/kept/below", "a read where a file is in the way")
	invalid("/real/../real/kept", "a read at a path with ..")
	refused(t, func() error { _, err := c.Caller.ReadFile(ctx, name, "/"); return err }(), http.StatusUnprocessableEntity, machineapi.CodeInvalid, "a read at /")
	_, err = read("/real/missing")
	refused(t, err, http.StatusNotFound, machineapi.CodeFileNotFound, "a read of a file that is not there")

	got, err = read("/real/kept")
	require.NoError(t, err, "the file the links name")
	assert.Equal(t, "kept", string(got), "the file the links name is unchanged")
}

// CursorExpired checks that a cursor older than the log keeps is 410, so the caller lists again,
// while the cursor of a list taken after is served.
func CursorExpired(t *testing.T, c Config) {
	c = c.check(t)
	require.NotNil(t, c.ExpireLog, "Config.ExpireLog")
	ctx := t.Context()
	before, err := c.Caller.Machines(ctx)
	require.NoError(t, err)
	name := unique("expired")
	create(t, c.Caller, name, c.Spec)
	waitPhase(t, c, c.Caller, name, machineapi.PhaseRunning)
	c.ExpireLog(t)

	_, err = c.Caller.Events(ctx, before.Cursor)
	refused(t, err, http.StatusGone, machineapi.CodeCursorExpired, "a cursor older than the log keeps")
	after, err := c.Caller.Machines(ctx)
	require.NoError(t, err)
	_, err = c.Caller.Events(ctx, after.Cursor)
	require.NoError(t, err, "the cursor of a list taken after is served")
}

// CallerOnly checks that a service's callerOnly is read back as given.
func CallerOnly(t *testing.T, c Config) {
	c = c.check(t)
	spec := c.Spec
	spec.Services = slices.Clone(spec.Services)
	spec.Services[0].CallerOnly = true
	name := unique("calleronly")
	create(t, c.Caller, name, spec)
	m, err := c.Caller.Machine(t.Context(), name)
	require.NoError(t, err)
	require.Len(t, m.Spec.Services, len(spec.Services))
	assert.True(t, m.Spec.Services[0].CallerOnly, "callerOnly of %s", m.Spec.Services[0].Name)
}
