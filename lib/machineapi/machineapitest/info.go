package machineapitest

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/mvmd/lib/machineapi"
)

// Info checks the discovery call: the version, a spec release no older than this suite's, and
// capabilities that hold every one a created Machine reports; a move need not be among them, since
// an implementation that does not move Machines offers none. A role other than caller is 403.
func Info(t *testing.T, c Config) {
	c = c.check(t)
	ctx := t.Context()
	info, err := c.Caller.Info(ctx)
	require.NoError(t, err)
	assert.Equal(t, machineapi.Version, info.Version)
	assert.GreaterOrEqual(t, info.SpecRelease, machineapi.SpecRelease, "the server's release holds what this suite checks")
	assert.Contains(t, info.Capabilities.Snapshot, machineapi.SnapshotVolumes)
	assert.Nil(t, info.Capabilities.GPU, "a GPU is a Machine's own")

	m := create(t, c.Caller, unique("info"), c.Spec)
	assert.Subset(t, info.Capabilities.Snapshot, m.Status.Capabilities.Snapshot)
	assert.Subset(t, info.Capabilities.Move, m.Status.Capabilities.Move)
	assert.Subset(t, info.Capabilities.Resize, m.Status.Capabilities.Resize)

	if c.OtherRole != nil {
		_, err = c.OtherRole.Info(ctx)
		refused(t, err, http.StatusForbidden, machineapi.CodeForbidden, "info to another role")
	}
}
