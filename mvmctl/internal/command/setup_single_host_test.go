package command_test

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// The run itself is singlehost's to test: on a host it starts units, so these stop before it.

func TestSetupSingleHost_TakesNoArgument(t *testing.T) {
	_, err := run(t, "setup", "single-host", "--user", "alice", "extra")
	require.ErrorContains(t, err, "0 argument(s) expected, got 1")
}

func TestSetupSingleHost_NeedsTheUserTheCallersFilesAreGivenTo(t *testing.T) {
	_, err := run(t, "setup", "single-host")
	require.ErrorContains(t, err, "--user")
}
