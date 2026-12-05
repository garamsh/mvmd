//go:build e2e_real

package e2e_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

// An entrypoint that is not root binds a port below 1024, as it would under a container runtime:
// the kernel's default refuses it the bind, which the guest's boot lifts.
func TestE2E_ANonRootEntrypointBindsAPortBelow1024(t *testing.T) {
	n := startNode(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	n.arm(t)
	pulled := n.pullEntry(t, "low", []string{"listen", "7"})

	req := createRequest("low", pulled.Digest)
	req.User = "65532:65532"
	n.runMachine(t, ctx, req)

	assert.Equal(t, "listening 7\n", n.entrypointOutput(t, ctx, "low"), "the entrypoint, as 65532, listens on port 7")
}
