package orchd_test

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/mvmd/orch/internal/orchtest"
)

// storeProfile writes the profile key as an earlier release did, past the checks PUT makes.
func (o *one) storeProfile(t *testing.T, yaml []byte) {
	t.Helper()
	_, err := o.c.Members[0].Etcd().Put(t.Context(), "/naru/orch/profile", string(yaml))
	require.NoError(t, err)
}

func TestAProfileStoredWithTheRetiredGuestFieldIsReadWithoutIt(t *testing.T) {
	o := startOne(t, orchtest.Options{})
	// What a release before 5f1e5e94 stored: the profile with the guest digests.
	old := append(meshProfileYAML(t, "10.200.0.0/16", "10.99.0.0/24"),
		"guest:\n  default_kernel: naru\n  kernels:\n    naru: {path: /k/naru, sha256: "+joinDigest+"}\n"...)
	o.storeProfile(t, old)

	got, err := o.reader.Profile(t.Context())
	require.NoError(t, err)
	assert.NotContains(t, string(got.Profile), "guest")
	assert.Contains(t, string(got.Profile), "10.200.0.0/16", "the rest of it is kept")
	// The mesh pool the passes read, and the profile a host is built from.
	joined := o.admitSeeded(t, newHost(t, "h-0123456789abcdef"))
	assert.Equal(t, "10.99.0.1", joined.MeshAddress)

	// Setting such a file is still refused, and so is no 500 a stored profile that does not parse.
	assert.Equal(t, http.StatusBadRequest, status(o.op.SetProfile(t.Context(), old)))
	o.storeProfile(t, append(meshProfileYAML(t, "10.200.0.0/16", "10.99.0.0/24"), "gone: true\n"...))
	_, err = o.reader.Profile(t.Context())
	assert.Equal(t, http.StatusConflict, status(err))
	assert.ErrorContains(t, err, "naructl host profile set")
	require.NoError(t, o.op.SetProfile(t.Context(), meshProfileYAML(t, "10.200.0.0/16", "10.99.0.0/24")), "the fix works")
}
