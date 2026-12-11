package inventory

import (
	"context"
	"net/netip"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/naru/lib/layout"
	"github.com/garamsh/naru/lib/layout/pki"
)

type profileStore struct {
	Store
	raw []byte
}

func (s profileStore) GetProfile(context.Context) ([]byte, error) { return s.raw, nil }

func TestAStoredProfileWithAnAPIClientCAIsReadAndAdmitsNoHost(t *testing.T) {
	ca, err := pki.New("clients")
	require.NoError(t, err)
	mesh := netip.MustParsePrefix("10.201.0.0/24")
	raw, err := layout.HostProfile{
		FirecrackerSHA256: strings.Repeat("a", 64),
		Orch:              layout.ProfileOrch{URL: "https://orch.example:8443", CASHA256: strings.Repeat("a", 64)},
		MachinePool:       netip.MustParsePrefix("10.200.0.0/16"),
		MeshPool:          &mesh,
		APIClientCA:       string(ca.CertPEM),
	}.Marshal()
	require.NoError(t, err)
	svc := &service{store: profileStore{raw: raw}}

	got, err := MeshPool(t.Context(), svc.store)
	require.NoError(t, err)
	assert.Equal(t, mesh, got)
	shownProfile, err := svc.Profile(t.Context())
	require.NoError(t, err)
	assert.NotContains(t, string(shownProfile), "apiClientCA")

	_, err = svc.planJoined(t.Context(), Pending{})
	require.ErrorIs(t, err, ErrConflict)
	assert.ErrorContains(t, err, "apiClientCA is refused: remove it")
}
