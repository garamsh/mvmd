package signer

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAnAuthorityWhoseKeyIsNotItsCertificatesIsRefused(t *testing.T) {
	a, err := newAuthorities(recoveryPublic(t), time.Now())
	require.NoError(t, err)
	require.NoError(t, a.check(), "control: authorities made together hold together")
	a.host.key = a.operator.key
	assert.ErrorIs(t, a.check(), errCorrupt, "the host authority's certificate with the operator authority's key")
}
