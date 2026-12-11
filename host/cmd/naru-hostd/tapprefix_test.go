package main

import (
	"path"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/naru/host/internal/network"
)

func TestDefaultTapPrefix_IsTheOneMvmdNamesItsTapsWithAndTheHostRuleMatchesSuchATap(t *testing.T) {
	require.Equal(t, "mvmd", defaultTapPrefix)

	rules := network.Ruleset(network.Config{TapPrefix: defaultTapPrefix})

	assert.Contains(t, rules, `iifname "mvmd*" counter drop comment "microVM to the host"`)
	matched, err := path.Match(defaultTapPrefix+"*", "mvmd0123456789a")
	require.NoError(t, err)
	assert.True(t, matched, "a tap mvmd names matches the glob nftables is given")
}
