package command_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const clusterFile = `{
  "version": 1,
  "members": [
    {"name": "naru-1", "address": "192.168.0.31", "machinePrefix": "10.77.1.0/24"},
    {"name": "naru-2", "address": "192.168.0.32", "machinePrefix": "10.77.2.0/24"},
    {"name": "naru-3", "address": "192.168.0.33", "machinePrefix": "10.77.3.0/24"}
  ],
  "managementPrefix": "192.168.0.0/24",
  "egressInterface": "eth0",
  "forbiddenPrefixes": ["192.168.0.0/24"],
  "region": "aurora"
}`

const orchPin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// gen cluster-host writes the unit's flags file, and hostd's host file, under --out-dir, each
// 0644, where the packages' units read them.
func TestGenClusterHost_WritesTheUnitsFlagsWhereItsUnitReadsThem(t *testing.T) {
	dir := t.TempDir()
	file := writeIn(t, dir, "cluster.json", clusterFile)
	etc := filepath.Join(dir, "etc")

	got, err := run(t, "gen", "cluster-host", "--cluster", file, "--host", "naru-2", "--unit", "hostd", "--orch-ca-sha256", orchPin, "--out-dir", etc)
	require.NoError(t, err, got)
	env, info := filepath.Join(etc, "mvm-hostd.env"), filepath.Join(etc, "hostd", "host.json")
	assert.Equal(t, "wrote "+env+"\nwrote "+info+"\n", got)
	for _, p := range []string{env, info} {
		fi, err := os.Stat(p)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o644), fi.Mode().Perm(), p)
	}
	b, err := os.ReadFile(env)
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(string(b), "MVM_HOSTD_ARGS=--listen=0.0.0.0:7443 --advertise=192.168.0.32:7443 --host-id=naru-2 --signer-pair "), string(b))
	b, err = os.ReadFile(info)
	require.NoError(t, err)
	assert.Equal(t, `{"labels":{},"region":"aurora"}`+"\n", string(b))

	got, err = run(t, "gen", "cluster-host", "--cluster", file, "--host", "naru-2", "--unit", "signer", "--out-dir", etc)
	require.NoError(t, err, got)
	assert.Equal(t, "wrote "+filepath.Join(etc, "mvm-signer.env")+"\n", got)
}

// Without --host the member is the host's own name.
func TestGenClusterHost_TakesTheHostnameForTheMember(t *testing.T) {
	name, err := os.Hostname()
	require.NoError(t, err)
	dir := t.TempDir()
	file := writeIn(t, dir, "cluster.json", clusterFile)
	got, err := run(t, "gen", "cluster-host", "--cluster", file, "--unit", "signer", "--out-dir", dir)
	require.Error(t, err)
	assert.Contains(t, got, `"`+name+`" is not a member of the cluster`)
}

func TestGenClusterHost_RefusesAFileItCannotUseAndAPinForAnotherUnit(t *testing.T) {
	dir := t.TempDir()
	file := writeIn(t, dir, "cluster.json", strings.Replace(clusterFile, `"region": "aurora"`, `"region": ""`, 1))
	got, err := run(t, "gen", "cluster-host", "--cluster", file, "--host", "naru-1", "--unit", "signer", "--out-dir", dir)
	require.Error(t, err)
	assert.Contains(t, got, file+": region is empty")
	_, statErr := os.Stat(filepath.Join(dir, "mvm-signer.env"))
	assert.ErrorIs(t, statErr, os.ErrNotExist, "nothing is written")

	good := writeIn(t, dir, "good.json", clusterFile)
	got, err = run(t, "gen", "cluster-host", "--cluster", good, "--host", "naru-1", "--unit", "orchd", "--orch-ca-sha256", orchPin, "--out-dir", dir)
	require.Error(t, err)
	assert.Contains(t, got, "--orch-ca-sha256 is hostd's alone")
	got, err = run(t, "gen", "cluster-host", "--cluster", good, "--host", "naru-1", "--out-dir", dir)
	require.Error(t, err)
	assert.Contains(t, got, "--unit")
}
