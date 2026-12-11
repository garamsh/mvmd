package store_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/naru/lib/init/config"
	"github.com/garamsh/naru/lib/init/store"
	"github.com/garamsh/naru/lib/wire"
)

const doc = `apiVersion: naru.garam.sh/v1alpha1
kind: NodeConfig
metadata:
  name: node-1
spec:
  services:
    - name: mvmd
      binary: /usr/bin/mvmd
      args: ["--state-dir", "/var/lib/mvmd"]
      env:
        MVMD_LOG: debug
  dataDisk:
    label: NARUDATA
    mountPoint: /var/lib/naru
  network:
    forwarding: []
  pki:
    authorities: []
    certificates: []
  files:
    - path: /run/mvmd/config.json
      mode: "0600"
      content: |
        {"listen": ":8080"}
      restart: [mvmd]
`

func parsed(t *testing.T) config.NodeConfig {
	t.Helper()
	cfg, err := config.Parse([]byte(doc))
	require.NoError(t, err)
	return cfg
}

func TestStore_LoadReturnsWhatSaveWrote(t *testing.T) {
	s := store.New(t.TempDir())
	want := store.Stored{Revision: 3, BaseSha256: store.Digest([]byte(doc)), Config: parsed(t)}

	require.NoError(t, s.Save(want))
	got, err := s.Load()

	require.NoError(t, err)
	assert.Equal(t, want, got)
}

func TestStore_SaveReplacesAndLeavesNothingBeside(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "config")
	s := store.New(dir)
	require.NoError(t, s.Save(store.Stored{Revision: 1, Config: parsed(t)}))
	require.NoError(t, s.Save(store.Stored{Revision: 2, Config: parsed(t)}))

	got, err := s.Load()

	require.NoError(t, err)
	assert.Equal(t, 2, got.Revision)
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	assert.Equal(t, store.FileName, entries[0].Name())
	info, err := entries[0].Info()
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm(), "the store holds secrets")
}

func TestStore_ASaveThatFailsLeavesThePreviousStore(t *testing.T) {
	dir := t.TempDir()
	s := store.New(dir)
	require.NoError(t, s.Save(store.Stored{Revision: 1, Config: parsed(t)}))
	require.NoError(t, os.Chmod(dir, 0o500))
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	if f, err := os.CreateTemp(dir, "probe"); err == nil {
		_ = f.Close()
		t.Skip("the directory is writable despite its mode, as for root")
	}

	err := s.Save(store.Stored{Revision: 2, Config: parsed(t)})

	require.Error(t, err)
	got, err := s.Load()
	require.NoError(t, err)
	assert.Equal(t, 1, got.Revision)
}

func TestStore_LoadWithoutAStoreIsNotFound(t *testing.T) {
	_, err := store.New(t.TempDir()).Load()

	assert.ErrorIs(t, err, store.ErrNotFound)
}

func TestStore_LoadRefusesWhatDoesNotValidate(t *testing.T) {
	tests := map[string]string{
		"not YAML":                   "revision: [",
		"an unknown field":           "revision: 1\nbogus: 2\nconfig: {}\n",
		"a configuration that fails": "revision: 1\nbaseSha256: x\nconfig:\n  apiVersion: naru.garam.sh/v1alpha1\n",
		"a negative revision":        "revision: -1\nconfig: {}\n",
	}
	for name, content := range tests {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(dir, store.FileName), []byte(content), 0o600))

			_, err := store.New(dir).Load()

			require.Error(t, err)
			assert.NotErrorIs(t, err, store.ErrNotFound)
			assert.NotErrorIs(t, err, store.ErrUnreadable, "a store that was read and does not validate is not an unreadable one")
		})
	}
}

func TestStore_LoadOfAStoreThatCannotBeReadIsUnreadableAndNotAbsent(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(dir, store.FileName), 0o700), "a directory where the file belongs makes the read fail with an error other than not-exist")

	_, err := store.New(dir).Load()

	require.ErrorIs(t, err, store.ErrUnreadable)
	assert.NotErrorIs(t, err, store.ErrNotFound)
}

func TestDigest_IsTheSHA256OfTheBytes(t *testing.T) {
	assert.Equal(t, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", store.Digest([]byte("abc")))
}

func TestStore_SaveRefusesToWriteOverAStoreThatCannotBeRead(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, store.FileName)
	require.NoError(t, os.Mkdir(path, 0o700), "a directory where the file belongs makes the read fail with an error other than not-exist")

	err := store.New(dir).Save(store.Stored{Revision: 1})

	require.ErrorIs(t, err, store.ErrUnreadable)
	assert.ErrorContains(t, err, "reboot or repair")
	info, statErr := os.Stat(path)
	require.NoError(t, statErr)
	assert.True(t, info.IsDir(), "the store is untouched")
	entries, _ := os.ReadDir(dir)
	assert.Len(t, entries, 1, "no temporary file is left beside it")
}

func TestStore_LoadNetworkReturnsWhatSaveNetworkWroteAndNotFoundBefore(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "config")
	s := store.New(dir)
	_, err := s.LoadNetwork()
	require.ErrorIs(t, err, store.ErrNotFound)

	require.NoError(t, s.SaveNetwork([]byte("version: 1\n")))
	got, err := s.LoadNetwork()

	require.NoError(t, err)
	assert.Equal(t, "version: 1\n", string(got))
	require.NoError(t, s.SaveNetwork(nil))
	got, err = s.LoadNetwork()
	require.NoError(t, err, "an empty network-config is stored, not absent")
	assert.Empty(t, got)
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Len(t, entries, 1, "no temporary file is left")
}

func TestDiscard_RemovesTheStoreAndKeepsTheNetworkConfig(t *testing.T) {
	dir := t.TempDir()
	s := store.New(dir)
	cfg, err := config.Parse([]byte(doc))
	require.NoError(t, err)
	require.NoError(t, s.Save(store.Stored{Revision: 3, BaseSha256: "x", Config: cfg}))
	require.NoError(t, s.SaveNetwork([]byte("net")))

	require.NoError(t, s.Discard())

	_, err = s.Load()
	assert.ErrorIs(t, err, store.ErrNotFound)
	net, err := s.LoadNetwork()
	require.NoError(t, err)
	assert.Equal(t, "net", string(net))
	assert.NoError(t, s.Discard(), "discarding what is not there is not an error")
}

func TestTakeReset_ReadsTheRequestAndRemovesItFirst(t *testing.T) {
	dir := t.TempDir()
	s := store.New(dir)
	_, found, err := s.TakeReset()
	require.NoError(t, err)
	assert.False(t, found)

	for _, scope := range []string{store.ScopeStore, store.ScopeData, store.ScopeAll} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, store.ResetFileName), []byte(`{"scope":"`+scope+`"}`), 0o600))
		got, found, err := s.TakeReset()
		require.NoError(t, err)
		assert.True(t, found)
		assert.Equal(t, scope, got)
		assert.NoFileExists(t, filepath.Join(dir, store.ResetFileName), "the request is gone before it is acted on")
	}
}

func TestTakeReset_RefusesARequestItDoesNotKnowAndRemovesIt(t *testing.T) {
	for name, body := range map[string]string{"scope": `{"scope":"everything"}`, "empty": `{}`, "not json": `x`} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(dir, store.ResetFileName), []byte(body), 0o600))
			_, found, err := store.New(dir).TakeReset()
			assert.Error(t, err)
			assert.True(t, found)
			assert.NoFileExists(t, filepath.Join(dir, store.ResetFileName))
		})
	}
}

func TestAnchor_RoundTripsAndIsNotFoundBeforeItIsSaved(t *testing.T) {
	s := store.New(t.TempDir())
	_, err := s.LoadAnchor()
	assert.ErrorIs(t, err, store.ErrNotFound)
	require.NoError(t, s.SaveAnchor([]byte(`{"a":1}`)))
	got, err := s.LoadAnchor()
	require.NoError(t, err)
	assert.JSONEq(t, `{"a":1}`, string(got))
}

func TestResetFileName_IsTheBaseOfThePathHostdWrites(t *testing.T) {
	assert.Equal(t, wire.ResetMarker, filepath.Join(store.Dir, store.ResetFileName))
}

// A host's store as init wrote it before naru ADR 0114 (testdata, saved by the store of the commit before,
// d32ddc7b, from the user-data naructl wrote then for a host; its keys are left out) names
// controlPlane false on the Node and on every service, and an empty spec.pki: every field init wrote
// whole. An upgraded host reads it, and writes it again without them.
func TestStore_AHostsStoreWrittenBeforeADR0114LoadsAndIsWrittenAgainWithoutItsRetiredFields(t *testing.T) {
	old, err := os.ReadFile(filepath.Join("testdata", "host-store-before-0114.yaml"))
	require.NoError(t, err)
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, store.FileName), old, 0o600))
	s := store.New(dir)

	got, err := s.Load()

	require.NoError(t, err, "an upgraded host keeps its stored configuration")
	assert.Equal(t, 1, got.Revision)
	assert.NotEmpty(t, got.Config.Spec.Services)
	require.NoError(t, s.Save(got))
	again, err := os.ReadFile(filepath.Join(dir, store.FileName))
	require.NoError(t, err)
	assert.NotContains(t, string(again), "controlPlane")
	assert.NotContains(t, string(again), "pki")
}
