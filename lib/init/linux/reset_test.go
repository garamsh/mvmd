package linux

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/naru/lib/init/config"
	"github.com/garamsh/naru/lib/init/extension"
	"github.com/garamsh/naru/lib/init/store"
	"github.com/garamsh/naru/lib/wire"
)

func TestClearDataDisk_KeepsTheStoredConfigurationTheExtensionsAndTheHostsIdentity(t *testing.T) {
	mnt := t.TempDir()
	kept := []string{
		"config/store.yaml", "extensions/0a1b.raw", "lost+found/x",
		"hostd/host.key", "hostd/host.crt", "hostd/host.retire", "hostd/serving.pem",
	}
	removed := []string{
		"hostd/crl.json", "hostd/wg.key", "hostd/networks.json", "hostd/leader-token", "hostd/client-ca.pem",
		"mvmd/state/a", "signer/node/tls.crt", "orch/etcd/member", "reset-me",
	}
	for _, f := range append(slices.Clone(kept), removed...) {
		require.NoError(t, os.MkdirAll(filepath.Dir(filepath.Join(mnt, f)), 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(mnt, f), []byte("x"), 0o600))
	}
	h := &Host{dataMountPoint: mnt}

	require.NoError(t, h.ClearDataDisk())

	for _, f := range kept {
		assert.FileExists(t, filepath.Join(mnt, f))
	}
	for _, f := range removed {
		assert.NoFileExists(t, filepath.Join(mnt, f))
	}
	for _, d := range []string{"mvmd", "signer", "orch"} {
		assert.NoDirExists(t, filepath.Join(mnt, d))
	}
}

func TestClearDataDisk_RemovesAFileWhereADirectoryOfKeptPathsBelongs(t *testing.T) {
	mnt := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(mnt, "hostd"), []byte("x"), 0o600))
	h := &Host{dataMountPoint: mnt}

	require.NoError(t, h.ClearDataDisk())

	assert.NoFileExists(t, filepath.Join(mnt, "hostd"))
}

func TestDataResetKeeps_NamesTheStoreAndTheExtensionsInitReads(t *testing.T) {
	assert.Contains(t, wire.DataResetKeeps, store.Dir)
	assert.Contains(t, wire.DataResetKeeps, extension.Dir)
}

func TestClearDataDisk_RefusesWhenNothingIsMounted(t *testing.T) {
	assert.Error(t, (&Host{}).ClearDataDisk())
}

func TestWipeDataDisk_UnmountsAndZeroesTheFirstAndLastMiB(t *testing.T) {
	dev := filepath.Join(t.TempDir(), "disk")
	disk := bytes.Repeat([]byte{0xAB}, 3*blankProbe)
	require.NoError(t, os.WriteFile(dev, disk, 0o600))
	var unmounted []string
	h := &Host{dataMountPoint: "/var/lib/naru", unmount: func(dir string) error { unmounted = append(unmounted, dir); return nil }}

	require.NoError(t, h.WipeDataDisk(config.DataDisk{Device: dev, MountPoint: "/var/lib/naru"}))

	assert.Equal(t, []string{"/var/lib/naru"}, unmounted)
	got, err := os.ReadFile(dev)
	require.NoError(t, err)
	assert.Len(t, got, len(disk))
	assert.Equal(t, make([]byte, blankProbe), got[:blankProbe])
	assert.Equal(t, make([]byte, blankProbe), got[len(got)-blankProbe:])
	assert.Equal(t, disk[blankProbe:2*blankProbe], got[blankProbe:2*blankProbe], "only the two ends are blanked")
	f, err := os.Open(dev)
	require.NoError(t, err)
	defer f.Close()
	ok, err := isBlankDisk(f)
	require.NoError(t, err)
	assert.True(t, ok, "the disk is blank by the rule that formats a blank disk")
	assert.Empty(t, h.dataMountPoint)
}

func TestWipeDataDisk_DoesNotTouchTheDiskWhenItCannotBeUnmounted(t *testing.T) {
	dev := filepath.Join(t.TempDir(), "disk")
	disk := bytes.Repeat([]byte{0xAB}, 2*blankProbe)
	require.NoError(t, os.WriteFile(dev, disk, 0o600))
	h := &Host{dataMountPoint: "/var/lib/naru", unmount: func(string) error { return os.ErrPermission }}

	assert.Error(t, h.WipeDataDisk(config.DataDisk{Device: dev}))

	got, _ := os.ReadFile(dev)
	assert.Equal(t, disk, got)
}

func TestHoldsSigner_IsADataDiskWhoseSignerDirectoryHasAnything(t *testing.T) {
	mnt := t.TempDir()
	h := &Host{dataMountPoint: mnt}
	holds, err := h.HoldsSigner()
	require.NoError(t, err)
	assert.False(t, holds, "no signer directory")

	dir := filepath.Join(mnt, "signer")
	require.NoError(t, os.Mkdir(dir, 0o700))
	holds, err = h.HoldsSigner()
	require.NoError(t, err)
	assert.False(t, holds, "an empty signer directory")

	require.NoError(t, os.WriteFile(filepath.Join(dir, "root.key"), []byte("x"), 0o600))
	holds, err = h.HoldsSigner()
	require.NoError(t, err)
	assert.True(t, holds)
}

func TestHoldsSigner_RefusesWhatItCannotRead(t *testing.T) {
	_, err := (&Host{}).HoldsSigner()
	require.Error(t, err, "a data disk that is not mounted")

	mnt := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(mnt, "signer"), []byte("x"), 0o600))
	_, err = (&Host{dataMountPoint: mnt}).HoldsSigner()
	require.Error(t, err, "a signer path that is no directory")
}
