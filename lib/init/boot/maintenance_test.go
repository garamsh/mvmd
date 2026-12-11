package boot_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/mvmd/lib/init/boot"
	"github.com/garamsh/mvmd/lib/init/config"
)

const (
	maintSHA = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	maintKey = "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n-----END PUBLIC KEY-----\n"
	joinSeed = `apiVersion: naru.garam.sh/v1alpha1
kind: NodeConfig
spec:
  join:
    orch:
      url: https://orch.example.test:7500
      caSHA256: ` + maintSHA + `
    enrollKey: naru-ek-fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210
`
	// brokenSeed is refused before the network comes up, and still names orch.
	brokenSeed = `apiVersion: naru.garam.sh/v1alpha1
kind: NodeConfig
spec:
  bogus: 1
  join:
    orch:
      url: https://orch.example.test:7500
      caSHA256: ` + maintSHA + `
`
)

func anchor(t *testing.T, a boot.Anchor) []byte {
	t.Helper()
	b, err := json.Marshal(a)
	require.NoError(t, err)
	return b
}

func hostd(t *testing.T, r *recorder) config.Service {
	t.Helper()
	require.Len(t, r.startedSvc, 1, "calls: %v", r.calls)
	assert.Equal(t, "naru-hostd", r.startedSvc[0].Name)
	return r.startedSvc[0]
}

func TestRun_ARefusedSeedlessHostThatKeptAnAnchorServesMaintenanceOnItsStoredNetwork(t *testing.T) {
	r := seedless(t)
	r.stored = nil // the store was reset: there is no configuration
	r.anchor, r.hasAnchor = anchor(t, boot.Anchor{OrchURL: "https://orch.example.test:7500", OrchCASHA256: maintSHA, RevocationPublicKey: maintKey}), true

	_, err := runStored(r)

	require.Error(t, err, "the refusal itself is unchanged")
	svc := hostd(t, r)
	assert.Equal(t, "/bin/naru-hostd", svc.Binary)
	assert.Contains(t, svc.Args, "--maintenance")
	assert.Contains(t, svc.Args, "--orch-url=https://orch.example.test:7500")
	assert.Contains(t, svc.Args, "--orch-ca-sha256="+maintSHA)
	assert.Contains(t, svc.Args, "--revocation-public-key=/run/naru-hostd/maintenance-revocation.pub")
	require.Len(t, r.wrote, 1)
	assert.Equal(t, "/run/naru-hostd/maintenance-revocation.pub", r.wrote[0].Path)
	assert.Equal(t, maintKey, r.wrote[0].Content)
	assert.Empty(t, r.api, "no Node API: only hostd's maintenance mode is served")
}

func TestRun_ASeedRefusedBeforeTheDataDiskMountsStillReadsTheAnchorAndNetworkStoredOnIt(t *testing.T) {
	r := &recorder{raw: "not: [a configuration"}
	r.anchor, r.hasAnchor = anchor(t, boot.Anchor{OrchURL: "https://orch.example.test:7500", OrchCASHA256: maintSHA, RevocationPublicKey: maintKey}), true
	r.storedNetwork, r.hasNetwork = []byte(validNetwork), true

	_, err := runStored(r)

	require.Error(t, err)
	assert.Equal(t, config.DataDisk{Label: "NARUDATA", MountPoint: "/var/lib/naru"}, r.mounted, "the default label and mount point")
	svc := hostd(t, r)
	assert.Contains(t, svc.Args, "--orch-url=https://orch.example.test:7500", "the stored anchor, which the seed did not give")
	assert.Equal(t, maintKey, r.wrote[0].Content)
	require.Len(t, r.appliedAll, 1)
	assert.Equal(t, "eth0", r.appliedAll[0].Interfaces[0].Name, "the stored network-config")
	assert.False(t, r.discarded, "maintenance carries out no reset")
}

func TestRun_AHostWhoseDataDiskCannotBeMountedInMaintenanceIsRefusedWithNoMaintenanceMode(t *testing.T) {
	r := &recorder{raw: "not: [a configuration", diskErr: errors.New("no such disk")}
	r.anchor, r.hasAnchor = anchor(t, boot.Anchor{OrchURL: "https://orch.example.test:7500", OrchCASHA256: maintSHA, RevocationPublicKey: maintKey}), true

	_, err := runStored(r)

	require.Error(t, err)
	assert.Empty(t, r.started)
	assert.Empty(t, r.startedSvc, "fail closed: no anchor could be read")
}

func TestRun_AHostWithNoAnchorIsRefusedWithNoMaintenanceMode(t *testing.T) {
	r := seedless(t)
	r.stored = nil

	_, err := runStored(r)

	require.Error(t, err)
	assert.Empty(t, r.started)
}

func TestRun_NoMaintenanceModeWithoutARevocationKeyToCheckOperatorsAgainst(t *testing.T) {
	r := seedless(t)
	r.stored = nil
	r.anchor, r.hasAnchor = anchor(t, boot.Anchor{OrchURL: "https://orch.example.test:7500", OrchCASHA256: maintSHA}), true

	_, err := runStored(r)

	require.Error(t, err)
	assert.Empty(t, r.started)
}

func TestRun_TheSeedsFingerprintIsTheOneTrustedNotAStoredOne(t *testing.T) {
	r := &recorder{raw: brokenSeed}
	other := strings.Repeat("ab", 32)
	r.anchor, r.hasAnchor = anchor(t, boot.Anchor{OrchURL: "https://evil.example.test:1", OrchCASHA256: other, RevocationPublicKey: maintKey}), true

	_, err := runStored(r)

	require.Error(t, err)
	assert.Empty(t, r.started, "a stored key is not taken under another fingerprint: the seed's anchor has none")
}

func TestRun_ASeedRefusedBeforeTheNetworkIsBroughtUpOnTheNetworkConfigItNames(t *testing.T) {
	r := &recorder{raw: brokenSeed}
	r.anchor, r.hasAnchor = anchor(t, boot.Anchor{OrchURL: "https://orch.example.test:7500", OrchCASHA256: maintSHA, RevocationPublicKey: maintKey}), true

	_, err := runStored(r)

	require.Error(t, err)
	svc := hostd(t, r)
	assert.Contains(t, svc.Args, "--orch-ca-sha256="+maintSHA, "the fingerprint is the seed's")
	require.Len(t, r.appliedAll, 1)
	assert.Equal(t, "eth0", r.appliedAll[0].Interfaces[0].Name, "the seed's own network-config, which the refused boot did not apply")
}

// signerFlags are the flags of hostd's maintenance mode that tell it of the signer (naru ADR 0129).
func signerFlags(svc config.Service) []string {
	var out []string
	for _, a := range svc.Args {
		if strings.HasPrefix(a, "--signer-") {
			out = append(out, a)
		}
	}
	return out
}

func TestRun_MaintenanceIsToldWhatTheSeedSaysOfTheSigner(t *testing.T) {
	const signer = "  signer:\n    peerNames: [192.168.0.40]\n"
	named := strings.Replace(brokenSeed, "kind: NodeConfig\n", "kind: NodeConfig\nmetadata:\n  name: naru-control-1\n", 1)
	const restore = "    restore:\n      bundle: c2VhbGVk\n      authorisation: '{\"signed\":\"restore\"}'\n      recoveryKey: /k\n      passphraseFile: /p\n"
	// keyed carries the revocation key itself, for a host whose data disk, and the stored anchor on
	// it, cannot be read.
	keyed := brokenSeed + "  host:\n    revocationPublicKey: |\n      " + strings.ReplaceAll(strings.TrimSpace(maintKey), "\n", "\n      ") + "\n"
	stored := anchor(t, boot.Anchor{OrchURL: "https://orch.example.test:7500", OrchCASHA256: maintSHA, RevocationPublicKey: maintKey})
	restoreFlags := []string{
		"--signer-node=naru-control-1",
		"--signer-restore=/run/naru-hostd/maintenance-restore.authorisation",
		"--signer-restore-bundle=/run/naru-hostd/maintenance-restore.bundle",
	}
	for name, c := range map[string]struct {
		raw string
		// holds and holdsErr are what the mounted data disk says of the signer's directory; diskErr
		// keeps it from being mounted.
		holds             bool
		holdsErr, diskErr error
		flags             []string
		wrote             map[string]string
	}{
		"a seed without spec.signer":      {raw: brokenSeed},
		"a signer host without a restore": {raw: named + signer, flags: []string{"--signer-node=naru-control-1"}},
		"a signer host with a restore": {
			raw: named + signer + restore, flags: restoreFlags,
			wrote: map[string]string{
				"/run/naru-hostd/maintenance-restore.authorisation": `{"signed":"restore"}`,
				"/run/naru-hostd/maintenance-restore.bundle":        "c2VhbGVk",
			},
		},
		"a seed that does not parse": {raw: "not: [a configuration", flags: []string{"--signer-unknown=the seed's user-data does not parse: "}},
		"no seed":                    {flags: []string{"--signer-unknown=the host has no seed to read spec.signer from"}},
		"a seed with spec.signer and no metadata.name": {
			raw: brokenSeed + signer + restore, flags: []string{"--signer-unknown=the seed has spec.signer and no metadata.name"},
		},
		"a seed without spec.signer on a disk that holds the signer's directory": {
			raw: brokenSeed, holds: true, flags: []string{"--signer-unknown=the seed has no spec.signer and the data disk holds the signer's directory"},
		},
		"a seed without spec.signer on a disk whose signer's directory cannot be read": {
			raw: brokenSeed, holdsErr: errors.New("permission denied"), flags: []string{"--signer-unknown=whether the data disk holds the signer's directory cannot be read: permission denied"},
		},
		"a seed without spec.signer on a disk that cannot be mounted keeps the seed's word": {
			raw: keyed, holds: true, diskErr: errors.New("no such disk"),
		},
		"a signer host on a disk that holds the signer's directory keeps its flags": {
			raw: named + signer, holds: true, flags: []string{"--signer-node=naru-control-1"},
		},
		"a signer host with a restore on a disk that holds the signer's directory keeps its flags": {
			raw: named + signer + restore, holds: true, flags: restoreFlags,
			wrote: map[string]string{
				"/run/naru-hostd/maintenance-restore.authorisation": `{"signed":"restore"}`,
				"/run/naru-hostd/maintenance-restore.bundle":        "c2VhbGVk",
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := &recorder{raw: c.raw}
			if c.raw == "" {
				r = seedless(t)
				r.stored = nil
			}
			r.anchor, r.hasAnchor = stored, true
			r.holdsSigner, r.holdsSignerErr, r.diskErr = c.holds, c.holdsErr, c.diskErr

			_, err := runStored(r)

			require.Error(t, err)
			got := signerFlags(hostd(t, r))
			require.Len(t, got, len(c.flags), "flags: %v", got)
			for i, f := range c.flags {
				assert.True(t, strings.HasPrefix(got[i], f), "%q is %q", got[i], f)
			}
			wrote := map[string]string{}
			for _, f := range r.wrote {
				if f.Path != "/run/naru-hostd/maintenance-revocation.pub" {
					wrote[f.Path] = f.Content
				}
			}
			if len(wrote) == 0 {
				wrote = nil
			}
			assert.Equal(t, c.wrote, wrote, "files")
		})
	}
}

func TestRun_AHostWhoseNetworkConfigIsUnusableGetsDHCPInMaintenance(t *testing.T) {
	r := &recorder{raw: brokenSeed, network: "not: [a network"}
	r.anchor, r.hasAnchor = anchor(t, boot.Anchor{OrchURL: "https://orch.example.test:7500", OrchCASHA256: maintSHA, RevocationPublicKey: maintKey}), true

	_, err := runStored(r)

	require.Error(t, err)
	hostd(t, r)
	require.Len(t, r.appliedAll, 1)
	require.Len(t, r.appliedAll[0].Interfaces, 1)
	assert.True(t, r.appliedAll[0].Interfaces[0].DHCP)
}

func TestRun_NoSecondHostdIsStartedInMaintenanceWhenHostdWasStartedAndTheBootRefused(t *testing.T) {
	r := &recorder{raw: joinSeed, startErr: errors.New("no")}
	r.anchor, r.hasAnchor = anchor(t, boot.Anchor{OrchURL: "https://orch.example.test:7500", OrchCASHA256: maintSHA, RevocationPublicKey: maintKey}), true

	_, err := runStored(r)

	require.Error(t, err)
	assert.Equal(t, []string{"naru-hostd"}, r.started, "started once, by the boot")
}

func TestRun_ABootThatSucceedsStoresTheAnchorOfItsOrch(t *testing.T) {
	r := &recorder{raw: joinSeed}

	_, err := runStored(r)

	require.NoError(t, err)
	var got boot.Anchor
	require.NoError(t, json.Unmarshal(r.anchorSaved, &got))
	assert.Equal(t, boot.Anchor{OrchURL: "https://orch.example.test:7500", OrchCASHA256: maintSHA}, got)
	// The control: a Node that names no orch stores none.
	none := &recorder{raw: validConfig}
	_, err = runStored(none)
	require.NoError(t, err)
	assert.Nil(t, none.anchorSaved)
}

func TestReason_IsTheRefusalOnOneLineCutToItsBound(t *testing.T) {
	short := boot.Reason(errors.New("mount the system extensions:\n\textension \"naru-orch\":  no entry"))
	long := boot.Reason(errors.New(strings.Repeat("word ", 200)))

	assert.Equal(t, `mount the system extensions: extension "naru-orch": no entry`, short)
	assert.Len(t, long, 300)
	assert.True(t, strings.HasSuffix(long, "..."))
}
