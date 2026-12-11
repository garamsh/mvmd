# Recover a lost control member or host

Bring back one orch member whose etcd data is lost or full, and one host that is lost, refused at boot or has to be reset, while the rest of the fleet runs. It does not cover the loss of every control host ([recover-the-control-plane.md](./recover-the-control-plane.md)), and a Node is replaced and not reset ([naru ADR 0082](../../architecture/naru/adr/0082-a-host-resets-its-store-its-data-disk-or-both-through-post-v1-reset-at-its-next-boot-and-a-refused-host-serves-maintenance-mode-to-operators-under-orchs-host-ca.md)). The designs are [naru ADR 0088](../../architecture/naru/adr/0088-orch-compacts-defragments-and-bounds-its-etcd-by-a-share-of-the-data-disk-drops-events-by-age-removes-a-member-that-stays-out-for-it-to-rejoin-empty-and-init-grows-the-data-file-system-to-its-disk.md) for the member and [naru ADR 0082](../../architecture/naru/adr/0082-a-host-resets-its-store-its-data-disk-or-both-through-post-v1-reset-at-its-next-boot-and-a-refused-host-serves-maintenance-mode-to-operators-under-orchs-host-ca.md) for the host, with [orch.md](../../architecture/naru/orch.md) and [host.md](../../architecture/naru/host.md).

The orch commands take `--orch-url`, `--orch-ca`, `--identity` and `--passphrase-file`, and the host commands the client file of `naructl host`, as in [first-hosts.md](./first-hosts.md). `TestFleet_TheLeaderRemovesAMemberThatStaysOutOnlyWhileTheOthersAnswerAndItRejoinsEmptyWhenItStarts` (`tooling/qemu/tests/housekeeping_fleet_test.go`) runs part 1, and `TestFleet_AWipeOfTheDataDiskMakesTheHostFormatItAgainAtItsNextBoot`, `TestFleet_AResetOfAJoinedHostsDataKeepsItsStoredConfiguration`, `TestNode_ASignerHostsDataIsResetOnlyWithARestoreForItAndItsSignerRestoresItselfAtTheNextBoot` and `TestFleet_ARefusedHostIsReachableInMaintenanceByACertificateUnderOrchsAuthorityAndRefusedOnceItIsRevoked` (`tooling/qemu/tests/reset_fleet_test.go`) run parts 3 and 4.

## 1. A control member that lost its data, or whose disk is full

No command is needed while the other members keep their quorum: the leader removes a member that has been unreachable for 30 minutes (`spec.orch.departAfter`), when the cluster has three members or more and every other member answers, and the member rejoins empty when it starts.

1. Check the other members answer: `naructl group list` and `naructl host list` on them still work.
2. Make the member start with room. A member whose data disk filled up has no space for the log it replays, so give it room first: enlarge the data disk at the hypervisor, and reboot the Node, since init grows the data file system to its disk at boot (`data disk file system grown` on the console).
3. Or give it a blank data disk and the Node's user-data, as in [recover-the-control-plane.md](./recover-the-control-plane.md) step 2, with `spec.orch.join` set to a running member's client URL and the state `existing`, and no `initialCluster`.
4. Start the Node. At start the member asks the cluster whether it still lists a member of its name; one that is no longer listed discards its member directory (`discarded the member directory of a member the cluster removed`) and adds itself through the peers, then syncs from them.
5. Read it back: `naructl host list` and `naructl group list` on the rejoined member match the others, and its console shows no `no space left on device`.

A member that is down for 30 minutes of maintenance is removed too and rejoins empty by the same path. The quota of one eighth of the data disk, within 128 MiB and 2 GiB, and a disk under 1 GiB refused at start, are in naru ADR 0088: a control host's data disk is 8 GiB in the release's harness.

## 2. A host that is lost

1. Move what it runs: a stateless group keeps its count on the hosts that answer, so its member is made on another host that fits with no command (`TestFleet_AStatelessMemberOfAHostThatStopsAnsweringIsMadeOnTheOtherHostWithNoDrain`, `tooling/qemu/tests/lost_host_fleet_test.go`), and a stateful member waits until its fence has lapsed before it is made elsewhere (`TestFleet_GroupsKeepTheCountRollDrainReplaceOnALabelChangeAndFenceAStatefulMember`, `tooling/qemu/tests/orch_fleet_test.go`). `naructl host drain <host ID>` moves the members ahead of time while the host still answers.
2. Forget it: `naructl host remove <host ID>`. It frees the host's Machine prefix, and its certificate stays valid.
3. Revoke the certificate by the host ID: `naructl signer revoke-host --admin <admin> --passphrase-file <passphrase file> --host-id <host ID>` (`--socket`, or `--host-ca <host authority file>` and `--endpoint`, as for `naructl operator revoke`). The signer revokes every serial it holds for the host in one signed list and prints each with `revoked`; `naructl signer lookup-host` with the same flags lists them first, and `naructl operator revoke --serial` revokes one. A host the signer holds no serial for is refused with a message that names `naructl signer register-host`: register the serial from the pair `gen node` wrote for the host (`openssl x509 -noout -serial -in <tls.crt>`, [rotate-a-host.md](./rotate-a-host.md) part 1) and run the command again. For a control host whose signer issues it its own certificate (`spec.signer.nodeNames`), that certificate is held only at the host's own signer: give `--endpoint` once for each control host that runs a signer, as for `revoke-orch` in part 5, and each prints `revoked every serial it holds` or `holds no serial`. The revocation ends that host's own certificate: its signer removes it, its Node API and hostd stop answering, and none is issued again until its signer is initialised or joined again into a blank directory.
4. A replacement joins as a new host: [first-hosts.md](./first-hosts.md) steps 7 and 8.

## 3. A host that runs but must be reset

`naructl reset --scope <scope> --confirm <host ID> --identity <person file> --passphrase-file <passphrase file> --host-ca <host authority file> --endpoint <host address>` reboots the host, and init carries the reset out after it mounts the data disk. `<host ID>` is `hostId` of `naructl host`; a different one is refused with nothing done.

- `store`: removes the stored configuration, so the host runs from its seed again at revision 0.
- `data`: removes everything on the data disk but the stored configuration, the system extensions it names and the host's identity, so the host comes back with the certificate it serves now ([naru ADR 0129](../../architecture/naru/adr/0129-a-reset-of-scope-data-keeps-the-hosts-identity-the-system-extensions-and-the-stored-configuration-and-a-signer-host-is-reset-only-of-its-data-with-a-restore-for-it-superseding-adr-0082-in-part.md)).
- `all`: blanks the data disk, and the host formats it again at its next boot.

For `all` the call is refused with 409 `revoked-pair` while the pair the configuration names is revoked: rotate the pair first ([rotate-a-host.md](./rotate-a-host.md)).

A host that runs the signer (`spec.signer`) holds the signer's authorities on its data disk:

- `all` is refused with 409 `signer-host`. Re-install the host from the release disks with a blank data disk, as [recover-the-control-plane.md](./recover-the-control-plane.md) does.
- `data` is refused with 409 `signer-restore` unless the host's configuration holds `spec.signer.restore` with root's restore request for this Node's `metadata.name` (`--host-id naru-<name>`, not the host ID the reset is confirmed with), for the bundle in `spec.signer.restore.bundle`, with at least 10 minutes left: the reboot comes between the reset and the signer's check, and the message names the check a refused request failed. Sign it as in recover-the-control-plane.md step 2, put it in the host's configuration with `naructl apply` as `spec.signer.restore` in place of `spec.signer.bootstrap`, with the bundle and the two recovery files of recover-the-control-plane.md step 3, then reset: the reset keeps the stored configuration, so the signer restores itself at the next boot (`restored the authorities from a bundle` on the console). Remove `spec.signer.restore` and the recovery files once it has.
- In maintenance mode the same rule is read from the seed. With no seed, or one that does not parse, `data` and `all` are refused with `signer-host` and `store` is not.

## 4. A host that refuses to boot

A host whose boot sequence was refused serves maintenance mode: only `GET /v1/maintenance` and `POST /v1/reset`, to client certificates under orch's host authority, so an operator certificate reaches it and a revoked one does not.

1. Read the reason from the host's console, which logs why the boot was refused, or from `GET /v1/maintenance` with an operator's certificate.
2. Reset it with the scope the reason points to (part 3), usually `store`, and wait for the next boot.

Maintenance mode fails closed. A host that never enrolled, and one whose refusal came before the network with no orch fingerprint on its seed, has none: such a host is reached on its console and re-installed as in first-hosts.md.

## 5. A control member whose key is lost or stolen

A member renews its own certificate under its key ([naru ADR 0123](../../architecture/naru/adr/0123-an-orch-member-renews-its-certificate-under-its-key-in-its-last-90-days-keeps-it-on-the-data-disk-presents-it-from-the-next-handshake-and-trusts-a-re-signing-of-an-authority-it-holds-superseding-adr-0121-in-part.md)), so revoking the one serial you know (`naructl operator revoke --serial`) leaves the renewals issued from it valid. Revoke the member by name instead, on every signer, since its renewals are recorded only at the signer of its own control host:

1. Revoke it: `naructl signer revoke-orch --admin <admin> --passphrase-file <passphrase file> --name <member> --host-ca <host authority file> --endpoint <control host> --endpoint <control host> ...`, once `--endpoint` for each control host that runs a signer (or `--socket` once for each signer on this host). It prints, for each, `naructl: the signer at <where> revoked every serial it holds for <member>` and the serials, or `naructl: the signer at <where> holds no serial for <member>`; it fails when one refused, or none held one.
2. Give the member a new key: `naructl orch csr` and `naructl orch issue`, as in [first-hosts.md](./first-hosts.md) step 3, then put the certificate in `spec.orch.certificate` and the key in its `spec.files` entry, and boot the Node again.

A member whose data disk was reset after it renewed starts with its first certificate, which its first renewal's retire revoked: its console logs `the member's first certificate will be refused` at error level. Give it a new certificate the same way, step 2.
