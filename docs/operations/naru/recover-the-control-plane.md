# Recover the control plane

Bring the signer and orch back on blank control hosts from the signer's bundle and orch's sealed snapshot, after every control host lost its disk. It does not replace one member of a running cluster (a member that stays out rejoins by itself, [naru ADR 0088](../../architecture/naru/adr/0088-orch-compacts-defragments-and-bounds-its-etcd-by-a-share-of-the-data-disk-drops-events-by-age-removes-a-member-that-stays-out-for-it-to-rejoin-empty-and-init-grows-the-data-file-system-to-its-disk.md)). The designs are [signer.md](../../architecture/naru/signer.md) (bundle and restore) and [orch.md](../../architecture/naru/orch.md) (snapshots and restore, [naru ADR 0053](../../architecture/naru/adr/0053-a-member-started-with-restore-serves-only-a-snapshot-upload-and-the-operator-sends-it-the-plain-snapshot-and-the-other-members-join-it-as-new-members.md)).

`<admin>` is root's encrypted person file, `<passphrase file>` holds its passphrase, and `<recovery key>` is the file `mvmctl orch init` wrote ([first-hosts.md](./first-hosts.md), step 1) with `<recovery passphrase file>` for it. The orch commands take `--orch-url` and `--orch-ca`, and the signer commands reach a control host's Node API with `--host-ca <host authority>` and `--endpoint <address>`, as in first-hosts.md. `TestFleet_RestoresTheControlHostsFromTheSignersBundleAndOrchsSealedSnapshot` (`tooling/qemu/fleet/orch_test.go`) runs steps 2 to 5 on three package hosts that all lost their signer's and orch's state; it restores the signer with `mvm-signer restore` and starts orch with `--restore`, as a package host does.

## 1. Keep the two things the recovery needs

Do this while the control plane is healthy, and again after any change of the signer's authorities or operators. The recovery key and its passphrase are kept apart from the control hosts until step 3.

```
mvmctl signer bundle --admin <admin> --passphrase-file <passphrase file> --host-ca <host authority> --endpoint <address> --out <bundle>
mvmctl orch backup --orch-url <orch URL> --orch-ca <orch CA> --identity <admin> --passphrase-file <passphrase file> --out <sealed snapshot>
```

The bundle holds every authority key sealed to the recovery key. The snapshot is sealed to the recovery key too; orch also takes one every 6 hours on each member into `/var/lib/naru/orch/snapshots`, and `orch backup` fetches a fresh one. Both files are copied off the control hosts.

## 2. Sign the restore of host 1's signer

The signer of a blank control host restores itself at its start, from its user-data ([naru ADR 0127](../../architecture/naru/adr/0127-a-blank-signer-restores-itself-at-its-start-from-spec-signer-restore-for-roots-offline-request-bound-to-the-bundle-the-host-and-a-day-superseding-adr-0040-in-part.md)). Root signs the request for it on the workstation, for host 1's name (`metadata.name`, `naru-<name>`):

```
mvmctl signer restore --admin <admin> --passphrase-file <passphrase file> --bundle <bundle> --host-id naru-<name> --ttl 1h --out <restore request>
```

It prints `mvmctl: wrote root's restore request for <bundle> on naru-<name> to <restore request>; it restores a blank signer of that host until it expires in 1h0m0s, so remove spec.signer.restore once the signer is restored`. The request names the bundle's SHA-256, the host, a nonce and the time it was signed. The signer refuses it for another bundle or host, after it expires, when it was signed more than 5 minutes ahead of the signer's clock, and when it lives more than 24 hours from then; mvmctl signs it for at most 23 hours. It restores once per blank directory, not once: until it expires, the same request and bundle restore any blank signer of that host. Sign it shortly before step 3, with a `--ttl` that covers the boot, and remove `spec.signer.restore` in step 4 as soon as the signer is restored.

## 3. Boot the control hosts blank, host 1 restoring its signer

Each control host keeps its user-data and gets a blank data disk. Hosts 2 and 3 boot with `spec.signer.replica` and no `spec.orch`. Host 1 boots without `spec.orch` and without `spec.signer.bootstrap`, with `spec.signer.restore`:

```
mvmctl gen node ... --signer --signer-restore-bundle <bundle> --signer-restore-authorisation <restore request> \
  --signer-restore-recovery-key /run/recovery/recovery.key --signer-restore-passphrase-file /run/recovery/recovery.pass
```

and with the recovery key and its passphrase as two `spec.files` at those paths, mode `0600`, owner `6001` (the signer's user). Before it serves, the signer checks root's request, opens the bundle with the recovery key, and fills its directory; its log says `restored the authorities from a bundle`. A refused restore restores nothing: the log line `mvm-signer failed` gives the reason after `restored nothing:`, and the signer serves no authorities until a corrected user-data boots. The certificates issued before the loss verify against the restored authorities, so the hosts and operators keep their pairs, and host 1's signer issues its Node the certificate its Node API serves, so root reaches it with `--host-ca` and `--endpoint` again. This is the way the fleet test runs and the way this release supports.

**The risk.** Both recovery files are in the user-data, which stays readable on the host until it is wiped: whoever can read it holds the recovery key and the passphrase, and so every authority key in the bundle and every sealed snapshot. The user-data of step 4 (the one with `spec.orch` and `restore: true`) leaves out the two recovery files and `spec.signer.restore`, since the signer is restored by then: boot it promptly, because until then a blank signer of host 1 restores again from the same request. The files are written to tmpfs, and replacing the user-data makes init discard the stored configuration whose base no longer matches ([naru ADR 0018](../../architecture/naru/adr/0018-a-nodes-configuration-is-a-base-and-numbered-revisions-stored-on-the-data-disk-and-changed-by-merge-patch.md) item 10), so the files leave the host at that boot. Delete the user-data of this step wherever it was kept, and keep it off shared disks and out of version control. A host that runs the signer is not wiped with `mvmctl reset`: `all` is refused with 409 `signer-host`, since it would remove the signer's authorities and the stored configuration with them, and the host is re-installed from the release disks with a blank data disk as in this procedure instead. `data` is refused with 409 `signer-restore` unless `spec.signer.restore` holds a request for the host that has not expired, with which the signer restores itself at the next boot as in step 3 (`TestNode_ASignerHostsDataIsResetOnlyWithARestoreForItAndItsSignerRestoresItselfAtTheNextBoot`, `tooling/qemu/tests/reset_fleet_test.go`; [naru ADR 0129](../../architecture/naru/adr/0129-a-reset-of-scope-data-keeps-the-hosts-identity-the-system-extensions-and-the-stored-configuration-and-a-signer-host-is-reset-only-of-its-data-with-a-restore-for-it-superseding-adr-0082-in-part.md)). It still removes orch's data, `/var/lib/naru/orch`, with the rest of the disk. A production means that does not leave the key on the host is required before 0.1.0-rc and is tracked in [#324](https://github.com/garamsh/naru/issues/324).

## 4. Restore orch on host 1

1. Issue host 1's orch certificate from the restored signer and place it as in first-hosts.md step 3, and boot host 1 with `spec.orch` set as before plus `restore: true` (`mvmctl gen node --orch-restore`), with itself alone as the cluster, and without `spec.signer.restore` and the two recovery files. Do this as soon as the signer has restored: until this user-data replaces the one of step 3, a blank signer of host 1 restores again from the same request. The member starts no etcd and serves only `PUT /v1/restore`.
2. Open the sealed snapshot on the workstation and send it:

```
mvmctl orch restore --snapshot <sealed snapshot> --recovery-key <recovery key> --passphrase-file <recovery passphrase file> \
  --push <orch URL of host 1> --orch-ca <orch CA> --admin <admin> --admin-passphrase-file <passphrase file>
```

The member refuses a snapshot whose hash or etcd's own check fails, restores into its own name and starts. Without `--push`, `--out <file>` writes the plain snapshot to the workstation's disk (mode 0600) instead; it holds every group and host record, so delete it after use.

## 5. Join hosts 2 and 3

For each: authorise its signer replica as in first-hosts.md step 4 (`mvmctl signer authorise-replica`), issue its orch certificate, and boot it with `spec.orch.join` set to host 1's client URL (`mvmctl gen node --orch-join <URL>`) and the initial cluster state `existing`, and no `initialCluster`. Each member adds itself to the cluster and syncs from host 1.

## 6. Check it

- `mvmctl group list` and `mvmctl host list` on every control host show the groups and hosts of the snapshot.
- Each admitted host reconnects with the certificate it had: its `lastSeen` in `mvmctl host list` moves after the restore.
- What the snapshot is missing is what happened after it was taken: a group applied since then is gone, and is applied again.
