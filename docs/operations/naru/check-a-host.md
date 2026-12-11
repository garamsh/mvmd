# Check a host

How an operator checks that a Linux host meets the conditions naru runs under, and what to change when one is missing. [naru ADR 0143](../../architecture/naru/adr/0143-a-host-runs-naru-when-its-kernel-meets-a-checked-list-of-conditions-and-the-first-distributions-are-debian-13-ubuntu-fedora-and-the-rhel-10-family.md) decides the conditions; [config.md](../../architecture/naru/config.md) §Operator tooling: mvmctl says what the command reads.

## Run the check

On the host itself, as root:

```
mvmctl host check --state-dir <state-dir>
```

`<state-dir>` is the `state_dir` of mvmd's configuration; it is `/var/lib/mvmd` when the flag is left out. The check makes one file in it, turns fs-verity on for it and removes it; where the directory does not exist yet, it does that in the nearest directory above it that does, and says so. It needs no client file and calls no daemon.

It prints one line per condition, `ok` or `missing`, and for a missing one what it found and what meets it. It exits 0 when every condition is met, and 1 with a last line naming each missing one. A package host runs it before its daemons start ([naru ADR 0144](../../architecture/naru/adr/0144-naru-is-installed-and-upgraded-as-signed-deb-and-rpm-packages-that-run-its-daemons-as-systemd-units-and-the-guest-kernel-ships-as-a-package-with-its-sources.md) item 4), so a daemon that does not start has the same lines in its journal.

## What meets each condition

| Condition | What meets it when it is missing |
|---|---|
| Linux 6.12 or later | A 6.12 or later kernel. Ubuntu 24.04's general-availability kernel is older: install its HWE kernel. |
| Landlock ABI 6 or later, with landlock in the active LSM list | `landlock` in the `lsm=` boot parameter, added to the list the check prints, on a kernel built with `CONFIG_SECURITY_LANDLOCK`. |
| cgroup v2 as the unified hierarchy at `/sys/fs/cgroup` | The boot parameter `systemd.unified_cgroup_hierarchy=1`. |
| The cgroup controllers memory, pids, cpu | No `cgroup_disable=` for the controller on the kernel's command line; some kernels need `cgroup_enable=` for it. |
| nf_tables, its netdev and inet families, connection tracking, NAT | A kernel built with the option the line names, and, for one built as a module (`=m`), the distribution's package of the kernel's modules installed. |
| `/dev/kvm` | VT-x or AMD-V turned on in the firmware, or nested virtualization where the host is itself a virtual machine; then `kvm_intel` or `kvm_amd` loaded. |
| tun, WireGuard | As for nf_tables: the option built in, or its module installed. |
| mvmd's state directory on a file system with fs-verity | The state directory on ext4 with the `verity` feature (`tune2fs -O verity` on the unmounted device), on f2fs made with `mkfs.f2fs -O verity`, or on btrfs, on a kernel built with `CONFIG_FS_VERITY`. Never XFS. |

The check reads the kernel's configuration from `/proc/config.gz`, `/boot/config-<release>` or `/lib/modules/<release>/config`. A host with none of them misses every condition read from it, and the line says so: install the kernel's config file, or load the `configs` module.
