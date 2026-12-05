# ADR 0076: Any user in the guest may bind a port below 1024

> Status: accepted
> Date: 2026-12-05

Append-only: once merged, the body below is not rewritten. A fact later found wrong is corrected in an appended note, not edited out; a revised decision is a new ADR that supersedes this one.

## Context

The Guest Agent runs the entrypoint as the user the Machine or the image names ([ADR 0048](./0048-the-guest-agent-runs-the-entrypoint-as-a-named-user-and-places-files-from-the-boot-call-in-a-tmpfs-it-alone-mounts.md)). The kernel lets only a privileged process bind a port below `net.ipv4.ip_unprivileged_port_start`, 1024 by default. Docker and containerd set it to 0 for a container, so images are built whose non-root entrypoint listens on a low port: one met here runs as 65532 and serves port 7, and it does not start in a guest that keeps the kernel's default.

Not taken: granting the entrypoint `CAP_NET_BIND_SERVICE` would reach the entrypoint and what inherits from it, not a command run beside it; and a field for the client to ask for it would make every client of such an image set what a container runtime gives by default.

## Decision

**Any user in the guest may bind a port below 1024.** The Guest Agent sets `net.ipv4.ip_unprivileged_port_start` to 0 each time it configures the network. The Machine is its own kernel, so the setting reaches only its own processes and opens no port of the host's. No client setting turns it off.

## Consequences

An image whose non-root entrypoint listens on a low port starts as it does under a container runtime. A process in the guest that is not root can take a low port before the service meant to hold it, which inside one workload's kernel is the workload's own concern. A root workload that raises the setting has it set to 0 again by the next network configuration.

## Signs the decision was wrong

A workload relies on a low port being root's alone inside its guest, or a client needs the kernel's default back.
