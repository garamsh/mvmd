# naru

naru is the node OS of the garamsh microVM platform. It installs on a machine, runs as that machine's init, and builds and manages the kernels the node runs. Its scope is set by the project owner's decisions in garamsh/discussions Discussion #3 (decisions 3 to 7).

## Scope

- **OS image**: the image a node boots.
- **init**: naru's own init as PID 1, written in Go. It does not use an existing distribution's init and holds no orchestration logic.
- **Node API**: a small API a node serves directly: apply config, upgrade, reset, status.
- **Installer**: the tool that installs naru on a machine.
- **Kernels**: naru builds and manages the host kernel and the guest kernel.

naru starts and watches the services its config names (mvmd and `naru-hostd` among them), which run as host services and not inside microVMs. It has no control plane, API server or store of its own.

## Neighbouring projects

- **mvmd** is the node-local microVM runtime that naru starts as a host service.
- Containers are not an execution unit anywhere in the project, development and CI included. The OS image is not a container image.

## Status

The repository holds the units listed in `docs/architecture/structure.md` §Units and the `lib/` modules, built as a Go workspace with the `Makefile`'s targets. What each decides, and the decisions behind it, are the responsibility documents and ADRs indexed in `docs/architecture/README.md`.

The Machine API, `machines/v1alpha1`, is naru's public interface for a caller outside naru. Its entry point is `lib/machineapi/README.md`: the specification, the discovery call, the OpenAPI description and the conformance test.

## Structure

- `AGENTS.md`: the contribution contract, who may change what and the rules that apply to every contributor
- `docs/convention/`: the conventions for code, reviews and documentation; `stack-go.md` is the stack file
- `docs/architecture/`: the responsibility documents (`structure.md` is how the repository is partitioned), the ADRs, and the index of both
- `lib/machineapi/`: the Machine API's types, client, conformance test and in-memory implementation
- `docs/procedure/`: this repository's procedures for its recurring acts
- `.github/`: PR and issue templates, and CODEOWNERS
