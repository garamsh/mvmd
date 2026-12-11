# lib/layout

The Node layout: the one writer of a Node's user-data, in pure Go over `go.yaml.in/yaml/v3`.

- `layout`: a Node's services and their arguments, `spec.host`, mvmd's configuration, the data disk's paths and the daemons' sections, and the configuration orch builds for a joined host from the fleet's profile.
- `layout/pki`: throwaway authorities and the serving pairs they issue, which a host profile is tried with, and files written with the mode they name.

Linked by `naructl`, and by orch to build a joining host's configuration (`docs/architecture/naru/structure.md`, naru ADR 0060).
