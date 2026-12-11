// Package machineapi holds the request and response types of naru's Machine API, machines/v1alpha1,
// and a Go client for it. The specification is docs/architecture/naru/machines.md §The API, with these
// types and their OpenAPI description, openapi.yaml; the conformance test is the package
// machineapitest, mapped to the numbered requirements in conformance.md, and the in-memory
// implementation is machineapifake (naru ADR 0108 item 2).
//
// # Compatibility
//
// The version is Version, served under PathPrefix. Within it:
//
//   - Adding an operation, an optional field, a capability, a phase or an error code keeps the
//     version.
//   - Removing or renaming anything, or changing what an operation means, its idempotency or its
//     state after a failure, is a new version.
//   - Each addition is a new spec release, SpecRelease, which a server answers at GET .../info
//     with its capabilities. A caller uses an element a later release added only against a server
//     of that release or a later one (naru ADR 0134).
//   - An element is deprecated in a spec release, which marks it with a "Deprecated:" comment and
//     "deprecated: true" in openapi.yaml, naming the release and the replacement. It works as
//     before for as long as the version is served, and is retired only by a new version.
//   - Alpha versions are served one at a time: a server of machines/v1alpha2 serves no v1alpha1.
//   - The first stable version, v1, needs a second production implementation that passes
//     machineapitest; until then the version stays below v1.
//
// So a client meets additions it does not know. This one reads an unknown phase as PhaseUnknown, an
// unknown capability value as absent, an unknown field as nothing and an unknown error code, state
// or protocol as the string it is (MA-41).
package machineapi
