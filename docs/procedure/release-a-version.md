# Release a version

The acts that publish a release of `garamsh/naru` and the Go module tags beside it. What a release carries is [ADR 0076](../architecture/adr/0076-a-tag-publishes-once-and-a-release-is-signed-attested-and-carries-an-sbom-and-the-corresponding-source.md); the workflow is `.github/workflows/release.yml`; `docs/operate/verify-a-release.md` is the consumer's side.

## Before the tag

1. Run `make ci` on the commit to tag, and `make image-repro` as the release gate.
2. Pick the tag, `v0.1.0-dev.<N>` with `N` one above the highest `git tag --list 'v0.1.0-dev.*'` prints.

## Push the tag

1. `git tag <tag> <commit>` and `git push origin <tag>`. The push starts the workflow `release`.
2. Wait for both jobs, `build` and `publish`, to succeed: `gh run list --workflow release.yml --limit 1`.

## The Go module tags

The step "Tag the Go modules" of the `publish` job creates one tag per module in its `MODULES` list, named `<module directory>/<release tag>` (`lib/machineapi/v0.1.0-dev.14` for `v0.1.0-dev.14`), at the commit the release was built from. It is not a separate act: a tag push needs nothing more.

- **Check.** `git ls-remote origin 'refs/tags/lib/machineapi/<tag>'` prints the commit the tag names, and it must equal what `git rev-parse '<tag>^{commit}'` prints.
- **A consumer pins it** with `go get github.com/garamsh/naru/lib/machineapi@<tag>`.
- **A run repeated for a tag** (`workflow_dispatch`) adds a module tag that is missing, leaves one that names the commit, and fails on one that names another commit. A module tag that names the wrong commit is deleted by the PM (`git push origin :refs/tags/<module>/<tag>`) before the run is repeated.
- **Adding a module to the list** is a change to `MODULES` in `release.yml`, for a module whose `go.mod` requires no other module of this repository: a sibling required at the placeholder version `v0.0.0-00010101000000-000000000000` under a `replace` resolves only inside `go.work`, so a tag of that module could not be fetched from outside.
