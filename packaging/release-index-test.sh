#!/usr/bin/env bash
# release-index-test.sh checks packaging/release-index.sh: a first entry, a second one in front of
# it, the same version again, a differing version, a pre-release, and an index that is not one.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
tool=$here/release-index.sh
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

fail() { echo "release-index-test: $*" >&2; exit 1; }

# release <dir> <content of a.deb>: a release of two assets and their SHA256SUMS.
release() {
  mkdir -p "$1"
  printf '%s' "$2" >"$1/a.deb"
  printf 'bb' >"$1/b.rpm"
  (cd "$1" && sha256sum a.deb b.rpm >SHA256SUMS)
}

release "$work/r1" aaa
release "$work/r2" aaaa
release "$work/r2b" different

# no index yet
"$tool" "$work/none.json" v0.1.0 c1 "$work/r1" >"$work/i1.json"
[ "$(jq -r '.releases | length' "$work/i1.json")" = 1 ] || fail "the first release is not alone"
[ "$(jq -r '.releases[0].files[0] | "\(.name) \(.size) \(.sha256)"' "$work/i1.json")" = "a.deb 3 $(printf aaa | sha256sum | cut -d' ' -f1)" ] \
  || fail "the first file is not a.deb with its size and sum"
[ "$(jq -r '.releases[0] | "\(.prerelease) \(.commit) \(.files | length)"' "$work/i1.json")" = "false c1 2" ] || fail "the first entry is wrong"

# a newer release goes in front
"$tool" "$work/i1.json" v0.2.0-rc.1 c2 "$work/r2" >"$work/i2.json"
[ "$(jq -r '[.releases[] | "\(.version):\(.prerelease)"] | join(" ")' "$work/i2.json")" = "v0.2.0-rc.1:true v0.1.0:false" ] \
  || fail "the second release is not in front, as a pre-release"

# the same release again changes nothing
"$tool" "$work/i2.json" v0.2.0-rc.1 c2 "$work/r2" >"$work/i3.json"
cmp "$work/i2.json" "$work/i3.json" || fail "the same release changed the index"

# a differing build of a version in the index is refused, the index left alone
if "$tool" "$work/i2.json" v0.2.0-rc.1 c2 "$work/r2b" >"$work/i4.json" 2>"$work/err"; then
  fail "a differing build was taken"
fi
grep -q 'differs from this build' "$work/err" || fail "the refusal does not say why: $(cat "$work/err")"

# an index that is not one is refused
echo '{"releases": 3}' >"$work/bad.json"
if "$tool" "$work/bad.json" v0.3.0 c3 "$work/r1" >/dev/null 2>&1; then fail "a bad index was taken"; fi

# a release dir without SHA256SUMS is refused
mkdir "$work/empty"
if "$tool" "$work/none.json" v0.3.0 c3 "$work/empty" >/dev/null 2>&1; then fail "a release with no SHA256SUMS was taken"; fi

echo "release-index-test: ok"
