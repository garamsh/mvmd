#!/bin/bash
# Builds the .deb, the .rpm and the Arch package (.pkg.tar.zst) of every package of packaging/nfpm
# with the nfpm that tooling/nfpm pins (ADR 0080, ADR 0086), from the programs and the guest files
# in <inputs>, into <out>. <inputs> holds
# bin/ (mvmd, mvmd-supervisor, mvm-hostd, mvm-signer, mvm-orchd, mvm-proxy, mvm-egress, mvmctl) and
# guest/ (vmlinux, kernel.config, guest-initrd.cpio, converter-initrd.cpio); the script writes
# guest.json, which names each guest file by its path on the host and its SHA-256, and SOURCES, which
# says where the kernel's source is, beside copies of them. Every file is dated SOURCE_DATE_EPOCH of
# image/build.env, so the packages do not depend on when the inputs were made.
#
# Usage: build.sh <version> <inputs> <out>
# <version> is the release's tag, v and a semantic version, such as v0.1.0 or v0.1.0-rc.1; a
# pre-release starts with a letter, which pacman needs to sort it before the release.
set -euo pipefail

if [ "$#" -ne 3 ]; then
  echo "usage: $0 <version> <inputs> <out>" >&2
  exit 2
fi
version=$1
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/.." && pwd)
inputs=$(cd "$2" && pwd)
mkdir -p "$3"
out=$(cd "$3" && pwd)

if ! printf '%s' "$version" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z][0-9A-Za-z.]*)?$'; then
  echo "packages: the version $version is not v and a semantic version with no build metadata and no pre-release that starts with a digit" >&2
  exit 1
fi
# The versions the packages take, which the dependencies between them name exactly. In a .deb and
# an .rpm a pre-release's "-" is "~", which sorts before the release, and rpm adds the release 1.
# pacman has no "~": the pre-release follows the version with nothing between, so 0.1.0rc.1, and
# pacman's vercmp sorts a version that goes on with a letter before the one that ends there; the
# package's release is 1 (ADR 0086).
plain=${version#v}
export DEB_VERSION=${plain/-/\~}
export RPM_VERSION=$DEB_VERSION-1
arch_pkgver=${plain/-/}
export ARCH_VERSION=$arch_pkgver-1

# shellcheck source=../image/build.env
. "$root/image/build.env"
# shellcheck source=../image/pkgs/kernel/pin.env
. "$root/image/pkgs/kernel/pin.env"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/in/bin" "$work/in/guest"
for f in bin/mvmd bin/mvmd-supervisor bin/mvm-hostd bin/mvm-signer bin/mvm-orchd bin/mvm-proxy bin/mvm-egress bin/mvmctl \
  guest/vmlinux guest/kernel.config guest/guest-initrd.cpio guest/converter-initrd.cpio; do
  if [ ! -f "$inputs/$f" ]; then
    echo "packages: $inputs/$f is missing" >&2
    exit 1
  fi
  cp "$inputs/$f" "$work/in/$f"
done

guest=/usr/lib/mvmd/guest
sum() { sha256sum "$work/in/guest/$1" | cut -d' ' -f1; }
cat >"$work/in/guest/guest.json" <<EOF
{
  "kernels": {"naru": {"path": "$guest/kernels/naru/vmlinux", "sha256": "$(sum vmlinux)"}},
  "default_kernel": "naru",
  "guest_initrd": {"path": "$guest/guest-initrd.cpio", "sha256": "$(sum guest-initrd.cpio)"},
  "converter_initrd": {"path": "$guest/converter-initrd.cpio", "sha256": "$(sum converter-initrd.cpio)"}
}
EOF
cat >"$work/in/guest/SOURCES" <<EOF
The guest kernel in $guest/kernels/naru/vmlinux is Linux $KERNEL_VERSION, licensed
$KERNEL_LICENSE. It was built from $KERNEL_URL
(SHA-256 $KERNEL_SHA256) with the configuration beside it, kernels/naru/config.
The release $version of garamsh/mvmd publishes that tarball, the configuration and the
script that built the kernel as its assets:
https://github.com/garamsh/mvmd/releases/tag/$version
EOF

(cd "$root/tooling/nfpm" && GOWORK=off go build -o "$work/nfpm" github.com/goreleaser/nfpm/v2/cmd/nfpm)

# Each package, with the units its scripts restart on an upgrade and stop on a removal, the
# sysusers.d file that makes its system user, the user and group whose ID must be the one named, and
# the sysctl.d file its post-install script applies.
packages=(
  "mvmctl||||"
  "mvm-guest||||"
  "mvmd|mvmd.service|||60-mvmd.conf"
  "mvm-hostd|mvm-hostd.service|||"
  "mvm-signer|mvm-signer.service|mvm-signer.conf||"
  "mvm-orchd|mvm-orchd.service|mvm-orchd.conf||"
  "mvm-proxy|mvm-proxy.service|mvm-proxy.conf|mvm-proxy:6003|"
  "mvm-egress|mvm-egress.service|mvm-egress.conf|mvm-egress:6004|"
)
rm -f "$out"/*.deb "$out"/*.rpm "$out"/*.pkg.tar.zst
for p in "${packages[@]}"; do
  IFS='|' read -r name units sysusers ids sysctl <<<"$p"
  dir=$work/pkg/$name
  mkdir -p "$dir/scripts"
  for s in postinstall preremove postremove; do
    sed -e "s|@PACKAGE@|$name|g" -e "s|@UNITS@|'$units'|g" -e "s|@SYSUSERS@|'$sysusers'|g" \
      -e "s|@FIXED_IDS@|'$ids'|g" -e "s|@SYSCTL@|'$sysctl'|g" "$here/scripts/$s.sh" >"$dir/scripts/$s"
    chmod 0755 "$dir/scripts/$s"
  done
  for format in deb rpm archlinux; do
    pkg_version=$DEB_VERSION
    if [ "$format" = archlinux ]; then
      pkg_version=$arch_pkgver
    fi
    (cd "$dir" && INPUTS=$work/in PACKAGING=$here PKG_VERSION=$pkg_version "$work/nfpm" package \
      --config "$here/nfpm/$name.yaml" --packager "$format" --target "$out/" >/dev/null)
  done
done

n=$(find "$out" -maxdepth 1 \( -name '*.deb' -o -name '*.rpm' -o -name '*.pkg.tar.zst' \) | wc -l)
echo "packages: $n package file(s) for $version in $out, selected by listing its .deb, .rpm and .pkg.tar.zst files" >&2
if [ "$n" -ne $((3 * ${#packages[@]})) ]; then
  echo "packages: expected $((3 * ${#packages[@]}))" >&2
  exit 1
fi
