#!/bin/bash
# Fetches the pinned Debian 13 (trixie) generic cloud image the fleet tests boot each host from
# (tooling/qemu, naru ADR 0143 item 4), verified by SHA-256 before it is used. The image moves by
# editing DEBIAN_SERIAL and DEBIAN_QCOW2_SHA256 here, in a pull request that reruns `make test-fleet`.
# Debian publishes SHA512SUMS beside each build, not SHA-256: the digest pinned here is the SHA-256 of
# the file as downloaded once its SHA-512 matched the build's SHA512SUMS line, so a pin is set with
#
#   serial=<a build of https://cloud.debian.org/images/cloud/trixie/>
#   base=https://cloud.debian.org/images/cloud/trixie/$serial
#   curl -fLO "$base/debian-13-generic-amd64-$serial.qcow2"
#   curl -fsSL "$base/SHA512SUMS" | grep " debian-13-generic-amd64-$serial.qcow2\$" | sha512sum -c -
#   sha256sum "debian-13-generic-amd64-$serial.qcow2"
#
# The generic image, not genericcloud: it runs Debian's standard kernel, whose modules include KVM,
# tun and WireGuard, which mvmctl host check asks for.
#
# Moved by: the PM, who reviews this pin monthly against Debian's point releases and security
# advisories for trixie, and at once when an advisory names the kernel or systemd of the pinned build.
# No bot proposes it.
#
# Usage: fetch.sh <output-dir>
# <output-dir> keeps the download in dl/ and receives inputs.env, which names the image and the
# pinned digest. A file already there that matches the pin is not fetched again; its digest is
# checked on every use.
set -euo pipefail

# The build of Debian 13's generic amd64 cloud image the fleet tests boot.
DEBIAN_SERIAL=20261209-2687
DEBIAN_QCOW2_SHA256=3db3aaee83a82db1f4988b7f486d3768318dd75af1a20af13a507196364b499e

if [ "$#" -ne 1 ]; then
  echo "usage: $0 <output-dir>" >&2
  exit 2
fi
if [ -z "$DEBIAN_SERIAL" ] || [ -z "$DEBIAN_QCOW2_SHA256" ]; then
  echo "fetch.sh: DEBIAN_SERIAL and DEBIAN_QCOW2_SHA256 are not set; set them as the head of $0 says" >&2
  exit 1
fi
if [ "$(uname -m)" != x86_64 ]; then
  echo "fetch.sh: the fleet tests' image is pinned for x86_64, not $(uname -m)" >&2
  exit 1
fi
mkdir -p "$1/dl"
out=$(cd "$1" && pwd)
name=debian-13-generic-amd64-$DEBIAN_SERIAL.qcow2
url=https://cloud.debian.org/images/cloud/trixie/$DEBIAN_SERIAL/$name
file=$out/dl/$name

# digest_is succeeds when the file exists and has the SHA-256.
digest_is() { [ -f "$1" ] && [ "$(sha256sum "$1" | cut -d' ' -f1)" = "$2" ]; }

# A download that fails is retried by curl, which waits 1, 2, 4 and 8 seconds between at most 5
# attempts, an HTTP 5xx included; each attempt gives up connecting after 30 seconds. Debian names no
# second official URL for a build, so there is none to fall back to.
if digest_is "$file" "$DEBIAN_QCOW2_SHA256"; then
  echo "fetch.sh: $file is the pinned Debian 13 image $DEBIAN_SERIAL"
else
  rm -f "$file" "$file.part"
  curl --fail --silent --show-error --location --connect-timeout 30 --retry 4 --retry-all-errors \
    --output "$file.part" "$url" || { echo "fetch.sh: downloading $url failed" >&2; exit 1; }
  got=$(sha256sum "$file.part" | cut -d' ' -f1)
  if [ "$got" != "$DEBIAN_QCOW2_SHA256" ]; then
    echo "fetch.sh: $url has SHA-256 $got, not the pinned $DEBIAN_QCOW2_SHA256" >&2
    exit 1
  fi
  mv "$file.part" "$file"
  echo "fetch.sh: fetched the Debian 13 image $DEBIAN_SERIAL, SHA-256 $DEBIAN_QCOW2_SHA256"
fi

{
  echo "MVM_DEBIAN_IMAGE=$file"
  echo "MVM_DEBIAN_IMAGE_SHA256=$DEBIAN_QCOW2_SHA256"
} >"$out/inputs.env"
