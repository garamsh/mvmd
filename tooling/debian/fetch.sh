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

# The packages the image lacks and the mvmd packages need, which the hosts install from the inputs disk
# since the harness network has no route off the test host: nftables for mvm-hostd (`nft`), and the
# libraries of it that the image does not carry. Each is "<pool path> <SHA-256>", of the trixie archive
# at DEBIAN_SERIAL's date; they move with the image pin, from the Packages index of trixie main.
DEBIAN_EXTRA_DEBS=(
  "pool/main/j/jansson/libjansson4_2.14-2+b3_amd64.deb 60707a62fe6c1228c3389b12a13ca4efd76defc5532473e547a29e99cf7d2a6e"
  "pool/main/n/nftables/libnftables1_1.1.3-1_amd64.deb c7cbee3dce8452ae5c3c4269f6f52e96b896d36a46ea3c490e0e11e8ff359896"
  "pool/main/n/nftables/nftables_1.1.3-1_amd64.deb 2ddfa61baaf3a76e2c499db9e521ba6affb226f85af0b6fef739f346ac5f0c39"
)

# The packages of the fleet tests' clients image (tooling/qemu/internal/fixture, DebLayer): curl and
# git, unmodified, with every library they load, which the egress scenario runs in a Machine
# (tooling/qemu/fleet/egress_test.go). Their files are laid over an empty root as the image's lower
# layer and no host installs them. They move with the image pin, as DEBIAN_EXTRA_DEBS do, from the
# Depends and Pre-Depends of curl and git in the Packages index of trixie main, less perl, its
# modules, liberror-perl and git-man, which neither runs for an https URL.
DEBIAN_CLIENT_DEBS=(
  "pool/main/c/curl/curl_8.14.1-2+deb13u7_amd64.deb 135636bd8b713c582d33e50ec4e36ea55cc3c5da3f12bbeb6b87d2bcbd3a0649"
  "pool/main/g/gcc-14/gcc-14-base_14.2.0-19_amd64.deb 5b6825de4263824b78c4c51f6476414f3b4e89c2ab63e81dc8b9b5501e867cf6"
  "pool/main/g/git/git_2.47.3-0+deb13u1_amd64.deb 3e35662fd5c46add561703e54031a1d8ad9df45811927689f0a51122b13be722"
  "pool/main/b/brotli/libbrotli1_1.1.0-2+deb13u1_amd64.deb db46824c60fee46aff3cc0be3e5f736bc606cae669b1fb17516a41e8073251a9"
  "pool/main/g/glibc/libc6_2.41-12+deb13u5_amd64.deb b59b0625cd1a791375d40dab23a4d5d3d0641e3d0a773501becdc3725b7f99cf"
  "pool/main/e/e2fsprogs/libcom-err2_1.47.2-3+b12_amd64.deb bd43e020b8fed399db3eebf098111f10fba4c436fff99ccad72cc7e27c9764ec"
  "pool/main/c/curl/libcurl3t64-gnutls_8.14.1-2+deb13u7_amd64.deb 9475c591b338b81859ee6d06bf2a9fbb01b52f184c235afa7f6e7f1652136e55"
  "pool/main/c/curl/libcurl4t64_8.14.1-2+deb13u7_amd64.deb 4f89bd3e7a33bbd8f7422817a8a8e2233c9e194fda9c331e33bf98705f525bfc"
  "pool/main/d/db5.3/libdb5.3t64_5.3.28+dfsg2-9_amd64.deb 18d02510ee78b67e4504ba050176797a200ff24214a7cd318082ab60ad7bf3fc"
  "pool/main/e/expat/libexpat1_2.9.0-1~deb13u1_amd64.deb feff874772cae904ae4d24e917b35664952bec4b4ae9100a4edda5a7fa746832"
  "pool/main/libf/libffi/libffi8_3.4.8-2_amd64.deb 0ebdc340de33333639c3c63874cd4b15ac2e83dfa1ef3053b7eefaf4919f4f68"
  "pool/main/g/gcc-14/libgcc-s1_14.2.0-19_amd64.deb 3c71917b490d1a17aed43196a2787a256ecf060526cdb20216a74bedc061b150"
  "pool/main/g/gmp/libgmp10_6.3.0+dfsg-3_amd64.deb d0d0265eb01770f17afd0f7c8c0622f80479dcfbbe13653a0debeec61464e622"
  "pool/main/g/gnutls28/libgnutls30t64_3.8.9-3+deb13u4_amd64.deb 18a8bdfd91c7e3bcb01719d55a2b56849c7160b34f1f52b1c4fdfdd41bf1352b"
  "pool/main/k/krb5/libgssapi-krb5-2_1.21.3-5+deb13u1_amd64.deb 30847c1fde4240567d7ed3aeab4f655dd591203758b857e85e824045aae70299"
  "pool/main/n/nettle/libhogweed6t64_3.10.1-1_amd64.deb b059ed155115ac09da295322de48ee1ed58ef5fa45edcc9e12ff0e94636ef25f"
  "pool/main/libi/libidn2/libidn2-0_2.3.8-2_amd64.deb 90b039bcdc4578f8e1c4935adf8dbb525e36a164deefdbbb8c45bac347d48278"
  "pool/main/k/krb5/libk5crypto3_1.21.3-5+deb13u1_amd64.deb 7da07ee674b47f1f0be7cc89317c25310086a1f1761217d0f72e6ae2c5a69b84"
  "pool/main/k/keyutils/libkeyutils1_1.6.3-6_amd64.deb 0b11ad17be0300b63ad4eeb4c6450fed24d34b7b740f23e5363dcb29ee6d5eba"
  "pool/main/k/krb5/libkrb5-3_1.21.3-5+deb13u1_amd64.deb 47d71d6a7f2e59b9bae5f89602397594805113b95889ad18fa703cd53abafc97"
  "pool/main/k/krb5/libkrb5support0_1.21.3-5+deb13u1_amd64.deb 3a0acd8b37955c0e102c756b52c97df2a31f67b96453c35dab70df218d309117"
  "pool/main/o/openldap/libldap2_2.6.10+dfsg-1_amd64.deb 60069e4a550ca890113fa89d3001417781b18e146ec5d637d31e368dec9909bd"
  "pool/main/n/nettle/libnettle8t64_3.10.1-1_amd64.deb 1b03d4a9cd9c8143ba50fe6396f36937e901a317d492d179f4596862c1731cfe"
  "pool/main/n/nghttp2/libnghttp2-14_1.64.0-1.1+deb13u2_amd64.deb a5c10b427f9dc625754a9f323b07f2a76932a10161888e6e040c8f9448c13f05"
  "pool/main/n/nghttp3/libnghttp3-9_1.8.0-1_amd64.deb 388e4c33b72829cbf0d098afdc8539fa5ba7458eddb077f5538fdb4d5538716b"
  "pool/main/n/ngtcp2/libngtcp2-16_1.11.0-1+deb13u1_amd64.deb 627eec81ebbd48c4e6091f5cd9dc5070b792b7075000eed60ab08c7daa961caf"
  "pool/main/n/ngtcp2/libngtcp2-crypto-gnutls8_1.11.0-1+deb13u1_amd64.deb 2a7f109c0c4db6a800e4661c5e5e34e1f1f83c8162482276183d1ada9da7c96c"
  "pool/main/p/p11-kit/libp11-kit0_0.25.5-3_amd64.deb 784bf2063e166c8bc851a32623b74ebd85c499043a9d57c5bbd64fa63447f45a"
  "pool/main/p/pcre2/libpcre2-8-0_10.46-1~deb13u3_amd64.deb e226f661d918f04daf38cdbc4806b7ed7d6ef95c7eb0ade692fc350e31970040"
  "pool/main/libp/libpsl/libpsl5t64_0.21.2-1.1+b1_amd64.deb 59d42bb1f9ebc0d1776fe616efb08a7a8568b05982e00f70b03c63863db768ab"
  "pool/main/r/rtmpdump/librtmp1_2.4+20151223.gitfa8646d.1-2+b5_amd64.deb 93baa2004cbe6c8721b9e81beed078612540aef120970b4751305c51c6697368"
  "pool/main/c/cyrus-sasl2/libsasl2-2_2.1.28+dfsg1-9_amd64.deb 66e49d7ae026811b49a0050f18b0325960a2625ffd1ff60d91b7844a815fa9d2"
  "pool/main/c/cyrus-sasl2/libsasl2-modules-db_2.1.28+dfsg1-9_amd64.deb a5c38659fbd62c33c6d9bfa2be43e75a572d1818531aad32dd74d0a58cc4bd19"
  "pool/main/libs/libssh2/libssh2-1t64_1.11.1-1+deb13u2_amd64.deb dbb1024c192d4d292b7cfa902b96076cfe81b56a5eed4fb28da36e8bf543e49a"
  "pool/main/o/openssl/libssl3t64_3.5.9-1~deb13u1_amd64.deb ffefb9af363e0e4592251b2533eb06453c8e470f7772e40263c4b2129251a6d5"
  "pool/main/libt/libtasn1-6/libtasn1-6_4.20.0-2+deb13u1_amd64.deb 23fec6e06583ce2bad9b2c04c9b485e90440e259b1abf8677cd80d3ce60831ad"
  "pool/main/libu/libunistring/libunistring5_1.3-2_amd64.deb 6dd3490bef06ea1096f32d10766b7e016cf579bfae8451d1b7df15ce05b8aa46"
  "pool/main/libz/libzstd/libzstd1_1.5.7+dfsg-1_amd64.deb 2f6a2aeacfc925eba8b00ac9139bc4bfccf8cacb09eb93de067074b26948eef9"
  "pool/main/o/openssl/openssl-provider-legacy_3.5.9-1~deb13u1_amd64.deb 67c70904c8d494b4631e136a6bdb692cbb44515757d63c55e7bd1d2016f9f09f"
  "pool/main/z/zlib/zlib1g_1.3.dfsg+really1.3.1-1+deb13u1_amd64.deb 8c27c342230503b73dfde629642c3b352e87b554e06d60cf58772f236a305ceb"
)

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

for entry in "${DEBIAN_EXTRA_DEBS[@]}" "${DEBIAN_CLIENT_DEBS[@]}"; do
  path=${entry% *}
  sum=${entry#* }
  deb=$out/dl/$(basename "$path")
  if ! digest_is "$deb" "$sum"; then
    rm -f "$deb" "$deb.part"
    curl --fail --silent --show-error --location --connect-timeout 30 --retry 4 --retry-all-errors \
      --output "$deb.part" "https://deb.debian.org/debian/$path" || { echo "fetch.sh: downloading $path failed" >&2; exit 1; }
    got=$(sha256sum "$deb.part" | cut -d' ' -f1)
    if [ "$got" != "$sum" ]; then
      echo "fetch.sh: $path has SHA-256 $got, not the pinned $sum" >&2
      exit 1
    fi
    mv "$deb.part" "$deb"
  fi
  echo "fetch.sh: $deb is the pinned $(basename "$path")"
done

{
  echo "MVM_DEBIAN_IMAGE=$file"
  echo "MVM_DEBIAN_DEBS_DIR=$out/dl"
  echo "MVM_DEBIAN_IMAGE_SHA256=$DEBIAN_QCOW2_SHA256"
} >"$out/inputs.env"
