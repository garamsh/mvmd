#!/usr/bin/env bash
# postinstall-test.sh checks the state-directory move of packaging/scripts/postinstall.sh (ADR 0101)
# in a temporary root, as an unprivileged user: the script is rendered the way build.sh renders it,
# with the directories and the systemd marker pointed into the temporary root and stand-ins for
# systemctl, getent and usermod in front of PATH. It checks an upgrade that moves the state with its
# mode and contents kept and the stopped unit started again, a fresh install that touches nothing, a
# directory whose new name exists, a missing old directory, a move that fails (the old state stays
# and the unit stays stopped), a link as the old directory, and the three upgrade spellings of dpkg,
# rpm and pacman. It also checks the rewrite of the flags in /etc/mvmd/*.env with env files shaped
# like an aurora host's (the signer's, orch's, and hostd's, which names the signer's node pair): the
# three packages upgraded in each order, every path a flag names existing afterwards, the original
# kept as <file>.pre-0101, the unit of another package whose flags changed restarted, and an env file
# that names a path no package moves, which fails the upgrade before anything is stopped.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

fail() { echo "postinstall-test: $*" >&2; exit 1; }

mkdir -p "$work/bin" "$work/run-systemd"
cat >"$work/bin/systemctl" <<'EOF'
#!/bin/sh
echo "$*" >>"$LOG"
case "$1" in
  is-active) [ -e "$ACTIVE/$3" ] ;;
  stop) rm -f "$ACTIVE/$2" ;;
  start) : >"$ACTIVE/$2" ;;
esac
EOF
cat >"$work/bin/getent" <<'EOF'
#!/bin/sh
echo "$2:x:6001:6001::$HOME_OF:/usr/sbin/nologin"
EOF
cat >"$work/bin/usermod" <<'EOF'
#!/bin/sh
echo "usermod $*" >>"$LOG"
EOF
cat >"$work/bin/mv-fails" <<'EOF'
#!/bin/sh
exit 1
EOF
chmod +x "$work/bin/"*

moves_signer='/var/lib/naru/signer:/var/lib/mvm-signer /var/lib/naru/signer-setup:/var/lib/mvm-signer-setup'
moves_orch='/var/lib/naru/orch:/var/lib/mvm-orchd'
moves_hostd='/var/lib/naru/hostd:/var/lib/mvm-hostd'
all_moves="$moves_signer $moves_orch $moves_hostd"

# render <package> <unit> <moves> <script>: the post-install script of a package, with every
# /var/lib and /etc/mvmd path under $root.
render() {
  sed -e "s|@PACKAGE@|$1|g" -e "s|@UNITS@|'$2'|g" -e "s|@SYSUSERS@|''|g" -e "s|@FIXED_IDS@|''|g" \
    -e "s|@SYSCTL@|''|g" -e "s|@RESTARTS@|''|g" -e "s|@STATE_MOVES@|'$3'|g" -e "s|@ALL_MOVES@|'$all_moves'|g" \
    -e "s|/run/systemd/system|$work/run-systemd|g" -e "s|/var/lib/|$root/var/lib/|g" -e "s|/etc/mvmd|$root/etc/mvmd|g" \
    "$here/scripts/postinstall.sh" >"$4"
  chmod +x "$4"
}

# newcase <name>: a root with the state of an aurora host of 0.1.0~dev.6 and its env files, all
# three units running, and the three scripts.
root=
newcase() {
  root=$work/$1
  local n=$root/var/lib/naru
  mkdir -p "$n/signer/node" "$n/signer-setup" "$n/orch/etcd" "$n/orch/snapshots" "$n/hostd" "$root/etc/mvmd"
  chmod 0700 "$n/signer"
  for f in tls.crt tls.key client-ca.crt; do printf %s "$f" >"$n/signer/node/$f"; done
  chmod 0600 "$n/signer/node/tls.key"
  printf rev >"$n/signer-setup/revocation.pub"
  printf root >"$n/signer-setup/root.crt"
  printf wg >"$n/hostd/wg.key"
  cat >"$root/etc/mvmd/mvm-signer.env" <<EOF
MVM_SIGNER_ARGS="--dir=$n/signer --node-dir=$n/signer/node --socket=/run/mvm-signer/signer.sock --root-cert=$n/signer-setup/root.crt"
EOF
  cat >"$root/etc/mvmd/mvm-orchd.env" <<EOF
MVM_ORCHD_ARGS="--data-dir=$n/orch/etcd --snapshot-dir=$n/orch/snapshots --signer-socket=/run/mvm-signer/signer.sock"
EOF
  cat >"$root/etc/mvmd/mvm-hostd.env" <<EOF
MVM_HOSTD_ARGS="--signer-pair=$n/signer/node/tls.crt,$n/signer/node/tls.key --client-ca-store=$n/signer/node/client-ca.crt"
EOF
  export LOG=$root/log ACTIVE=$root/active HOME_OF=$n/signer
  mkdir -p "$ACTIVE"
  : >"$LOG"
  for u in mvm-signer mvm-orchd mvm-hostd; do : >"$ACTIVE/$u.service"; done
  render mvm-signer mvm-signer.service "$moves_signer" "$root/postinstall-signer"
  render mvm-orchd mvm-orchd.service "$moves_orch" "$root/postinstall-orchd"
  render mvm-hostd mvm-hostd.service "$moves_hostd" "$root/postinstall-hostd"
  cp "$root/postinstall-signer" "$root/postinstall"
}
run() { PATH=$work/bin:$PATH "$root/postinstall" "$@" 2>"$root/err"; }
# runpkg <signer|orchd|hostd> <args>
runpkg() {
  local p=$1
  shift
  PATH=$work/bin:$PATH "$root/postinstall-$p" "$@" 2>>"$root/err"
}

# flagpaths: every path under the new directories that the env files name.
flagpaths() { grep -ho "$root/var/lib/mvm-[^ \",]*" "$root"/etc/mvmd/*.env | sort -u; }

# an upgrade, in the three spellings
for args in "configure 0.1.0~dev.6" "2" "0.1.0-1 0.1.0~dev.6-1"; do
  newcase "upgrade-${args%% *}"
  # shellcheck disable=SC2086
  run $args || fail "the upgrade ($args) failed: $(cat "$root/err")"
  [ ! -e "$root/var/lib/naru/signer" ] || fail "($args) the old directory is still there"
  [ ! -e "$root/var/lib/naru/signer-setup" ] || fail "($args) signer-setup stayed"
  [ "$(cat "$root/var/lib/mvm-signer/node/tls.key")" = tls.key ] || fail "($args) the key did not move"
  [ "$(cat "$root/var/lib/mvm-signer-setup/revocation.pub")" = rev ] || fail "($args) signer-setup did not move"
  [ "$(stat -c %a "$root/var/lib/mvm-signer")" = 700 ] || fail "($args) the directory's mode changed"
  [ "$(stat -c %a "$root/var/lib/mvm-signer/node/tls.key")" = 600 ] || fail "($args) the key's mode changed"
  grep -qx 'stop mvm-signer.service' "$root/log" || fail "($args) the unit was not stopped for the move"
  grep -qx 'start mvm-signer.service' "$root/log" || fail "($args) the unit was not started again"
  grep -q "^usermod -d $root/var/lib/mvm-signer mvm-signer\$" "$root/log" || fail "($args) the home was not changed"
  [ "$(grep -nx 'stop mvm-signer.service' "$root/log" | cut -d: -f1)" -lt "$(grep -nx 'start mvm-signer.service' "$root/log" | cut -d: -f1)" ] || fail "($args) stop after start"
done

# the three packages upgraded in each order: every flag path exists, no env file names the old
# directory, the originals are kept, and hostd runs again after the signer's state moved
for order in "signer orchd hostd" "hostd orchd signer" "orchd signer hostd" "hostd signer orchd"; do
  newcase "order-${order// /-}"
  cp -p "$root/etc/mvmd/mvm-hostd.env" "$work/hostd.env.before"
  for p in $order; do
    runpkg "$p" configure 0.1.0~dev.6 || fail "($order) the upgrade of $p failed: $(cat "$root/err")"
  done
  [ ! -e "$root/var/lib/naru" ] || fail "($order) /var/lib/naru is left: $(ls -R "$root/var/lib/naru")"
  if grep -q '/var/lib/naru' "$root"/etc/mvmd/*.env; then fail "($order) an env file still names /var/lib/naru"; fi
  paths=$(flagpaths)
  [ "$(echo "$paths" | wc -l)" -ge 8 ] || fail "($order) too few flag paths to check: $paths"
  for path in $paths; do
    [ -e "$path" ] || fail "($order) a flag names $path, which does not exist"
  done
  cmp "$root/etc/mvmd/mvm-hostd.env.pre-0101" "$work/hostd.env.before" || fail "($order) the original of mvm-hostd.env was not kept"
  if ! [ -f "$root/etc/mvmd/mvm-signer.env.pre-0101" ] || ! [ -f "$root/etc/mvmd/mvm-orchd.env.pre-0101" ]; then fail "($order) an original was not kept"; fi
  grep -q "mvm-hostd.env named" "$root/err" || fail "($order) no log line for mvm-hostd.env"
  for u in mvm-signer mvm-orchd mvm-hostd; do
    [ -e "$ACTIVE/$u.service" ] || fail "($order) $u is not running afterwards"
  done
  grep -qx 'try-restart mvm-hostd.service' "$root/log" || fail "($order) hostd was not restarted after its flags changed"
  [ "$(cat "$root/var/lib/mvm-signer/node/tls.crt")" = tls.crt ] || fail "($order) the signer's pair changed"
  [ "$(cat "$root/var/lib/mvm-hostd/wg.key")" = wg ] || fail "($order) hostd's key did not move"
done

# a name that only starts like a moved directory is not rewritten
newcase longer-name
printf 'X="--a=%s/var/lib/naru/signer-other/x --b=%s/var/lib/naru/signer"\n' "$root" "$root" >"$root/etc/mvmd/mvm-extra.env"
if runpkg signer configure old; then fail "an env file naming signer-other did not fail the upgrade"; fi
[ -f "$root/var/lib/naru/signer/node/tls.key" ] || fail "the state moved although an env file named an unmoved path"

# an env file that names a path no package moves fails before anything is stopped
newcase unmoved
printf 'MVM_X="--dir=%s/var/lib/naru/elsewhere/data"\n' "$root" >"$root/etc/mvmd/mvm-extra.env"
for p in signer hostd; do
  if runpkg "$p" configure old; then fail "($p) an env file naming an unmoved path did not fail the upgrade"; fi
  grep -q "mvm-extra.env names $root/var/lib/naru/elsewhere/data" "$root/err" || fail "($p) the failure names neither file nor path: $(cat "$root/err")"
done
if ! [ -d "$root/var/lib/naru/signer/node" ] || ! [ -d "$root/var/lib/naru/hostd" ]; then fail "state moved after the refusal"; fi
if grep -q '^stop \|^start ' "$root/log"; then fail "a unit was stopped or started before the refusal"; fi
if ls "$root"/etc/mvmd/*.pre-0101 >/dev/null 2>&1; then fail "an env file was rewritten before the refusal"; fi

# an upgrade of a unit that was stopped leaves it stopped
newcase stopped-unit
rm "$ACTIVE/mvm-signer.service"
run configure old || fail "the upgrade of a stopped unit failed"
[ -d "$root/var/lib/mvm-signer" ] || fail "a stopped unit's state did not move"
if grep -q '^start ' "$root/log"; then fail "a unit that was stopped was started"; fi

# a fresh install touches nothing
newcase fresh
run configure || fail "the fresh install failed"
[ -f "$root/var/lib/naru/signer/node/tls.key" ] || fail "a fresh install moved the old directory"
[ ! -e "$root/var/lib/mvm-signer" ] || fail "a fresh install made the new directory"
run 1 || fail "the fresh rpm install failed"
[ ! -e "$root/var/lib/mvm-signer" ] || fail "a fresh rpm install made the new directory"
run 0.1.0-1 || fail "the fresh pacman install failed"
[ ! -e "$root/var/lib/mvm-signer" ] || fail "a fresh pacman install made the new directory"
[ ! -e "$root/etc/mvmd/mvm-signer.env.pre-0101" ] || fail "a fresh install rewrote an env file"

# both directories exist: nothing moves, and the script says so
newcase both
mkdir -p "$root/var/lib/mvm-signer"
run configure old || fail "the upgrade with both directories failed"
[ -f "$root/var/lib/naru/signer/node/tls.key" ] || fail "the old state moved over an existing directory"
grep -q 'both exist' "$root/err" || fail "no word about both directories"
[ -z "$(ls -A "$root/var/lib/mvm-signer")" ] || fail "the new directory was written"

# no old directory: nothing to do
newcase none
rm -r "$root/var/lib/naru" "$root"/etc/mvmd/*.env
run configure old || fail "an upgrade with no old directory failed"
[ ! -e "$root/var/lib/mvm-signer" ] || fail "a new directory was made from nothing"

# a move that fails: the install fails, the old state stays, the unit stays stopped, the env is not rewritten
newcase failing
mkdir -p "$work/failing-bin"
ln -sf "$work/bin/mv-fails" "$work/failing-bin/mv"
if PATH=$work/failing-bin:$work/bin:$PATH "$root/postinstall" configure old 2>"$root/err"; then fail "a failed move did not fail the install"; fi
[ -f "$root/var/lib/naru/signer/node/tls.key" ] || fail "a failed move lost the old state"
grep -q 'could not move' "$root/err" || fail "the failure does not say what happened"
grep -q "$root/var/lib/naru/signer" "$root/err" || fail "the failure does not name the directory"
if grep -q '^start ' "$root/log"; then fail "the unit was started after a failed move"; fi
if grep -q '/var/lib/mvm-' "$root/etc/mvmd/mvm-signer.env"; then fail "the env file was rewritten for a move that failed"; fi

# a symbolic link as the old directory is not state to move
newcase link
mv "$root/var/lib/naru/signer" "$root/elsewhere"
ln -s "$root/elsewhere" "$root/var/lib/naru/signer"
rm "$root"/etc/mvmd/*.env
run configure old || fail "the upgrade with a link failed"
[ -L "$root/var/lib/naru/signer" ] || fail "a link was moved"

echo "postinstall-test: ok"
