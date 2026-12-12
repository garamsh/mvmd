#!/usr/bin/env bash
# postinstall-test.sh checks the state-directory move of packaging/scripts/postinstall.sh (ADR 0101)
# in a temporary root, as an unprivileged user: the script is rendered the way build.sh renders it,
# with the directories and the systemd marker pointed into the temporary root and stand-ins for
# systemctl, getent and usermod in front of PATH. It checks an upgrade that moves the state with its
# owner-visible mode and contents kept and the stopped unit started again, a fresh install that
# touches nothing, a directory whose new name exists, a missing old directory, a move that fails
# (the old state stays and the unit stays stopped), and the three upgrade spellings of dpkg, rpm and
# pacman.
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
  is-active) [ -e "$ACTIVE" ] ;;
  stop) rm -f "$ACTIVE" ;;
  start) : >"$ACTIVE" ;;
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

# render <name> <units> <moves> <script>: the post-install script of a package.
render() {
  sed -e "s|@PACKAGE@|$1|g" -e "s|@UNITS@|'$2'|g" -e "s|@SYSUSERS@|''|g" -e "s|@FIXED_IDS@|''|g" \
    -e "s|@SYSCTL@|''|g" -e "s|@RESTARTS@|''|g" -e "s|@STATE_MOVES@|'$3'|g" \
    -e "s|/run/systemd/system|$work/run-systemd|g" "$here/scripts/postinstall.sh" >"$4"
  chmod +x "$4"
}

# case <name>: a fresh root of old state: $root/var/lib/naru/signer with a key at mode 0600.
root=
newcase() {
  root=$work/$1
  mkdir -p "$root/var/lib/naru/signer/node"
  chmod 0700 "$root/var/lib/naru/signer"
  printf key >"$root/var/lib/naru/signer/node/tls.key"
  chmod 0600 "$root/var/lib/naru/signer/node/tls.key"
  export LOG=$root/log ACTIVE=$root/active HOME_OF=$root/var/lib/naru/signer
  : >"$LOG"
  : >"$ACTIVE"
  render mvm-signer mvm-signer.service "$root/var/lib/naru/signer:$root/var/lib/mvm-signer" "$root/postinstall"
}
run() { PATH=$work/bin:$PATH "$root/postinstall" "$@" 2>"$root/err"; }

# an upgrade, in the three spellings
for args in "configure 0.1.0~dev.6" "2" "0.1.0-1 0.1.0~dev.6-1"; do
  newcase "upgrade-${args%% *}"
  # shellcheck disable=SC2086
  run $args || fail "the upgrade ($args) failed: $(cat "$root/err")"
  [ ! -e "$root/var/lib/naru/signer" ] || fail "($args) the old directory is still there"
  [ ! -e "$root/var/lib/naru" ] || fail "($args) the empty old parent was left"
  [ "$(cat "$root/var/lib/mvm-signer/node/tls.key")" = key ] || fail "($args) the key did not move"
  [ "$(stat -c %a "$root/var/lib/mvm-signer")" = 700 ] || fail "($args) the directory's mode changed"
  [ "$(stat -c %a "$root/var/lib/mvm-signer/node/tls.key")" = 600 ] || fail "($args) the key's mode changed"
  grep -qx 'stop mvm-signer.service' "$root/log" || fail "($args) the unit was not stopped for the move"
  grep -qx 'start mvm-signer.service' "$root/log" || fail "($args) the unit was not started again"
  grep -q "^usermod -d $root/var/lib/mvm-signer mvm-signer\$" "$root/log" || fail "($args) the home was not changed"
  [ "$(grep -nx 'stop mvm-signer.service' "$root/log" | cut -d: -f1)" -lt "$(grep -nx 'start mvm-signer.service' "$root/log" | cut -d: -f1)" ] || fail "($args) stop after start"
done

# an upgrade of a unit that was stopped leaves it stopped
newcase stopped-unit
rm "$ACTIVE"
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

# both directories exist: nothing moves, and the script says so
newcase both
mkdir -p "$root/var/lib/mvm-signer"
run configure old || fail "the upgrade with both directories failed"
[ -f "$root/var/lib/naru/signer/node/tls.key" ] || fail "the old state moved over an existing directory"
grep -q 'both exist' "$root/err" || fail "no word about both directories"
[ -z "$(ls -A "$root/var/lib/mvm-signer")" ] || fail "the new directory was written"

# no old directory: nothing to do
newcase none
rm -r "$root/var/lib/naru"
run configure old || fail "an upgrade with no old directory failed"
[ ! -e "$root/var/lib/mvm-signer" ] || fail "a new directory was made from nothing"

# a move that fails: the install fails, the old state stays, the unit stays stopped
newcase failing
mkdir -p "$work/failing-bin"
ln -sf "$work/bin/mv-fails" "$work/failing-bin/mv"
if PATH=$work/failing-bin:$work/bin:$PATH "$root/postinstall" configure old 2>"$root/err"; then fail "a failed move did not fail the install"; fi
[ -f "$root/var/lib/naru/signer/node/tls.key" ] || fail "a failed move lost the old state"
grep -q 'could not move' "$root/err" || fail "the failure does not say what happened"
grep -q "$root/var/lib/naru/signer" "$root/err" || fail "the failure does not name the directory"
if grep -q '^start ' "$root/log"; then fail "the unit was started after a failed move"; fi

# a symbolic link as the old directory is not state to move
newcase link
mv "$root/var/lib/naru/signer" "$root/elsewhere"
ln -s "$root/elsewhere" "$root/var/lib/naru/signer"
run configure old || fail "the upgrade with a link failed"
[ -L "$root/var/lib/naru/signer" ] || fail "a link was moved"

echo "postinstall-test: ok"
