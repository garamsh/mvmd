#!/bin/sh
# After an install or an upgrade of @PACKAGE@ (ADR 0080). dpkg runs it as `configure [<old version>]`,
# rpm as `<count>`, where a count of 2 or more is an upgrade, and pacman as `<new version>` after an
# install and `<new version> <old version>` after an upgrade, where a version is `<pkgver>-<pkgrel>`
# and starts with a digit (ADR 0086). It creates the package's system users, applies its sysctl.d
# file, by name so that a file of /etc/sysctl.d of that name wins (ADR 0087), reloads systemd and,
# on an upgrade, restarts the units that run: its own, and the units of other packages that read
# what it installs, which a VMM package's upgrade restarts and its removal leaves (ADR 0090). A
# restart keeps the Machines running. A unit is never enabled or started here; that is the
# operator's, once it is configured, except that a unit this script stopped to move its state
# directory (below) is started again.
#
# On an upgrade, before the units restart, it moves the state a release before ADR 0101 kept under
# /var/lib/naru/<name> to the directory of the new name: only when the old directory exists and the
# new one does not, by rename on one file system, which keeps its owner, mode and contents, with the
# units of the package stopped for it. A fresh install touches nothing. A directory it cannot move
# is left where it is, the units stay stopped, and the script fails naming it: a unit started
# without its state would make a new signer key, a new etcd cluster or a new tunnel key.
#
# The daemons' flags name those directories in /etc/mvmd/*.env, and one package's flags name another's
# directory (hostd reads the signer's node pair). So, in the same stopped window, the old directory
# is replaced by the new one as a path prefix in every env file, the original kept as
# <file>.pre-0101, and the unit of every other env file changed is restarted. Before anything is
# stopped, an env file that names a /var/lib/naru path no package moves fails the upgrade, naming the
# file and the path; every package carries the moves of all of them (all_moves), so the order in which
# the packages of a release are upgraded does not matter.
set -e
sysusers=@SYSUSERS@
units=@UNITS@
restarts=@RESTARTS@
fixed_ids=@FIXED_IDS@
sysctl=@SYSCTL@
state_moves=@STATE_MOVES@
all_moves=@ALL_MOVES@
if [ -n "$sysusers" ]; then
  systemd-sysusers "/usr/lib/sysusers.d/$sysusers"
fi
for want in $fixed_ids; do
  name=${want%:*}
  if [ "$(id -u "$name")" != "${want#*:}" ] || [ "$(id -g "$name")" != "${want#*:}" ]; then
    echo "@PACKAGE@: the user and group $name must both have the ID ${want#*:}; this host gives it $(id -u "$name"):$(id -g "$name")" >&2
    exit 1
  fi
done
upgrade=
case "$1" in
  configure) [ -n "$2" ] && upgrade=1 ;;
  [0-9]*-*) [ -n "$2" ] && upgrade=1 ;;
  [2-9] | [1-9][0-9]*) upgrade=1 ;;
esac
stopped=
dependents=
if [ -n "$upgrade" ] && [ -n "$state_moves" ]; then
  for envfile in /etc/mvmd/*.env; do
    [ -f "$envfile" ] || continue
    for path in $(grep -o '/var/lib/naru[^[:space:]"'\'',;]*' "$envfile" || true); do
      covered=
      for move in $all_moves; do
        case "$path" in
          "${move%:*}" | "${move%:*}"/*) covered=1 ;;
        esac
      done
      if [ -z "$covered" ]; then
        echo "@PACKAGE@: $envfile names $path, which no package moves from /var/lib/naru; nothing was stopped or moved. Change the flag to the path the state is at, or move that directory by hand to a new name and name it there, then install again" >&2
        exit 1
      fi
    done
  done
  for move in $state_moves; do
    old=${move%:*}
    new=${move#*:}
    if [ ! -d "$old" ] || [ -L "$old" ]; then
      continue
    fi
    if [ -e "$new" ] || [ -L "$new" ]; then
      echo "@PACKAGE@: $old and $new both exist; $old is left as it is and $new is used. If the state is in $old, stop the units and move it with: mv -T $old $new" >&2
      continue
    fi
    mkdir -p "$(dirname "$new")"
    if [ "$(stat -c %d "$old")" != "$(stat -c %d "$(dirname "$new")")" ]; then
      echo "@PACKAGE@: $old is on another file system than $(dirname "$new"), so it cannot be moved by rename; it is left as it is and its units stay stopped. Move it to $new (mv -T $old $new copies it), then start the units" >&2
      exit 1
    fi
    if [ -z "$stopped" ] && [ -d /run/systemd/system ]; then
      for unit in $units; do
        if systemctl is-active --quiet "$unit"; then
          systemctl stop "$unit"
          stopped="$stopped $unit"
        fi
      done
    fi
    if ! mv -T "$old" "$new"; then
      echo "@PACKAGE@: could not move $old to $new; $old is left as it is and the units of @PACKAGE@ stay stopped. Move it by hand (mv -T $old $new), then start them" >&2
      exit 1
    fi
    echo "@PACKAGE@: moved the state $old to $new" >&2
    for envfile in /etc/mvmd/*.env; do
      [ -f "$envfile" ] || continue
      if grep -Eq "$old(/|[^A-Za-z0-9._-]|\$)" "$envfile"; then
        [ -e "$envfile.pre-0101" ] || cp -p "$envfile" "$envfile.pre-0101"
        if ! sed -E -i "s#$old(/|[^A-Za-z0-9._-]|\$)#$new\\1#g" "$envfile"; then
          echo "@PACKAGE@: could not rewrite $old to $new in $envfile (the original is $envfile.pre-0101); $old was moved to $new, the units of @PACKAGE@ stay stopped. Change the flag by hand, then start them" >&2
          exit 1
        fi
        echo "@PACKAGE@: $envfile named $old and now names $new; the original is $envfile.pre-0101" >&2
        unit=$(basename "$envfile" .env).service
        case " $dependents " in *" $unit "*) ;; *) dependents="$dependents $unit" ;; esac
      fi
    done
    name=$(basename "$new")
    if [ "$(getent passwd "$name" | cut -d: -f6)" = "$old" ] && command -v usermod >/dev/null 2>&1; then
      usermod -d "$new" "$name" || echo "@PACKAGE@: the home of $name is still $old; set it with: usermod -d $new $name" >&2
    fi
  done
  # The old parent goes when nothing is left in it; rmdir never removes a directory that holds anything.
  rmdir "${old%/*}" 2>/dev/null || true
  if grep -rlI /var/lib/naru /etc/mvmd 2>/dev/null | grep -v '\.pre-0101$' >&2; then
    echo "@PACKAGE@: the files above still name /var/lib/naru; a path that is the state of a moved directory has to be changed by hand" >&2
  fi
fi
if [ -d /run/systemd/system ]; then
  if [ -n "$sysctl" ]; then
    /usr/lib/systemd/systemd-sysctl "$sysctl"
  fi
  systemctl daemon-reload
  if [ -n "$upgrade" ] && [ -n "$units$restarts" ]; then
    # shellcheck disable=SC2086
    systemctl try-restart $units $restarts
  fi
  if [ -n "$stopped" ]; then
    # shellcheck disable=SC2086
    systemctl start $stopped
  fi
  # The units of other packages whose flags were rewritten read the new paths from now on.
  for unit in $dependents; do
    case " $units$stopped " in *" $unit "*) ;; *) systemctl try-restart "$unit" ;; esac
  done
fi
