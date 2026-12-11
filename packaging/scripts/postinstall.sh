#!/bin/sh
# After an install or an upgrade of @PACKAGE@ (ADR 0080). dpkg runs it as `configure [<old version>]`,
# rpm as `<count>`, where a count of 2 or more is an upgrade, and pacman as `<new version>` after an
# install and `<new version> <old version>` after an upgrade, where a version is `<pkgver>-<pkgrel>`
# and starts with a digit (ADR 0086). It creates the package's system users, applies its sysctl.d
# file, by name so that a file of /etc/sysctl.d of that name wins (ADR 0087), reloads systemd and,
# on an upgrade, restarts the units that run: its own, and the units of other packages that read
# what it installs, which a VMM package's upgrade restarts and its removal leaves (ADR 0089). A
# restart keeps the Machines running. A unit is never enabled or started here; that is the
# operator's, once it is configured.
set -e
sysusers=@SYSUSERS@
units=@UNITS@
restarts=@RESTARTS@
fixed_ids=@FIXED_IDS@
sysctl=@SYSCTL@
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
if [ -d /run/systemd/system ]; then
  if [ -n "$sysctl" ]; then
    /usr/lib/systemd/systemd-sysctl "$sysctl"
  fi
  systemctl daemon-reload
  if [ -n "$upgrade" ] && [ -n "$units$restarts" ]; then
    # shellcheck disable=SC2086
    systemctl try-restart $units $restarts
  fi
fi
