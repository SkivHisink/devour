#!/bin/sh
set -eu

fail()
{
    printf '%s\n' "FAIL: $*" >&2
    exit 1
}

if [ "${DEVOUR_LINUX_DEB_LIFECYCLE_CONTAINER:-}" != '1' ] ||
   [ ! -e /.dockerenv ]; then
    fail 'lifecycle proof is destructive and must run in an explicitly owned disposable container'
fi
if [ "$(id -u)" != '0' ]; then
    fail 'lifecycle proof requires root inside the disposable container'
fi
if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
    fail 'usage: verify-linux-deb-lifecycle.sh OLD.deb [UPGRADE.deb]'
fi

distro_label=unknown
if [ -r /etc/os-release ]; then
    distro_label=$(sed -n 's/^PRETTY_NAME=//p' /etc/os-release | head -n 1 |
        sed 's/^"//; s/"$//')
fi
printf '%s\n' "acceptance_distribution=$distro_label"

old_package=$1
upgrade_package=${2:-}
test -f "$old_package" || fail "old package does not exist: $old_package"
if [ -n "$upgrade_package" ]; then
    test -f "$upgrade_package" ||
        fail "upgrade package does not exist: $upgrade_package"
fi

old_name=$(dpkg-deb --field "$old_package" Package)
old_version=$(dpkg-deb --field "$old_package" Version)
test "$old_name" = 'devour' ||
    fail "unexpected old package name: $old_name"
if dpkg-query -W -f='${db:Status-Status}' devour 2>/dev/null |
   grep -q '^installed$'; then
    fail 'the disposable container already has devour installed'
fi

foreign_sentinel=/var/lib/devour-deb-lifecycle-foreign-sentinel
state_sentinel=/var/lib/devour-vpn/deb-lifecycle-preserve
cleanup()
{
    dpkg --purge devour >/dev/null 2>&1 || true
    rm -f -- "$foreign_sentinel"
}
trap cleanup EXIT HUP INT TERM
printf '%s\n' foreign >"$foreign_sentinel"

# Let the native package manager resolve the declared distro dependencies for
# the first install. Later upgrade/rollback steps deliberately use dpkg so the
# exact maintainer-script transition is visible without repository selection.
apt-get update
apt-get install -y "$old_package"
apt-get check
test "$(dpkg-query -W -f='${db:Status-Status}' devour)" = installed ||
    fail 'initial package did not reach installed state'
test "$(dpkg-query -W -f='${Version}' devour)" = "$old_version" ||
    fail 'installed version differs from the initial package'
dpkg --verify devour
test -x /usr/bin/Devour
test "$(stat -c '%U:%G:%a' /usr/libexec/devour-vpn-agent)" = 'root:root:755'
test -f /usr/share/applications/app.devour.client.desktop
systemctl is-enabled --quiet devour-vpn-agent.service
printf '%s\n' 'RBLP0001 initial DEB install and ownership PASS'

if [ -d /run/systemd/system ]; then
    systemctl is-active --quiet devour-vpn-agent.service ||
        fail 'privileged agent is not active after install'
    printf '%s\n' 'RBLP0002 systemd enable/start PASS'
else
    printf '%s\n' 'RBLP0002 systemd start NOT EXECUTED (no systemd PID 1)'
fi

install -d -m 0700 /var/lib/devour-vpn
printf '%s\n' preserve >"$state_sentinel"

if [ -n "$upgrade_package" ]; then
    upgrade_name=$(dpkg-deb --field "$upgrade_package" Package)
    upgrade_version=$(dpkg-deb --field "$upgrade_package" Version)
    test "$upgrade_name" = devour ||
        fail "unexpected upgrade package name: $upgrade_name"
    dpkg --compare-versions "$upgrade_version" gt "$old_version" ||
        fail "upgrade version '$upgrade_version' is not newer than '$old_version'"
    if [ -d /run/systemd/system ] && dpkg --compare-versions "$old_version" ge 0.5.8; then
        systemctl is-active --quiet devour-vpn-agent.service ||
            fail 'running-agent upgrade requires the old agent to be active'
        dpkg -i "$upgrade_package"
        systemctl is-active --quiet devour-vpn-agent.service ||
            fail 'running-agent upgrade did not restart the agent'
        printf '%s\n' 'RBLP0003 running-agent upgrade PASS'
    else
        dpkg -i "$upgrade_package"
    fi
    test "$(dpkg-query -W -f='${Version}' devour)" = "$upgrade_version" ||
        fail 'upgrade package version was not installed'
    test -f "$state_sentinel" ||
        fail 'upgrade discarded encrypted-state sentinel'
    printf '%s\n' 'RBLP0003 DEB upgrade and state preservation PASS'

    if [ -d /run/systemd/system ]; then
        systemctl stop devour-vpn-agent.service
    fi
    dpkg --force-downgrade -i "$old_package"
    test "$(dpkg-query -W -f='${Version}' devour)" = "$old_version" ||
        fail 'explicit package rollback did not restore the old version'
    test -f "$state_sentinel" ||
        fail 'package rollback discarded encrypted-state sentinel'
    printf '%s\n' 'RBLP0004 explicit DEB rollback and state preservation PASS'
else
    dpkg -i "$old_package"
    test -f "$state_sentinel" ||
        fail 'idempotent reinstall discarded encrypted-state sentinel'
    printf '%s\n' 'RBLP0003 idempotent DEB reinstall and state preservation PASS'
    printf '%s\n' 'RBLP0004 upgrade/rollback NOT EXECUTED (no upgrade package)'
fi

if [ -d /run/systemd/system ]; then
    systemctl is-active --quiet devour-vpn-agent.service ||
        fail 'privileged agent is not active after upgrade/reinstall'
fi

dpkg --remove devour
test ! -e /usr/bin/Devour ||
    fail 'remove left the application payload installed'
if [ -d /run/systemd/system ] &&
   systemctl is-active --quiet devour-vpn-agent.service; then
    fail 'remove left the privileged agent running'
fi
test -f "$state_sentinel" ||
    fail 'remove unexpectedly erased reinstallable encrypted state'
test -f "$foreign_sentinel" ||
    fail 'remove touched a foreign state path'
printf '%s\n' 'RBLP0005 DEB remove preserves package state PASS'

dpkg --purge devour
test ! -e /var/lib/devour-vpn ||
    fail 'purge left package-owned state behind'
test -f "$foreign_sentinel" ||
    fail 'purge touched a foreign state path'
printf '%s\n' 'RBLP0006 DEB purge isolation PASS'

trap - EXIT HUP INT TERM
rm -f -- "$foreign_sentinel"
printf '%s\n' 'RBLP0007 Linux DEB lifecycle PASS'
