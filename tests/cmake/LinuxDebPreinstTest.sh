#!/bin/sh
set -eu

preinst=$1
prerm=${2:-"${preinst%/*}/prerm"}
postinst=${3:-"${preinst%/*}/postinst"}
old_package_version=0.6.11-1
new_package_version=0.7.0-1
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
mkdir -p "$scratch/bin" "$scratch/run/systemd/system" "$scratch/run/devour-network-ownership" \
    "$scratch/proc/123" "$scratch/proc/self/ns"
chmod 0700 "$scratch/run/devour-network-ownership"
touch "$scratch/proc/self/ns/net"
touch "$scratch/agent"
chmod +x "$scratch/agent"
ln -s "$scratch/agent" "$scratch/proc/123/exe"
export DEVOUR_TEST_ROOT="$scratch"
export DEVOUR_TEST_TIMEOUT="$(command -v timeout)"
export PATH="$scratch/bin:$PATH"

# Keep the real script and behavior, supplying only a fake filesystem and PATH.
sed -e "s|/run/|$scratch/run/|g" \
    -e "s|/proc/|$scratch/proc/|g" \
    -e "s|/usr/bin/devour-cli|$scratch/bin/devour-cli|g" \
    "$preinst" > "$scratch/preinst"
sed -e "s|/run/|$scratch/run/|g" \
    -e "s|/proc/|$scratch/proc/|g" \
    -e "s|/usr/bin/devour-cli|$scratch/bin/devour-cli|g" \
    "$prerm" > "$scratch/prerm"

cat > "$scratch/bin/dpkg-query" <<'EOF'
#!/bin/sh
case "$1" in
    -W) printf 'installed %s\n' "$DEVOUR_TEST_VERSION" ;;
    -L) printf '%s/usr/libexec/devour-vpn-agent\n' "$DEVOUR_TEST_ROOT" ;;
esac
EOF
mkdir -p "$scratch/usr/libexec"
mv "$scratch/agent" "$scratch/usr/libexec/devour-vpn-agent"
ln -sf "$scratch/usr/libexec/devour-vpn-agent" "$scratch/proc/123/exe"
agent_pin=$(sha256sum "$scratch/usr/libexec/devour-vpn-agent")
sed -e "s|/run/|$scratch/run/|g" \
    -e "s|/proc/|$scratch/proc/|g" \
    -e "s|/var/lib/|$scratch/var/lib/|g" \
    -e "s|/usr/share/|$scratch/usr/share/|g" \
    -e "s|@CMAKE_INSTALL_FULL_LIBEXECDIR@|$scratch/usr/libexec|g" \
    -e "s|@DEVOUR_LINUX_AGENT_EXPECTED_SHA256@|${agent_pin%% *}|g" \
    "$postinst" > "$scratch/postinst"
cat > "$scratch/bin/systemctl" <<'EOF'
#!/bin/sh
set -eu
ready="$DEVOUR_TEST_ROOT/run/devour-network-ownership/startup-ready-v1"
case "$2:$*" in
    is-active:*) test ! -f "$DEVOUR_TEST_ROOT/stopped" ;;
    show:*ExecMainCode*)
        printf 'Result=%s\nExecMainCode=1\nExecMainStatus=%s\n' "$DEVOUR_TEST_RESULT" "$DEVOUR_TEST_STATUS"
        ;;
    show:*)
        if [ -f "$DEVOUR_TEST_ROOT/stopped" ]; then
            printf 'ActiveState=inactive\nLoadState=loaded\nMainPID=0\nControlPID=0\n'
        elif [ -f "$DEVOUR_TEST_ROOT/restart-pending" ]; then
            echo waiting >> "$DEVOUR_TEST_ROOT/actions"
            rm -- "$DEVOUR_TEST_ROOT/restart-pending"
            printf 'ActiveState=activating\nLoadState=loaded\nMainPID=123\nControlPID=0\nInvocationID=1123456789abcdef0123456789abcdef\n'
        elif [ -f "$DEVOUR_TEST_ROOT/restarted" ]; then
            if [ ! -e "$ready" ]; then
                rm -f -- "$DEVOUR_TEST_ROOT/guard"
                printf '123\n1123456789abcdef0123456789abcdef\n' > "$ready"
                echo ready >> "$DEVOUR_TEST_ROOT/actions"
                echo 'fixture: restarted agent published readiness' >&2
            fi
            printf 'ActiveState=active\nLoadState=loaded\nMainPID=123\nControlPID=0\nInvocationID=1123456789abcdef0123456789abcdef\n'
        else
            printf 'ActiveState=active\nLoadState=loaded\nMainPID=123\nControlPID=0\nInvocationID=0123456789abcdef0123456789abcdef\n'
        fi
        ;;
    daemon-reload:*) echo reload >> "$DEVOUR_TEST_ROOT/actions" ;;
    stop:*)
        test -f "$DEVOUR_TEST_ROOT/run/systemd/system/devour-vpn-agent.service.d/90-devour-058-migration.conf"
        echo stop >> "$DEVOUR_TEST_ROOT/actions"
        touch "$DEVOUR_TEST_ROOT/stopped"
        rm -f -- "$ready"
        if [ "$DEVOUR_TEST_SCENARIO" = post-stop-guard ]; then touch "$DEVOUR_TEST_ROOT/guard"; fi
        ;;
    start:*|restart:*)
        test ! -e "$DEVOUR_TEST_ROOT/run/systemd/system/devour-vpn-agent.service.d/90-devour-058-migration.conf"
        echo "$2" >> "$DEVOUR_TEST_ROOT/actions"
        rm -- "$DEVOUR_TEST_ROOT/stopped"
        touch "$DEVOUR_TEST_ROOT/restart-pending" "$DEVOUR_TEST_ROOT/restarted"
        ;;
    *) exit 99 ;;
esac
EOF
cat > "$scratch/bin/devour-cli" <<'EOF'
#!/bin/sh
test "$1" = disconnect || exit 99
echo disconnect >> "$DEVOUR_TEST_ROOT/actions"
[ "${DISPLAY+x}${WAYLAND_DISPLAY+x}${SUDO_UID+x}${SUDO_GID+x}${PKEXEC_UID+x}" = '' ] &&
    [ "${DBUS_SESSION_BUS_ADDRESS+x}${XDG_CONFIG_HOME+x}${XDG_DATA_HOME+x}${XDG_CACHE_HOME+x}${XDG_STATE_HOME+x}" = '' ] &&
    [ "${QT_QPA_PLATFORM:-}" = offscreen ] || exit 98
case "$HOME" in "$DEVOUR_TEST_ROOT"/run/.devour-preinst-home.*) ;; *) exit 98 ;; esac
[ "$HOME" = "$XDG_RUNTIME_DIR" ] && [ "$HOME" = "$TMPDIR" ] || exit 98
touch "$HOME/settings"
if [ "$DEVOUR_TEST_SCENARIO" = upgrade-isolated ]; then
    touch "$DEVOUR_TEST_ROOT/maintenance-isolated"
fi
if [ "$DEVOUR_TEST_CLI_STATUS" = 0 ]; then
    rm -f -- "$DEVOUR_TEST_ROOT/guard"
    case "$DEVOUR_TEST_SCENARIO" in
        reappears-always) touch "$DEVOUR_TEST_ROOT/guard" ;;
        reappears-once)
            if [ "$(grep -cFx disconnect "$DEVOUR_TEST_ROOT/actions")" = 1 ]; then
                touch "$DEVOUR_TEST_ROOT/guard"
            fi
            ;;
    esac
fi
exit "$DEVOUR_TEST_CLI_STATUS"
EOF
cat > "$scratch/bin/timeout" <<'EOF'
#!/bin/sh
# Model a supported 14-second Stop without making the fixture sleep for it.
if [ "$DEVOUR_TEST_SCENARIO" = slow-stop ] && [ "${3:-}" = env ]; then
    seconds=${2%s}
    if [ "$seconds" -le 14 ]; then
        echo "fixture: ${seconds}s timeout leaves no margin for a 14s Stop" >&2
        exit 124
    fi
fi
exec "$DEVOUR_TEST_TIMEOUT" "$@"
EOF
cat > "$scratch/bin/pidof" <<'EOF'
#!/bin/sh
if [ "$1" = devour-vpn-agent ] && [ ! -f "$DEVOUR_TEST_ROOT/stopped" ]; then
    echo 123
else
    exit 1
fi
EOF
printf '#!/bin/sh\nexit 0\n' > "$scratch/bin/ip"
cat > "$scratch/bin/nft" <<'EOF'
#!/bin/sh
if [ "$DEVOUR_TEST_SCENARIO" = pre-stop-inventory-timeout ] ||
    { [ "$DEVOUR_TEST_SCENARIO" = post-stop-inventory-timeout ] && [ -f "$DEVOUR_TEST_ROOT/stopped" ]; }; then
    exit 124
fi
if [ -f "$DEVOUR_TEST_ROOT/guard" ]; then
    table=${DEVOUR_TEST_TABLE:-devour_rbwg0}
    marker=devour-vpn:v1:fail-closed
    if [ "$table" = devour_u_hy2 ]; then marker=devour-vpn:u1:fail-closed; fi
    case "${DEVOUR_TEST_NONCE:-}:$*" in
        *:'list tables') echo "table inet $table" ;;
        :*) printf 'table inet %s { # handle 42\nreject comment "%s"\n}\n' "$table" "$marker" ;;
        *) printf 'table inet %s { # handle 42\ncomment "devour-vpn:u1:hy2:DevourHy2:udp:192.0.2.1:443:owned:%s"\nreject comment "%s:owned:%s"\n}\n' \
            "$table" "$DEVOUR_TEST_NONCE" "$marker" "$DEVOUR_TEST_NONCE" ;;
    esac
fi
EOF
chmod +x "$scratch/bin/"*

cat > "$scratch/bin/deb-systemd-invoke" <<'EOF'
#!/bin/sh
if [ "$2" = devour-vpn-agent.service ]; then exec systemctl --system "$@"; fi
EOF
printf '#!/bin/sh\nexit 0\n' > "$scratch/bin/deb-systemd-helper"
printf '#!/bin/sh\nprintf "u 123\\n"\n' > "$scratch/bin/busctl"
chmod +x "$scratch/bin/deb-systemd-invoke" "$scratch/bin/deb-systemd-helper" "$scratch/bin/busctl"

fence="$scratch/run/systemd/system/devour-vpn-agent.service.d/90-devour-058-migration.conf"
ready="$scratch/run/devour-network-ownership/startup-ready-v1"
test_case() {
    export DEVOUR_TEST_VERSION=$1 DEVOUR_TEST_CLI_STATUS=$2 DEVOUR_TEST_RESULT=$3 DEVOUR_TEST_STATUS=$4
    export DEVOUR_TEST_SCENARIO=$5
    rm -f -- "$fence" "$scratch/stopped" "$scratch/actions" "$scratch/guard" \
        "$scratch/restart-pending" "$scratch/restarted"
    printf '123\n0123456789abcdef0123456789abcdef\n' > "$ready"
    if [ "$5" = unready ]; then rm -- "$ready"; fi
    if [ "$5" = guarded ] || [ "$5" = slow-stop ]; then touch "$scratch/guard"; fi
    status=0
    DISPLAY=:0 WAYLAND_DISPLAY=wayland-0 QT_QPA_PLATFORM=xcb \
        SUDO_UID=1000 SUDO_GID=1000 PKEXEC_UID=1000 \
        HOME="$scratch/desktop-home" XDG_RUNTIME_DIR="$scratch/desktop-runtime" \
        XDG_CONFIG_HOME="$scratch/desktop-config" XDG_DATA_HOME="$scratch/desktop-data" \
        XDG_CACHE_HOME="$scratch/desktop-cache" XDG_STATE_HOME="$scratch/desktop-state" \
        DBUS_SESSION_BUS_ADDRESS="unix:path=$scratch/desktop-runtime/bus" \
        sh "$scratch/preinst" upgrade "$1" "$new_package_version" > "$scratch/output" 2>&1 || status=$?
    if [ "$status" != "$6" ]; then
        printf '%s: expected exit %s, got %s\n' "$5" "$6" "$status" >&2
        cat "$scratch/output" >&2
        exit 1
    fi
    for profile in "$scratch/run/".devour-preinst-home.*; do test ! -e "$profile"; done
    if [ "$6" = 0 ]; then
        if [ "$5" = reappears-once ]; then
            printf 'reload\ndisconnect\ndisconnect\nstop\n' | cmp - "$scratch/actions"
        else
            printf 'reload\ndisconnect\nstop\n' | cmp - "$scratch/actions"
        fi
        test -f "$fence"
        test ! -e "$scratch/guard"
    else
        test ! -e "$fence"
        grep -F "$7" "$scratch/output"
        if [ "$5" = unready ] || [ "$5" = guarded ] || [ "$6" = 40 ]; then
            ! grep -Fxq stop "$scratch/actions" 2>/dev/null
        fi
    fi
    case "$5" in
        reappears-always)
            printf 'reload\ndisconnect\ndisconnect\nreload\n' | cmp - "$scratch/actions"
            test ! -e "$scratch/stopped"
            ;;
        pre-stop-inventory-timeout)
            printf 'reload\ndisconnect\nreload\n' | cmp - "$scratch/actions"
            test ! -e "$scratch/stopped"
            ;;
        post-stop-guard|post-stop-inventory-timeout)
            printf 'reload\ndisconnect\nstop\nreload\nstart\nwaiting\nready\n' | cmp - "$scratch/actions"
            test ! -e "$scratch/stopped"
            test ! -e "$scratch/guard"
            printf '123\n1123456789abcdef0123456789abcdef\n' | cmp - "$ready"
            awk '/^fixture: restarted agent published readiness$/ { ready = 1 }
                 /^Devour upgrade refused / { refused_after_ready = ready }
                 END { exit !refused_after_ready }' "$scratch/output"
            ;;
    esac
    printf 'passed: %s (%s)\n' "$5" "$6"
}
test_case 0.6.11 0 success 0 ready 0 ''
# The running desktop user's session has a guard. A successful package Stop
# removes it even when the package command inherited display and sudo values.
test_case 0.6.11 0 success 0 guarded 0 ''
test_case 0.6.11 1 success 0 ready 0 ''
test_case 0.6.11 0 exit-code 7 ready 51 '[agent-cleanup-unverified]'
test_case 0.6.11 1 success 0 guarded 51 '[agent-cleanup-unverified]'
test_case 0.6.11 0 success 0 unready 51 '[agent-cleanup-unverified]'
test_case 0.5.7 0 success 0 ready 40 '[old-agent-running]'
regression_case() {
    case "${DEVOUR_TEST_PREINST_CASE:-all}" in
        all|"$5") test_case "$@" ;;
    esac
}
regression_case 0.6.11 0 success 0 reappears-once 0 ''
regression_case 0.6.11 0 success 0 reappears-always 51 '[agent-cleanup-unverified]'
regression_case 0.6.11 0 success 0 pre-stop-inventory-timeout 48 '[inventory-unavailable]'
regression_case 0.6.11 0 success 0 post-stop-inventory-timeout 48 '[inventory-unavailable]'
regression_case 0.6.11 0 success 0 post-stop-guard 51 '[agent-cleanup-unverified]'
regression_case 0.6.11 0 success 0 slow-stop 0 ''

reinstall_with_idle_guard() {
    export DEVOUR_TEST_VERSION=$new_package_version DEVOUR_TEST_SCENARIO=reinstall DEVOUR_TEST_TABLE=$1
    export DEVOUR_TEST_NONCE=$2
    rm -f -- "$fence" "$scratch/actions"
    touch "$scratch/stopped" "$scratch/guard"
    namespace=$(stat -Lc %i "$scratch/proc/self/ns/net")
    receipt="$scratch/run/devour-network-ownership/nft-$namespace-${DEVOUR_TEST_NONCE:+live-$DEVOUR_TEST_NONCE-}"
    if [ -z "$DEVOUR_TEST_NONCE" ]; then receipt="${receipt}42-"; fi
    receipt="$receipt$DEVOUR_TEST_TABLE"
    (umask 077; touch "$receipt")
    sh "$scratch/preinst" install "$new_package_version" "$new_package_version"
    test -f "$fence"
    test -e "$scratch/guard" # Maintainer shell never deletes a table.
    rm -f -- "$fence" "$receipt"
    status=0
    sh "$scratch/preinst" install "$new_package_version" "$new_package_version" > "$scratch/output" 2>&1 || status=$?
    case "$status" in 44|45|47) ;; *) echo "unverified guard admitted: $status"; exit 1 ;; esac
    echo "passed: reinstall admits receipt-backed idle $DEVOUR_TEST_TABLE only"
    unset DEVOUR_TEST_TABLE DEVOUR_TEST_NONCE
}
reinstall_with_idle_guard devour_rbwg0 ''
reinstall_with_idle_guard devour_u_hy2 0123456789abcdef0123456789abcdef

export DEVOUR_TEST_SCENARIO=upgrade-isolated DEVOUR_TEST_CLI_STATUS=0
rm -f -- "$fence" "$scratch/stopped" "$scratch/actions"
dpkg --compare-versions "$new_package_version" gt "$old_package_version"
SUDO_UID=1000 SUDO_GID=1000 XDG_CONFIG_HOME="$scratch/desktop-config" \
    sh "$scratch/prerm" upgrade "$new_package_version"
test -f "$scratch/maintenance-isolated" || {
    echo 'package upgrade ran its Stop without an isolated settings home' >&2
    exit 1
}
echo 'passed: upgrade Stop preserves the invoking desktop user settings'

test_case "$old_package_version" 0 success 0 ready 0 ''
mkdir -p "$scratch/var/lib"
sh "$scratch/postinst" configure "$old_package_version"
printf 'reload\ndisconnect\nstop\nreload\nreload\nrestart\nwaiting\nready\n' | cmp - "$scratch/actions"
test ! -e "$fence"
test ! -e "$scratch/stopped"
echo "passed: dpkg orders $new_package_version after $old_package_version and the upgrade restarts a ready agent"

export DEVOUR_TEST_VERSION=$new_package_version DEVOUR_TEST_SCENARIO=removal
export DEVOUR_TEST_CLI_STATUS=0 DEVOUR_TEST_RESULT=success DEVOUR_TEST_STATUS=0
rm -f -- "$fence" "$scratch/stopped" "$scratch/actions"
touch "$scratch/guard"
sh "$scratch/prerm" remove
if [ -e "$scratch/guard" ]; then
    echo 'package removal stranded the connected session guard' >&2
    exit 1
fi
printf 'reload\ndisconnect\nstop\n' | cmp - "$scratch/actions"
test -f "$fence"
echo 'passed: removal releases protection before stopping the agent'
rm -f -- "$fence" "$scratch/stopped" "$scratch/actions"
export DEVOUR_TEST_RESULT=exit-code DEVOUR_TEST_STATUS=7
status=0
sh "$scratch/prerm" remove > "$scratch/output" 2>&1 || status=$?
test "$status" = 51
test ! -e "$fence"
printf 'reload\ndisconnect\nstop\nreload\n' | cmp - "$scratch/actions"
echo 'passed: removal failure clears only its own activation fence'
rm -f -- "$fence" "$scratch/actions" "$scratch/restart-pending" "$scratch/restarted"
touch "$scratch/stopped" "$scratch/guard"
export DEVOUR_TEST_SCENARIO=inactive-removal
export DEVOUR_TEST_CLI_STATUS=0 DEVOUR_TEST_RESULT=success DEVOUR_TEST_STATUS=0
sh "$scratch/prerm" remove
if [ -e "$scratch/guard" ]; then
    echo 'package removal stranded an idle guard from an inactive agent' >&2
    exit 1
fi
printf 'start\nreload\ndisconnect\nstop\n' | cmp - "$scratch/actions"
echo 'passed: inactive guarded removal recovers through the installed agent'
rm -f -- "$fence" "$scratch/actions" "$scratch/restart-pending" "$scratch/restarted"
touch "$scratch/stopped" "$scratch/guard"
export DEVOUR_TEST_CLI_STATUS=1
status=0
sh "$scratch/prerm" remove > "$scratch/output" 2>&1 || status=$?
test "$status" = 51
test ! -e "$fence"
test -e "$scratch/guard"
echo 'passed: inactive guarded removal keeps the payload if cleanup cannot be verified'
echo 'DEB preinst running-agent, cleanup failure and legacy cases passed'
