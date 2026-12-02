#!/usr/bin/env sh

set -eu

export LANG=C.UTF-8
export LC_ALL=C.UTF-8

fail()
{
  echo "RBLA9999 FAIL: $*" >&2
  exit 1
}

[ "${DEVOUR_LINUX_ACCEPTANCE_CONTAINER:-}" = "1" ] ||
  fail "DEVOUR_LINUX_ACCEPTANCE_CONTAINER=1 is required"
[ -f /.dockerenv ] || fail "refusing to install outside a Docker container"
[ "$(id -u)" = "0" ] || fail "runtime verification must run as root"
[ "$#" = "5" ] ||
  fail "usage: verify-linux-privileged-runtime.sh <package.tgz> <probe> <agent-sha256> <hysteria-server-fixture> <openvpn-server-fixture>"

package_path=$1
probe_path=$2
agent_sha256=$3
hysteria_server_fixture=$4
openvpn_server_fixture=$5

[ -f "$package_path" ] || fail "package does not exist: $package_path"
[ -x "$probe_path" ] || fail "probe is not executable: $probe_path"
[ -x "$hysteria_server_fixture" ] ||
  fail "Hysteria server fixture is not executable: $hysteria_server_fixture"
[ -x "$openvpn_server_fixture" ] ||
  fail "OpenVPN server fixture is not executable: $openvpn_server_fixture"
case "$agent_sha256" in
  *[!0-9a-f]*|'') fail "agent SHA-256 must be lowercase hexadecimal" ;;
esac
[ "${#agent_sha256}" = "64" ] || fail "agent SHA-256 must be 64 bytes"
[ -d /run/systemd/system ] || fail "systemd is not PID 1"
[ -c /dev/net/tun ] || fail "/dev/net/tun is unavailable"

distro_label=unknown-linux
if [ -r /etc/os-release ]; then
  distro_label=$(
    sed -n 's/^PRETTY_NAME=//p' /etc/os-release | head -n 1 | tr -d '"'
  )
fi
[ -n "$distro_label" ] || distro_label=unknown-linux
echo "acceptance_distribution=$distro_label"

disconnect_mode=
disconnect_protocol=
acceptance_peer_namespace=
acceptance_app_namespace=
xray_listener_pid=
hysteria_server_pid=
hysteria_echo_pid=
openvpn_fixture_pid=
openvpn_server_pid=
openvpn_echo_pid=
cleanup()
{
  if [ -n "$disconnect_mode" ]; then
    if [ -n "$disconnect_protocol" ]; then
      LD_LIBRARY_PATH=/usr/lib "$probe_path" "$agent_sha256" \
        "$disconnect_mode" "$disconnect_protocol" || true
    else
      LD_LIBRARY_PATH=/usr/lib "$probe_path" "$agent_sha256" \
        "$disconnect_mode" || true
    fi
  fi
  if [ -n "$xray_listener_pid" ]; then
    kill "$xray_listener_pid" 2>/dev/null || true
    wait "$xray_listener_pid" 2>/dev/null || true
  fi
  if [ -n "$hysteria_echo_pid" ]; then
    kill "$hysteria_echo_pid" 2>/dev/null || true
    wait "$hysteria_echo_pid" 2>/dev/null || true
  fi
  if [ -n "$hysteria_server_pid" ]; then
    kill "$hysteria_server_pid" 2>/dev/null || true
    wait "$hysteria_server_pid" 2>/dev/null || true
  fi
  if [ -n "$openvpn_echo_pid" ]; then
    kill "$openvpn_echo_pid" 2>/dev/null || true
    wait "$openvpn_echo_pid" 2>/dev/null || true
  fi
  if [ -n "$openvpn_fixture_pid" ]; then
    kill "$openvpn_fixture_pid" 2>/dev/null || true
    wait "$openvpn_fixture_pid" 2>/dev/null || true
  elif [ -n "$openvpn_server_pid" ]; then
    kill "$openvpn_server_pid" 2>/dev/null || true
    wait "$openvpn_server_pid" 2>/dev/null || true
  fi
  unlink /tmp/devour-hy2-server-fixture.yaml 2>/dev/null || true
  if [ -n "$acceptance_app_namespace" ]; then
    ip netns delete "$acceptance_app_namespace" 2>/dev/null || true
  fi
  if [ -n "$acceptance_peer_namespace" ]; then
    ip netns delete "$acceptance_peer_namespace" 2>/dev/null || true
  fi
}
trap cleanup EXIT INT TERM

# The verifier runs only in its explicitly gated disposable container. CPack
# places one versioned root directory in the TGZ; strip only that directory and
# install the payload under the production /usr prefix.
archive_root=$(tar -tzf "$package_path" | sed -n '1s,/.*,,p')
[ -n "$archive_root" ] || fail "package root is empty"
tar -tzf "$package_path" | grep -Eq "^${archive_root}/bin/Devour$" ||
  fail "package has no desktop executable"
tar -tzf "$package_path" | grep -Eq "^${archive_root}/libexec/devour-vpn-agent$" ||
  fail "package has no privileged agent"
tar -xzf "$package_path" --strip-components=1 -C /usr

installed_agent=/usr/libexec/devour-vpn-agent
[ -x "$installed_agent" ] || fail "installed agent is not executable"
actual_agent_sha256=$(sha256sum "$installed_agent" | awk '{print $1}')
[ "$actual_agent_sha256" = "$agent_sha256" ] ||
  fail "installed agent SHA-256 mismatch"
[ "$(stat -c '%U:%G' "$installed_agent")" = "root:root" ] ||
  fail "installed agent is not root-owned"
missing_libraries=$(ldd "$installed_agent" | sed -n '/not found/p')
[ -z "$missing_libraries" ] ||
  fail "installed agent has unresolved loader dependencies: $missing_libraries"

systemctl daemon-reload
systemctl reload dbus.service
systemctl enable devour-vpn-agent.service
# The disposable acceptance container can be reused between pinned package
# revisions. Replacing an executable does not replace an already-running inode,
# so restart is required before checking the D-Bus peer identity.
if ! systemctl restart devour-vpn-agent.service; then
  systemctl status --no-pager devour-vpn-agent.service >&2 || true
  journalctl --no-pager -u devour-vpn-agent.service >&2 || true
  fail "privileged agent failed during systemctl start"
fi

attempt=0
while ! systemctl is-active --quiet devour-vpn-agent.service; do
  attempt=$((attempt + 1))
  if [ "$attempt" -ge 20 ]; then
    systemctl status --no-pager devour-vpn-agent.service >&2 || true
    journalctl --no-pager -u devour-vpn-agent.service >&2 || true
    fail "privileged agent did not become active"
  fi
  sleep 1
done

running_agent_pid=$(systemctl show -P MainPID devour-vpn-agent.service)
case "$running_agent_pid" in
  *[!0-9]*|'') fail "the privileged agent has no canonical main PID" ;;
esac
running_agent_sha256=$(sha256sum "/proc/$running_agent_pid/exe" | awk '{print $1}')
[ "$running_agent_sha256" = "$agent_sha256" ] ||
  fail "running agent SHA-256 mismatch after package restart"

[ "$(systemctl show -P User devour-vpn-agent.service)" = "root" ] ||
  fail "systemd did not apply User=root"
[ "$(systemctl show -P NoNewPrivileges devour-vpn-agent.service)" = "yes" ] ||
  fail "systemd did not apply NoNewPrivileges"
[ "$(systemctl show -P DevicePolicy devour-vpn-agent.service)" = "closed" ] ||
  fail "systemd did not apply the closed device policy"
for unit in devour-vpn-agent.service devour-network-restore.service; do
  case "$(systemctl show -P CapabilityBoundingSet "$unit")" in
    'cap_dac_read_search cap_net_admin'|'cap_net_admin cap_dac_read_search') ;;
    *) fail "unexpected capability boundary for $unit" ;;
  esac
  [ "$(systemctl show -P AmbientCapabilities "$unit")" = "cap_net_admin" ] ||
    fail "unexpected ambient capability for $unit"
done
[ "$(stat -c '%U:%G:%a' /var/lib/devour-vpn)" = "root:root:700" ] ||
  fail "root state directory ownership or mode is wrong"

busctl --system status app.devour.client.Agent1 >/dev/null
LD_LIBRARY_PATH=/usr/lib "$probe_path" "$agent_sha256" capabilities
LD_LIBRARY_PATH=/usr/lib "$probe_path" "$agent_sha256" wireguard-connect
disconnect_mode=disconnect

[ -d /sys/class/net/rbwg0 ] ||
  fail "the accepted session created no rbwg0 interface"
ip -details link show dev rbwg0 >/dev/null
wg show rbwg0 >/dev/null
ip -4 address show dev rbwg0 | grep -Eq 'inet 10\.66\.0\.2/32 ' ||
  fail "rbwg0 has no exact IPv4 interface address"
[ "$(wg show rbwg0 listen-port)" = "51821" ] ||
  fail "rbwg0 listen port differs from the staged profile"
[ "$(wg show rbwg0 fwmark)" = "0xca6c" ] ||
  fail "rbwg0 firewall mark differs from the staged profile"
wg show rbwg0 endpoints | grep -Fq '198.51.100.9:51820' ||
  fail "rbwg0 endpoint differs from the staged profile"
wg show rbwg0 allowed-ips | grep -Fq '0.0.0.0/0 ::/0' ||
  fail "rbwg0 has no exact dual-stack allowed-IP policy"
[ "$(ip route show table 51820 | grep -c '^')" = "1" ] ||
  fail "rbwg0 IPv4 policy table has an unexpected route count"
ip route show table 51820 |
  grep -Eq '^default dev rbwg0 proto static scope link[[:space:]]*$' ||
  fail "rbwg0 IPv4 policy table is not exact"
[ "$(ip -6 route show table 51820 | grep -c '^')" = "1" ] ||
  fail "rbwg0 IPv6 policy table has an unexpected route count"
ip -6 route show table 51820 |
  grep -Eq '^default dev rbwg0 proto static metric [0-9]+ pref medium$' ||
  fail "rbwg0 IPv6 policy table is not exact"
ip rule show | grep -Eq \
  '^10000:[[:space:]]+from all fwmark 0xca6c lookup main$' ||
  fail "rbwg0 IPv4 endpoint-bypass rule is absent"
ip rule show | grep -Eq \
  '^10001:[[:space:]]+from all lookup 51820$' ||
  fail "rbwg0 IPv4 tunnel rule is absent"
ip -6 rule show | grep -Eq \
  '^10040:[[:space:]]+from all fwmark 0xca6c lookup main$' ||
  fail "rbwg0 IPv6 endpoint-bypass rule is absent"
ip -6 rule show | grep -Eq \
  '^10041:[[:space:]]+from all lookup 51820$' ||
  fail "rbwg0 IPv6 tunnel rule is absent"
nft list table inet devour_rbwg0 | grep -Fq \
  'comment "devour-vpn:v1:rbwg0:51820:198.51.100.9:51820"' ||
  fail "the accepted session installed no owned rbwg0 nftables table"
nft list table inet devour_rbwg0 | grep -Fq \
  'reject comment "devour-vpn:v1:fail-closed"' ||
  fail "the accepted session installed no fail-closed nftables verdict"
resolvectl status rbwg0 | grep -Fq 'DNS Servers: 1.1.1.1' ||
  fail "rbwg0 DNS server differs from the staged profile"
resolvectl status rbwg0 | grep -Fq 'DNS Domain: ~.' ||
  fail "rbwg0 is not the default DNS route"
[ -f /var/lib/devour-vpn/wireguard-runtime-v1 ] ||
  fail "the committed session has no authenticated recovery journal"
LD_LIBRARY_PATH=/usr/lib "$probe_path" "$agent_sha256" status

LD_LIBRARY_PATH=/usr/lib "$probe_path" "$agent_sha256" disconnect
disconnect_mode=
if ip link show dev rbwg0 >/dev/null 2>&1; then
  fail "disconnect left rbwg0 behind"
fi
if nft list ruleset | grep -Fq rbwg0; then
  fail "disconnect left rbwg0 nftables state behind"
fi
if ip rule show | grep -Eq '10000:|10001:|lookup 51820'; then
  fail "disconnect left rbwg0 IPv4 policy routing behind"
fi
if ip -6 rule show | grep -Eq '10040:|10041:|lookup 51820'; then
  fail "disconnect left rbwg0 IPv6 policy routing behind"
fi
[ ! -e /var/lib/devour-vpn/wireguard-runtime-v1 ] ||
  fail "disconnect left the WireGuard recovery journal behind"

# A second boot after cleanup proves that authenticated recovery state is
# clean and that every registered adapter remains available.
systemctl restart devour-vpn-agent.service
systemctl is-active --quiet devour-vpn-agent.service ||
  fail "privileged agent failed after a clean disconnect/restart"
LD_LIBRARY_PATH=/usr/lib "$probe_path" "$agent_sha256" capabilities

echo "RBLA0005 PASS: systemd hardening, root state, /dev/net/tun, WireGuard "
echo "generic netlink, route/address mutation, nftables leak guard, exact "
echo "topology observation, and cleanup accepted on $distro_label"

LD_LIBRARY_PATH=/usr/lib "$probe_path" "$agent_sha256" amneziawg-connect
disconnect_mode=amneziawg-disconnect

[ -d /sys/class/net/rbaw0 ] ||
  fail "the accepted AmneziaWG session created no rbaw0 interface"
ip -details link show dev rbaw0 >/dev/null
[ "$(cat /sys/class/net/rbaw0/mtu)" = "1280" ] ||
  fail "rbaw0 MTU differs from the staged profile"
ip -4 address show dev rbaw0 | grep -Eq 'inet 10\.66\.0\.2/32 ' ||
  fail "rbaw0 has no exact IPv4 interface address"
agent_pid=$(systemctl show -P MainPID devour-vpn-agent.service)
case "$agent_pid" in
  *[!0-9]*|'') fail "the privileged agent has no canonical main PID" ;;
esac
awg_pid=$(pgrep -P "$agent_pid" -f '^devour-vpn-engine -f rbaw0$' || true)
case "$awg_pid" in
  *[!0-9]*|'') fail "the pinned AmneziaWG userspace process is not alive" ;;
esac
[ "$(readlink "/proc/$awg_pid/exe")" = \
    "/usr/libexec/devour/engines/amneziawg/amneziawg-go" ] ||
  fail "the AmneziaWG child executable identity is wrong"
[ -S /var/run/amneziawg/rbaw0.sock ] ||
  fail "the accepted AmneziaWG session created no UAPI socket"
[ "$(stat -c '%U:%G:%a' /var/run/amneziawg/rbaw0.sock)" = "root:root:700" ] ||
  fail "the AmneziaWG UAPI socket ownership or mode is wrong"

uapi_response=$(printf 'get=1\n\n' |
  socat -T5 - UNIX-CONNECT:/var/run/amneziawg/rbaw0.sock) ||
  fail "the AmneziaWG UAPI did not answer an authenticated local query"
uapi_has()
{
  printf '%s\n' "$uapi_response" | grep -Fxq "$1"
}
uapi_has 'listen_port=51821' ||
  fail "rbaw0 UAPI listen port differs from the staged profile"
uapi_has 'fwmark=51802' ||
  fail "rbaw0 UAPI firewall mark differs from the owned runtime identity"
uapi_has 'endpoint=198.51.100.9:51820' ||
  fail "rbaw0 UAPI endpoint differs from the staged profile"
uapi_has 'allowed_ip=0.0.0.0/0' ||
  fail "rbaw0 UAPI has no IPv4 default allowed-IP"
uapi_has 'allowed_ip=::/0' ||
  fail "rbaw0 UAPI has no IPv6 default allowed-IP"
for expected_obfuscation in \
    jc=5 jmin=40 jmax=1000 s1=128 s2=128 s3=16 s4=8 \
    h1=4136342092 h2=1554590791 h3=384387082 h4=3318813352
do
  uapi_has "$expected_obfuscation" ||
    fail "rbaw0 UAPI lost exact AmneziaWG field $expected_obfuscation"
done
uapi_has 'errno=0' || fail "rbaw0 UAPI returned a non-zero error"
unset uapi_response

[ "$(ip route show table 51802 | grep -c '^')" = "1" ] ||
  fail "rbaw0 IPv4 policy table has an unexpected route count"
ip route show table 51802 |
  grep -Eq '^default dev rbaw0 proto static scope link[[:space:]]*$' ||
  fail "rbaw0 IPv4 policy table is not exact"
[ "$(ip -6 route show table 51802 | grep -c '^')" = "1" ] ||
  fail "rbaw0 IPv6 policy table has an unexpected route count"
ip -6 route show table 51802 |
  grep -Eq '^default dev rbaw0 proto static metric [0-9]+ pref medium$' ||
  fail "rbaw0 IPv6 policy table is not exact"
ip rule show | grep -Eq \
  '^20200:[[:space:]]+from all fwmark 0xca5a lookup main$' ||
  fail "rbaw0 IPv4 endpoint-bypass rule is absent"
ip rule show | grep -Eq \
  '^20201:[[:space:]]+from all lookup 51802$' ||
  fail "rbaw0 IPv4 tunnel rule is absent"
ip -6 rule show | grep -Eq \
  '^20240:[[:space:]]+from all fwmark 0xca5a lookup main$' ||
  fail "rbaw0 IPv6 endpoint-bypass rule is absent"
ip -6 rule show | grep -Eq \
  '^20241:[[:space:]]+from all lookup 51802$' ||
  fail "rbaw0 IPv6 tunnel rule is absent"
nft list table inet devour_rbaw0 | grep -Fq \
  'comment "devour-vpn:v1:rbaw0:51802:198.51.100.9:51820"' ||
  fail "the accepted session installed no owned rbaw0 nftables table"
nft list table inet devour_rbaw0 | grep -Fq \
  'reject comment "devour-vpn:v1:fail-closed"' ||
  fail "the accepted AmneziaWG session is not fail-closed"
resolvectl status rbaw0 | grep -Fq 'DNS Servers: 1.1.1.1' ||
  fail "rbaw0 DNS server differs from the staged profile"
resolvectl status rbaw0 | grep -Fq 'DNS Domain: ~.' ||
  fail "rbaw0 is not the default DNS route"
[ -f /var/lib/devour-vpn/amneziawg-runtime-v1 ] ||
  fail "the committed AmneziaWG session has no authenticated recovery journal"
LD_LIBRARY_PATH=/usr/lib "$probe_path" "$agent_sha256" amneziawg-status

LD_LIBRARY_PATH=/usr/lib "$probe_path" "$agent_sha256" amneziawg-disconnect
disconnect_mode=
if ip link show dev rbaw0 >/dev/null 2>&1; then
  fail "disconnect left rbaw0 behind"
fi
if pgrep -P "$agent_pid" -f '^devour-vpn-engine -f rbaw0$' >/dev/null; then
  fail "disconnect left the AmneziaWG userspace process behind"
fi
[ ! -e /var/run/amneziawg/rbaw0.sock ] ||
  fail "disconnect left the AmneziaWG UAPI socket behind"
if nft list ruleset | grep -Fq rbaw0; then
  fail "disconnect left rbaw0 nftables state behind"
fi
if ip rule show | grep -Eq '20200:|20201:|lookup 51802'; then
  fail "disconnect left rbaw0 IPv4 policy routing behind"
fi
if ip -6 rule show | grep -Eq '20240:|20241:|lookup 51802'; then
  fail "disconnect left rbaw0 IPv6 policy routing behind"
fi
[ ! -e /var/lib/devour-vpn/amneziawg-runtime-v1 ] ||
  fail "disconnect left the AmneziaWG recovery journal behind"

systemctl restart devour-vpn-agent.service
systemctl is-active --quiet devour-vpn-agent.service ||
  fail "privileged agent failed after AmneziaWG cleanup/restart"
LD_LIBRARY_PATH=/usr/lib "$probe_path" "$agent_sha256" capabilities

echo "RBLA0009 PASS: pinned AmneziaWG userspace engine, root-only UAPI, exact "
echo "v2 obfuscation, route/address/DNS/nftables lifecycle, health, cleanup, "
echo "and clean restart accepted on $distro_label"

# Build an isolated non-production TCP peer on a veth underlay. Xray's real TUN
# receives an application packet, resolves its physical route to rbxl0, and
# emits a Reality TLS ClientHello to the peer. No external VPN service or
# deployable credential is used by this acceptance fixture.
acceptance_peer_namespace=devour-xray-peer
if ip netns list | grep -Eq '^devour-xray-peer([[:space:]]|$)'; then
  fail "the isolated Xray acceptance namespace already exists"
fi
ip netns add "$acceptance_peer_namespace"
ip link add rbxl0 type veth peer name rbxl1
ip link set rbxl1 netns "$acceptance_peer_namespace"
ip address add 192.0.2.1/30 dev rbxl0
ip link set rbxl0 up
ip netns exec "$acceptance_peer_namespace" \
  ip address add 192.0.2.2/30 dev rbxl1
ip netns exec "$acceptance_peer_namespace" ip link set lo up
ip netns exec "$acceptance_peer_namespace" ip link set rbxl1 up
ip route get 192.0.2.2 | grep -Eq \
  '^192\.0\.2\.2 dev rbxl0 src 192\.0\.2\.1 ' ||
  fail "the isolated Xray peer has no exact physical underlay route"

xray_clienthello=/run/devour-xray-clienthello.bin
: > "$xray_clienthello"
ip netns exec "$acceptance_peer_namespace" \
  socat -u TCP-LISTEN:41823,bind=192.0.2.2,reuseaddr \
    OPEN:"$xray_clienthello",creat,trunc >/dev/null 2>&1 &
xray_listener_pid=$!
attempt=0
while ! ip netns exec "$acceptance_peer_namespace" ss -ltn |
    grep -Fq '192.0.2.2:41823'; do
  attempt=$((attempt + 1))
  if [ "$attempt" -ge 20 ] || ! kill -0 "$xray_listener_pid" 2>/dev/null; then
    fail "the isolated Xray TLS listener did not become ready"
  fi
  sleep 1
done

LD_LIBRARY_PATH=/usr/lib "$probe_path" "$agent_sha256" \
  xray-connect 192.0.2.2
disconnect_mode=xray-disconnect

[ -d /sys/class/net/rbxr0 ] ||
  fail "the accepted Xray session created no rbxr0 TUN interface"
[ "$(cat /sys/class/net/rbxr0/mtu)" = "1500" ] ||
  fail "rbxr0 MTU differs from the staged profile"
ip -4 address show dev rbxr0 | grep -Eq \
  'inet 100\.100\.100\.105/30 ' ||
  fail "rbxr0 has no exact IPv4 interface address"
ip -6 address show dev rbxr0 | grep -Eq \
  'inet6 2001::ffff:ffff:ffff:fff5/126 ' ||
  fail "rbxr0 has no exact IPv6 interface address"

agent_pid=$(systemctl show -P MainPID devour-vpn-agent.service)
xray_pid=$(pgrep -P "$agent_pid" -f \
  '^devour-vpn-engine run -config=/proc/self/fd/3 -format=json$' || true)
case "$xray_pid" in
  *[!0-9]*|'') fail "the pinned Xray userspace process is not alive" ;;
esac
[ "$(readlink "/proc/$xray_pid/exe")" = \
    "/usr/libexec/devour/engines/xray/xray" ] ||
  fail "the Xray child executable identity is wrong"
case "$(readlink "/proc/$xray_pid/fd/3")" in
  '/memfd:devour-engine-config (deleted)') ;;
  *) fail "the Xray configuration is not held in the sealed anonymous fd" ;;
esac

[ "$(ip route show table 51801 | grep -c '^')" = "1" ] ||
  fail "rbxr0 IPv4 policy table has an unexpected route count"
ip route show table 51801 |
  grep -Eq '^default dev rbxr0 proto static scope link[[:space:]]*$' ||
  fail "rbxr0 IPv4 policy table is not exact"
[ "$(ip -6 route show table 51801 | grep -c '^')" = "1" ] ||
  fail "rbxr0 IPv6 policy table has an unexpected route count"
ip -6 route show table 51801 |
  grep -Eq '^default dev rbxr0 proto static metric [0-9]+ pref medium$' ||
  fail "rbxr0 IPv6 policy table is not exact"
ip rule show | grep -Eq \
  '^20000:[[:space:]]+from all fwmark 0x525801 lookup main$' ||
  fail "rbxr0 IPv4 endpoint-bypass rule is absent"
ip rule show | grep -Eq \
  '^20001:[[:space:]]+from all lookup 51801$' ||
  fail "rbxr0 IPv4 tunnel rule is absent"
ip -6 rule show | grep -Eq \
  '^20040:[[:space:]]+from all fwmark 0x525801 lookup main$' ||
  fail "rbxr0 IPv6 endpoint-bypass rule is absent"
ip -6 rule show | grep -Eq \
  '^20041:[[:space:]]+from all lookup 51801$' ||
  fail "rbxr0 IPv6 tunnel rule is absent"
nft list table inet devour_u_xray | grep -Fq \
  'comment "devour-vpn:u1:xray:rbxr0:tcp:192.0.2.2:41823"' ||
  fail "the accepted session installed no owned Xray nftables table"
nft list table inet devour_u_xray | grep -Fq \
  'reject comment "devour-vpn:u1:fail-closed"' ||
  fail "the accepted Xray session is not fail-closed"
resolvectl status rbxr0 | grep -Fq \
  'DNS Servers: 1.1.1.1 2606:4700:4700::1111' ||
  fail "rbxr0 DNS servers differ from the production composition"
resolvectl status rbxr0 | grep -Fq 'DNS Domain: ~.' ||
  fail "rbxr0 is not the default DNS route"
[ -f /var/lib/devour-vpn/userspace-runtime-v2-xray ] ||
  fail "the committed Xray session has no authenticated recovery journal"

# A TCP payload addressed through the TUN forces the real Xray engine to open
# the protected physical endpoint. The isolated peer records only the public
# TLS handshake bytes, never the encrypted profile or its identity material.
printf 'GET / HTTP/1.0\r\nHost: acceptance.invalid\r\n\r\n' |
  timeout 5 socat -T5 - TCP:203.0.113.10:80 >/dev/null 2>&1 || true
attempt=0
while [ "$(wc -c < "$xray_clienthello")" -lt 256 ]; do
  attempt=$((attempt + 1))
  if [ "$attempt" -ge 20 ]; then
    fail "the Xray peer received no bounded Reality TLS ClientHello"
  fi
  sleep 1
done
[ "$(od -An -tx1 -N2 "$xray_clienthello" | tr -d ' ')" = "1603" ] ||
  fail "the Xray peer did not receive a TLS handshake record"
[ "$(cat /sys/class/net/rbxr0/statistics/tx_packets)" -gt 0 ] ||
  fail "no application packet traversed the Xray TUN"
LD_LIBRARY_PATH=/usr/lib "$probe_path" "$agent_sha256" xray-status

LD_LIBRARY_PATH=/usr/lib "$probe_path" "$agent_sha256" xray-disconnect
disconnect_mode=
kill "$xray_listener_pid" 2>/dev/null || true
wait "$xray_listener_pid" 2>/dev/null || true
xray_listener_pid=
if ip link show dev rbxr0 >/dev/null 2>&1; then
  fail "disconnect left rbxr0 behind"
fi
if pgrep -P "$agent_pid" -f \
    '^devour-vpn-engine run -config=/proc/self/fd/3 -format=json$' >/dev/null; then
  fail "disconnect left the Xray userspace process behind"
fi
if nft list ruleset | grep -Fq devour_u_xray; then
  fail "disconnect left Xray nftables state behind"
fi
if ip rule show | grep -Eq '20000:|20001:|lookup 51801'; then
  fail "disconnect left Xray IPv4 policy routing behind"
fi
if ip -6 rule show | grep -Eq '20040:|20041:|lookup 51801'; then
  fail "disconnect left Xray IPv6 policy routing behind"
fi
[ ! -e /var/lib/devour-vpn/userspace-runtime-v2-xray ] ||
  fail "disconnect left the Xray recovery journal behind"

ip netns delete "$acceptance_peer_namespace"
acceptance_peer_namespace=
systemctl restart devour-vpn-agent.service
systemctl is-active --quiet devour-vpn-agent.service ||
  fail "privileged agent failed after Xray cleanup/restart"
LD_LIBRARY_PATH=/usr/lib "$probe_path" "$agent_sha256" capabilities

echo "RBLA0013 PASS: pinned Xray/Reality engine, sealed fd-only config, TUN, "
echo "physical endpoint route, exact address/DNS/routes/nftables lifecycle, "
echo "TLS ClientHello underlay, packet counters, health, cleanup, and restart "
echo "accepted on $distro_label"

# Hysteria2 readiness is accepted only after a real QUIC/TLS and userpass
# authentication exchange. The fixture generates its one-use certificate and
# private key inside sealed anonymous descriptors; only the public certificate
# fingerprint is returned to this verifier. A second namespace hosts a TCP echo
# target, proving bidirectional application bytes through the authenticated TUN.
acceptance_peer_namespace=devour-hy2-peer
acceptance_app_namespace=devour-hy2-app
if ip netns list | grep -Eq '^devour-hy2-(peer|app)([[:space:]]|$)'; then
  fail "an isolated Hysteria2 acceptance namespace already exists"
fi
[ ! -e /tmp/devour-hy2-server-fixture.yaml ] ||
  fail "the Hysteria2 fixture YAML alias already exists"
ip netns add "$acceptance_peer_namespace"
ip netns add "$acceptance_app_namespace"
ip link add rbhy0 type veth peer name rbhy1
ip link set rbhy1 netns "$acceptance_peer_namespace"
ip address add 192.0.2.1/30 dev rbhy0
ip link set rbhy0 up
ip netns exec "$acceptance_peer_namespace" \
  ip address add 192.0.2.2/30 dev rbhy1
ip netns exec "$acceptance_peer_namespace" ip link set lo up
ip netns exec "$acceptance_peer_namespace" ip link set rbhy1 up
ip link add hyout0 type veth peer name hyapp0
ip link set hyout0 netns "$acceptance_peer_namespace"
ip link set hyapp0 netns "$acceptance_app_namespace"
ip netns exec "$acceptance_peer_namespace" \
  ip address add 198.51.100.1/30 dev hyout0
ip netns exec "$acceptance_peer_namespace" ip link set hyout0 up
ip netns exec "$acceptance_app_namespace" \
  ip address add 198.51.100.2/30 dev hyapp0
ip netns exec "$acceptance_app_namespace" ip link set lo up
ip netns exec "$acceptance_app_namespace" ip link set hyapp0 up
ip route get 192.0.2.2 | grep -Eq \
  '^192\.0\.2\.2 dev rbhy0 src 192\.0\.2\.1 ' ||
  fail "the isolated Hysteria2 peer has no exact physical underlay route"

hysteria_echo_log=/run/devour-hy2-echo.log
: > "$hysteria_echo_log"
ip netns exec "$acceptance_app_namespace" \
  socat TCP-LISTEN:18082,bind=198.51.100.2,reuseaddr,fork \
    EXEC:/bin/cat >"$hysteria_echo_log" 2>&1 &
hysteria_echo_pid=$!
hysteria_server_log=/run/devour-hy2-server.log
: > "$hysteria_server_log"
ip netns exec "$acceptance_peer_namespace" \
  "$hysteria_server_fixture" \
    /usr/libexec/devour/engines/hysteria2/hysteria \
    >"$hysteria_server_log" 2>&1 &
hysteria_server_pid=$!

attempt=0
while ! grep -Fq '"msg":"server up and running"' \
    "$hysteria_server_log"; do
  attempt=$((attempt + 1))
  if [ "$attempt" -ge 20 ] ||
      ! kill -0 "$hysteria_server_pid" 2>/dev/null; then
    cat "$hysteria_server_log" >&2 || true
    fail "the isolated Hysteria2 server did not become ready"
  fi
  sleep 1
done
ip netns exec "$acceptance_peer_namespace" ss -lunp | grep -Fq \
  '192.0.2.2:41824' ||
  fail "the isolated Hysteria2 server has no exact UDP listener"
hysteria_certificate_sha256=$(sed -n \
  's/^RBHY0001 READY certificate_sha256=//p' \
  "$hysteria_server_log")
case "$hysteria_certificate_sha256" in
  *[!0-9a-f]*|'') fail "the Hysteria2 fixture returned no public certificate pin" ;;
esac
[ "${#hysteria_certificate_sha256}" = "64" ] ||
  fail "the Hysteria2 fixture certificate pin has the wrong length"
[ "$(readlink "/proc/$hysteria_server_pid/exe")" = \
    "/usr/libexec/devour/engines/hysteria2/hysteria" ] ||
  fail "the isolated Hysteria2 server executable identity is wrong"
for fixture_descriptor in 3 4 5; do
  case "$(readlink "/proc/$hysteria_server_pid/fd/$fixture_descriptor")" in
    '/memfd:devour-hy2-server-'*' (deleted)') ;;
    *) fail "the Hysteria2 server fixture lost anonymous fd $fixture_descriptor" ;;
  esac
done

hysteria_protocol_count=0
for hysteria_protocol in \
    hysteria2 hy2_adaptive hy2_adaptive_lan hy2_xray hy2_xray_lan
do
  disconnect_protocol=$hysteria_protocol
  LD_LIBRARY_PATH=/usr/lib "$probe_path" "$agent_sha256" \
    hysteria2-connect 192.0.2.2 "$hysteria_certificate_sha256" \
    "$hysteria_protocol"
  disconnect_mode=hysteria2-disconnect

  [ -d /sys/class/net/DevourHy2 ] ||
    fail "$hysteria_protocol created no DevourHy2 TUN interface"
  [ "$(cat /sys/class/net/DevourHy2/mtu)" = "1500" ] ||
    fail "$hysteria_protocol TUN MTU differs from the staged profile"
  ip -4 address show dev DevourHy2 | grep -Eq \
    'inet 100\.100\.100\.101/30 ' ||
    fail "$hysteria_protocol has no exact IPv4 TUN address"
  ip -6 address show dev DevourHy2 | grep -Eq \
    'inet6 2001::ffff:ffff:ffff:fff1/126 ' ||
    fail "$hysteria_protocol has no exact IPv6 TUN address"
  ip route get 192.0.2.2 | grep -Eq \
    '^192\.0\.2\.2 dev rbhy0 src 192\.0\.2\.1 ' ||
    fail "$hysteria_protocol did not preserve the physical endpoint route"
  ip route get 198.51.100.2 | grep -Eq \
    '^198\.51\.100\.2 dev DevourHy2 table [0-9]+ src 100\.100\.100\.101 ' ||
    fail "$hysteria_protocol did not route application traffic into the TUN"

  agent_pid=$(systemctl show -P MainPID devour-vpn-agent.service)
  hysteria_pid=$(pgrep -P "$agent_pid" -f \
    '^devour-vpn-engine client --config /tmp/devour-engine-.*/configuration.yaml --log-level info --log-format json --disable-update-check$' || true)
  case "$hysteria_pid" in
    *[!0-9]*|'') fail "the pinned Hysteria2 client process is not alive" ;;
  esac
  [ "$(readlink "/proc/$hysteria_pid/exe")" = \
      "/usr/libexec/devour/engines/hysteria2/hysteria" ] ||
    fail "the Hysteria2 client executable identity is wrong"
  case "$(readlink "/proc/$hysteria_pid/fd/3")" in
    '/memfd:devour-engine-config (deleted)') ;;
    *) fail "the Hysteria2 client configuration is not a sealed anonymous fd" ;;
  esac
  hysteria_alias=$(tr '\000' '\n' < "/proc/$hysteria_pid/cmdline" |
    sed -n '/\/configuration\.yaml$/p')
  case "$hysteria_alias" in
    /tmp/devour-engine-??????/configuration.yaml) ;;
    *) fail "the Hysteria2 client has no bounded private YAML alias" ;;
  esac
  [ "$(readlink "/proc/$hysteria_pid/root$hysteria_alias")" = \
      "/proc/self/fd/3" ] ||
    fail "the Hysteria2 YAML alias does not target the sealed descriptor"
  hysteria_alias_directory=${hysteria_alias%/configuration.yaml}
  [ "$(stat -c '%U:%G:%a' \
      "/proc/$hysteria_pid/root$hysteria_alias_directory")" = \
      "root:root:700" ] ||
    fail "the Hysteria2 YAML alias directory is not root-private"

  nft list table inet devour_u_hy2 | grep -Fq \
    'comment "devour-vpn:u1:hy2:DevourHy2:udp:192.0.2.2:41824"' ||
    fail "$hysteria_protocol installed no exact owned nftables table"
  nft list table inet devour_u_hy2 | grep -Fq \
    'reject comment "devour-vpn:u1:fail-closed"' ||
    fail "$hysteria_protocol is not fail-closed"
  [ -f /var/lib/devour-vpn/userspace-runtime-v2-hy2 ] ||
    fail "$hysteria_protocol has no authenticated recovery journal"

  hysteria_echo_payload="RBHY_APP_ECHO:$hysteria_protocol"
  # Keep the local write side open briefly after submitting the line. The
  # Hysteria system-stack TUN otherwise observes an immediate FIN and may
  # close the remote stream before the echo bytes return to socat.
  hysteria_echo_response=
  hysteria_echo_attempt=0
  while [ "$hysteria_echo_response" != "$hysteria_echo_payload" ]; do
    hysteria_echo_attempt=$((hysteria_echo_attempt + 1))
    hysteria_echo_response=$(
      { printf '%s\n' "$hysteria_echo_payload"; sleep 1; } |
        timeout 10 socat -T10 - TCP:198.51.100.2:18082 || true)
    if [ "$hysteria_echo_attempt" -ge 3 ]; then
      break
    fi
    [ "$hysteria_echo_response" = "$hysteria_echo_payload" ] || sleep 1
  done
  [ "$hysteria_echo_response" = "$hysteria_echo_payload" ] ||
    fail "$hysteria_protocol failed bidirectional tunneled TCP echo"
  [ "$(cat /sys/class/net/DevourHy2/statistics/tx_packets)" -gt 0 ] &&
    [ "$(cat /sys/class/net/DevourHy2/statistics/rx_packets)" -gt 0 ] ||
    fail "$hysteria_protocol has no bidirectional TUN packet counters"
  LD_LIBRARY_PATH=/usr/lib "$probe_path" "$agent_sha256" hysteria2-status

  LD_LIBRARY_PATH=/usr/lib "$probe_path" "$agent_sha256" \
    hysteria2-disconnect "$hysteria_protocol"
  disconnect_mode=
  disconnect_protocol=
  if ip link show dev DevourHy2 >/dev/null 2>&1; then
    fail "$hysteria_protocol disconnect left the TUN interface behind"
  fi
  if nft list ruleset | grep -Fq devour_u_hy2; then
    fail "$hysteria_protocol disconnect left nftables state behind"
  fi
  if ip -4 rule show | grep -Eq '(^|[[:space:]])(9000|9001|9002|9010):' ||
     ip -6 rule show | grep -Eq '(^|[[:space:]])(9000|9001|9010):'; then
    fail "$hysteria_protocol disconnect left policy-routing state behind"
  fi
  [ ! -e /var/lib/devour-vpn/userspace-runtime-v2-hy2 ] ||
    fail "$hysteria_protocol disconnect left the recovery journal behind"
  if find "/proc/$agent_pid/root/tmp" -maxdepth 1 -type d \
      -name 'devour-engine-*' -print -quit | grep -q .; then
    fail "$hysteria_protocol disconnect left a private YAML alias behind"
  fi
  hysteria_protocol_count=$((hysteria_protocol_count + 1))
done

[ "$hysteria_protocol_count" = "5" ] ||
  fail "the Hysteria2 public protocol matrix was incomplete"
[ "$(grep -Fc '"msg":"client connected"' "$hysteria_server_log")" = \
    "5" ] ||
  fail "the Hysteria2 server did not authenticate all five protocol codes"

kill "$hysteria_echo_pid" 2>/dev/null || true
wait "$hysteria_echo_pid" 2>/dev/null || true
hysteria_echo_pid=
kill "$hysteria_server_pid" 2>/dev/null || true
wait "$hysteria_server_pid" 2>/dev/null || true
hysteria_server_pid=
unlink /tmp/devour-hy2-server-fixture.yaml
ip netns delete "$acceptance_app_namespace"
acceptance_app_namespace=
ip netns delete "$acceptance_peer_namespace"
acceptance_peer_namespace=
systemctl restart devour-vpn-agent.service
systemctl is-active --quiet devour-vpn-agent.service ||
  fail "privileged agent failed after Hysteria2 cleanup/restart"
LD_LIBRARY_PATH=/usr/lib "$probe_path" "$agent_sha256" capabilities

echo "RBLA0017 PASS: pinned Hysteria2 client/server, anonymous sealed "
echo "configuration and one-use TLS identity, all five public protocol codes, "
echo "authenticated QUIC/TLS, TUN routes, fail-closed nftables, bidirectional "
echo "application echo, health, exact cleanup, and restart accepted on "
echo "$distro_label"

# OpenVPN is accepted against a distinct mutual-TLS server in disposable
# namespaces. The fixture retains the client PKI only in one root-readable,
# sealed anonymous descriptor; the probe reads that descriptor directly and
# encrypts the canonical typed CBOR before it crosses the system bus.
acceptance_peer_namespace=devour-ovpn-peer
acceptance_app_namespace=devour-ovpn-app
if ip netns list | grep -Eq '^devour-ovpn-(peer|app)([[:space:]]|$)'; then
  fail "an isolated OpenVPN acceptance namespace already exists"
fi
ip netns add "$acceptance_peer_namespace"
ip netns add "$acceptance_app_namespace"
ip link add rbovl0 type veth peer name rbovl1
ip link set rbovl1 netns "$acceptance_peer_namespace"
ip address add 192.0.2.1/30 dev rbovl0
ip link set rbovl0 up
ip netns exec "$acceptance_peer_namespace" \
  ip address add 192.0.2.2/30 dev rbovl1
ip netns exec "$acceptance_peer_namespace" ip link set lo up
ip netns exec "$acceptance_peer_namespace" ip link set rbovl1 up
ip link add ovout0 type veth peer name ovapp0
ip link set ovout0 netns "$acceptance_peer_namespace"
ip link set ovapp0 netns "$acceptance_app_namespace"
ip netns exec "$acceptance_peer_namespace" \
  ip address add 198.51.100.1/30 dev ovout0
ip netns exec "$acceptance_peer_namespace" ip link set ovout0 up
ip netns exec "$acceptance_app_namespace" \
  ip address add 198.51.100.2/30 dev ovapp0
ip netns exec "$acceptance_app_namespace" ip link set lo up
ip netns exec "$acceptance_app_namespace" ip link set ovapp0 up
ip netns exec "$acceptance_peer_namespace" \
  sysctl -qw net.ipv4.ip_forward=1
ip netns exec "$acceptance_app_namespace" \
  ip route add 10.67.0.0/24 via 198.51.100.1 dev ovapp0
ip route get 192.0.2.2 | grep -Eq \
  '^192\.0\.2\.2 dev rbovl0 src 192\.0\.2\.1 ' ||
  fail "the isolated OpenVPN peer has no exact physical underlay route"

openvpn_echo_log=/run/devour-openvpn-echo.log
: > "$openvpn_echo_log"
ip netns exec "$acceptance_app_namespace" \
  socat TCP-LISTEN:18083,bind=198.51.100.2,reuseaddr,fork \
    EXEC:/bin/cat >"$openvpn_echo_log" 2>&1 &
openvpn_echo_pid=$!
openvpn_server_log=/run/devour-openvpn-server.log
: > "$openvpn_server_log"
ip netns exec "$acceptance_peer_namespace" \
  "$openvpn_server_fixture" \
    /usr/libexec/devour/engines/openvpn/openvpn \
    >"$openvpn_server_log" 2>&1 &
openvpn_fixture_pid=$!

attempt=0
while ! grep -Fq 'RBOV0001 READY client_bundle=' \
    "$openvpn_server_log"; do
  attempt=$((attempt + 1))
  if [ "$attempt" -ge 20 ] ||
      ! kill -0 "$openvpn_fixture_pid" 2>/dev/null; then
    cat "$openvpn_server_log" >&2 || true
    fail "the isolated OpenVPN fixture did not expose sealed PKI"
  fi
  sleep 1
done
openvpn_client_bundle=$(sed -n \
  's/^RBOV0001 READY client_bundle=\([^ ]*\) .*/\1/p' \
  "$openvpn_server_log")
openvpn_server_pid=$(sed -n \
  's/^RBOV0001 READY .* server_pid=\([0-9][0-9]*\) .*/\1/p' \
  "$openvpn_server_log")
case "$openvpn_client_bundle" in
  /proc/[1-9][0-9]*/fd/7) ;;
  *) fail "the OpenVPN fixture returned no canonical sealed client bundle" ;;
esac
case "$openvpn_server_pid" in
  *[!0-9]*|'') fail "the OpenVPN fixture returned no server PID" ;;
esac
attempt=0
while ! ip netns exec "$acceptance_peer_namespace" ss -lunp |
    grep -Fq '192.0.2.2:41825'; do
  attempt=$((attempt + 1))
  if [ "$attempt" -ge 20 ] ||
      ! kill -0 "$openvpn_server_pid" 2>/dev/null; then
    cat "$openvpn_server_log" >&2 || true
    fail "the isolated OpenVPN server did not become ready"
  fi
  sleep 1
done
[ "$(readlink "/proc/$openvpn_server_pid/exe")" = \
    "/usr/libexec/devour/engines/openvpn/openvpn" ] ||
  fail "the isolated OpenVPN server executable identity is wrong"
for fixture_descriptor in 3 4 5 6; do
  case "$(readlink "/proc/$openvpn_server_pid/fd/$fixture_descriptor")" in
    '/memfd:devour-openvpn-server-'*' (deleted)') ;;
    *) fail "the OpenVPN server fixture lost anonymous fd $fixture_descriptor" ;;
  esac
done
case "$(readlink "/proc/$openvpn_fixture_pid/fd/7")" in
  '/memfd:devour-openvpn-client-bundle (deleted)') ;;
  *) fail "the OpenVPN client bundle is not an anonymous descriptor" ;;
esac
[ "$(stat -Lc '%U:%G:%a:%h' "$openvpn_client_bundle")" = \
    "root:root:600:0" ] ||
  fail "the OpenVPN client bundle ownership, mode, or link count is wrong"

LD_LIBRARY_PATH=/usr/lib "$probe_path" "$agent_sha256" \
  openvpn-connect 192.0.2.2 "$openvpn_client_bundle" primary
disconnect_mode=openvpn-disconnect

[ -d /sys/class/net/rbov0 ] ||
  fail "the accepted OpenVPN session created no rbov0 TUN interface"
[ "$(cat /sys/class/net/rbov0/mtu)" = "1500" ] ||
  fail "rbov0 MTU differs from the staged profile"
ip -4 address show dev rbov0 | grep -Eq 'inet 10\.67\.0\.2/24 ' ||
  fail "rbov0 has no exact server-negotiated IPv4 address"
ip route get 192.0.2.2 mark 51803 | grep -Eq \
  '^192\.0\.2\.2 dev rbovl0 src 192\.0\.2\.1 mark 0xca5b ' ||
  fail "OpenVPN marked socket did not preserve the physical endpoint route"
ip route get 198.51.100.2 | grep -Eq \
  '^198\.51\.100\.2 dev rbov0 table 51803 src 10\.67\.0\.2 ' ||
  fail "OpenVPN did not route application traffic into rbov0"

agent_pid=$(systemctl show -P MainPID devour-vpn-agent.service)
openvpn_client_pid=$(pgrep -P "$agent_pid" -f \
  '^devour-vpn-engine --config /proc/self/fd/3$' || true)
case "$openvpn_client_pid" in
  *[!0-9]*|'') fail "the pinned OpenVPN client process is not alive" ;;
esac
[ "$(readlink "/proc/$openvpn_client_pid/exe")" = \
    "/usr/libexec/devour/engines/openvpn/openvpn" ] ||
  fail "the OpenVPN client executable identity is wrong"
case "$(readlink "/proc/$openvpn_client_pid/fd/3")" in
  '/memfd:devour-engine-config (deleted)') ;;
  *) fail "the OpenVPN client configuration is not a sealed anonymous fd" ;;
esac

[ "$(ip route show table 51803 | grep -c '^')" = "1" ] ||
  fail "rbov0 IPv4 policy table has an unexpected route count"
ip route show table 51803 |
  grep -Eq '^default dev rbov0 proto static scope link[[:space:]]*$' ||
  fail "rbov0 IPv4 policy table is not exact"
ip rule show | grep -Eq \
  '^20100:[[:space:]]+from all fwmark 0xca5b lookup main$' ||
  fail "rbov0 IPv4 endpoint-bypass rule is absent"
ip rule show | grep -Eq \
  '^20101:[[:space:]]+from all lookup 51803$' ||
  fail "rbov0 IPv4 tunnel rule is absent"
nft list table inet devour_u_openvpn | grep -Fq \
  'comment "devour-vpn:u1:openvpn:rbov0:udp:192.0.2.2:41825"' ||
  fail "the accepted session installed no exact OpenVPN nftables table"
nft list table inet devour_u_openvpn | grep -Fq \
  'reject comment "devour-vpn:u1:fail-closed"' ||
  fail "the accepted OpenVPN session is not fail-closed"
resolvectl status rbov0 | grep -Fq 'DNS Servers: 1.1.1.1' ||
  fail "rbov0 DNS server differs from the production composition"
resolvectl status rbov0 | grep -Fq 'DNS Domain: ~.' ||
  fail "rbov0 is not the default DNS route"
[ -f /var/lib/devour-vpn/userspace-runtime-v2-openvpn ] ||
  fail "the committed OpenVPN session has no authenticated recovery journal"

openvpn_echo_payload=RBOV_APP_ECHO:primary
openvpn_echo_response=
openvpn_echo_attempt=0
while [ "$openvpn_echo_response" != "$openvpn_echo_payload" ]; do
  openvpn_echo_attempt=$((openvpn_echo_attempt + 1))
  openvpn_echo_response=$(
    { printf '%s\n' "$openvpn_echo_payload"; sleep 1; } |
      timeout 10 socat -T10 - TCP:198.51.100.2:18083 || true)
  if [ "$openvpn_echo_attempt" -ge 3 ]; then
    break
  fi
  [ "$openvpn_echo_response" = "$openvpn_echo_payload" ] || sleep 1
done
[ "$openvpn_echo_response" = "$openvpn_echo_payload" ] ||
  fail "OpenVPN failed bidirectional tunneled TCP echo"
[ "$(cat /sys/class/net/rbov0/statistics/tx_packets)" -gt 0 ] &&
  [ "$(cat /sys/class/net/rbov0/statistics/rx_packets)" -gt 0 ] ||
  fail "OpenVPN has no bidirectional TUN packet counters"
grep -Fq "devour-openvpn-client" "$openvpn_server_log" ||
  fail "the OpenVPN server did not authenticate the exact client identity"
LD_LIBRARY_PATH=/usr/lib "$probe_path" "$agent_sha256" openvpn-status

LD_LIBRARY_PATH=/usr/lib "$probe_path" "$agent_sha256" openvpn-disconnect
disconnect_mode=
if ip link show dev rbov0 >/dev/null 2>&1; then
  fail "OpenVPN disconnect left rbov0 behind"
fi
if pgrep -P "$agent_pid" -f \
    '^devour-vpn-engine --config /proc/self/fd/3$' >/dev/null; then
  fail "OpenVPN disconnect left the client process behind"
fi
if nft list ruleset | grep -Fq devour_u_openvpn; then
  fail "OpenVPN disconnect left nftables state behind"
fi
if ip rule show | grep -Eq '20100:|20101:|lookup 51803'; then
  fail "OpenVPN disconnect left IPv4 policy routing behind"
fi
[ ! -e /var/lib/devour-vpn/userspace-runtime-v2-openvpn ] ||
  fail "OpenVPN disconnect left the recovery journal behind"

echo "RBLA0020 PASS: OpenVPN graceful disconnect reclaimed its process, "
echo "TUN, routes, DNS, fail-closed nftables table, and sealed journal"

# A second authenticated connection is deliberately interrupted by killing
# the privileged agent main process. systemd kills the service cgroup, and the
# new agent must use the sealed journal to remove every host-network residue.
LD_LIBRARY_PATH=/usr/lib "$probe_path" "$agent_sha256" \
  openvpn-connect 192.0.2.2 "$openvpn_client_bundle" recovery
disconnect_mode=openvpn-disconnect
[ -d /sys/class/net/rbov0 ] ||
  fail "the OpenVPN recovery cycle created no rbov0"
[ -f /var/lib/devour-vpn/userspace-runtime-v2-openvpn ] ||
  fail "the OpenVPN recovery cycle created no sealed journal"
systemctl kill --kill-who=main --signal=SIGKILL devour-vpn-agent.service
attempt=0
while ! systemctl is-active --quiet devour-vpn-agent.service; do
  attempt=$((attempt + 1))
  if [ "$attempt" -ge 30 ]; then
    systemctl status --no-pager devour-vpn-agent.service >&2 || true
    journalctl --no-pager -u devour-vpn-agent.service >&2 || true
    fail "the privileged agent did not restart after OpenVPN crash"
  fi
  sleep 1
done
attempt=0
while [ -e /var/lib/devour-vpn/userspace-runtime-v2-openvpn ] ||
      ip link show dev rbov0 >/dev/null 2>&1 ||
      nft list ruleset | grep -Fq devour_u_openvpn ||
      ip rule show | grep -Eq '20100:|20101:|lookup 51803'; do
  attempt=$((attempt + 1))
  if [ "$attempt" -ge 20 ]; then
    fail "OpenVPN crash recovery left owned host-network residue"
  fi
  sleep 1
done
disconnect_mode=
LD_LIBRARY_PATH=/usr/lib "$probe_path" "$agent_sha256" capabilities

kill "$openvpn_echo_pid" 2>/dev/null || true
wait "$openvpn_echo_pid" 2>/dev/null || true
openvpn_echo_pid=
kill "$openvpn_fixture_pid" 2>/dev/null || true
wait "$openvpn_fixture_pid" 2>/dev/null || true
openvpn_fixture_pid=
openvpn_server_pid=
ip netns delete "$acceptance_app_namespace"
acceptance_app_namespace=
ip netns delete "$acceptance_peer_namespace"
acceptance_peer_namespace=

echo "RBLA0021 PASS: pinned OpenVPN client/server, sealed configuration and "
echo "one-use mutual-TLS PKI, negotiated TUN address, exact routes/DNS/"
echo "nftables, bidirectional application echo, health, graceful cleanup, "
echo "crash recovery, and clean restart accepted on $distro_label"
trap - EXIT INT TERM
