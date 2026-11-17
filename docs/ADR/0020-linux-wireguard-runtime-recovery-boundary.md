# ADR 0020: Linux WireGuard runtime, journal, and recovery boundary

- Status: Accepted for repository implementation, native build/package, and
  Ubuntu 22.04 x86_64 `RBLA0001`–`RBLA0021`; broader distribution/device and
  public-provider acceptance gated
- Date: 2026-08-10

## Context

ADR 0019 places the unprivileged Qt client behind a root-owned system-bus
mechanism and preserves the two-phase `LocalAgentWire` commit. The mechanism
still needs a crash-safe data-plane boundary. Running `wg`, `wg-quick`, `ip`,
`resolvectl`, or `nft` with a plaintext configuration would create new command,
environment, path, logging, and process-inspection secret surfaces. Applying a
default route before leak protection, or deleting the guard before cleanup,
would also create observable traffic-leak windows.

WireGuard's Linux UAPI defines `WG_CMD_SET_DEVICE` and `WG_CMD_GET_DEVICE` on
the `wireguard` Generic Netlink family. The nftables project documents atomic
transactions and its in-process library API. Those are the native boundaries;
the repository must not invent a text protocol between the daemon and them.

## Decision

1. `LinuxWireGuardRuntime` owns the portable fail-closed sequence:
   durable prepared intent, atomic nftables guard, WireGuard link creation,
   secret-bearing Generic Netlink apply, address/MTU/route/DNS apply, exact
   observation, and durable verified/committed phases.
2. Cleanup always attempts network removal, key/configuration clearing,
   interface removal, and nftables removal in that order. The guard is removed
   last. The journal is cleared only after every cleanup operation succeeds.
   A failed cleanup remains a recovery obligation and blocks new mutation.
3. `LinuxWireGuardNetworkPlan` contains only non-secret topology: owned
   interface name, mark/table, listen port, MTU, peer public key, endpoint,
   addresses, DNS servers, and routes. Private and preshared keys cross only
   `ILinuxWireGuardNetlinkApi::applyConfiguration` and are never copied into a
   plan, observation, health result, or runtime journal.
4. Owned interfaces are canonical `rbwg<digits>` names, limited to Linux's
   15-byte interface name. A nonzero firewall mark and a dedicated routing table
   of at least 256 are mandatory. Foreign interface names and main/local/default
   routing tables are rejected.
5. `RBLJ0001` protects future stage/session/runtime records with AES-256-GCM, a
   fresh 96-bit nonce, a 128-bit tag, strict 64 KiB plaintext bound, and an
   external canonical binding authenticated as AAD. The binding is not stored
   in the record. Authentication failure returns no plaintext and wipes the
   temporary output.
6. The daemon owns a root-only 256-bit journal identity and stores sealed records
   through descriptor-relative, owner/mode/link-checked,
   fsync-plus-atomic-rename storage. Source and unit evidence alone is not
   installed-root storage acceptance.
7. `ILinuxWireGuardNetlinkApi` must use `RTM_NEWLINK` plus the official
   `WG_GENL_NAME` UAPI in process. GET_DEVICE observation must discard and never
   return the private key or preshared key. `ILinuxNftablesLeakGuardApi` must
   install the endpoint exemption and output guard as one atomic transaction.
   `ILinuxNetworkConfigurationApi` must use native APIs without subprocesses and
   remove only state owned by the exact journaled plan.
8. Native health requires exact interface name, mark, listen port, peer public
   key, endpoint, allowed networks, routes/resolver state, and nftables guard,
   plus a nonfuture handshake no older than the configured maximum (at most five
   minutes). A stale handshake is unhealthy; topology, guard, or future-clock
   mismatch is a hard failure.
9. Repository source gates for the journal, daemon, authorizer, identity and
   durable stores, backend, and native adapters are true.
   `DEVOUR_LINUX_PRIVILEGED_AGENT_ACCEPTED`,
   `DEVOUR_LINUX_WIREGUARD_NETLINK_ACCEPTED`,
   `DEVOUR_LINUX_NFTABLES_LEAK_GUARD_ACCEPTED`, and
   `DEVOUR_LINUX_TUNNEL_BACKEND_INTEGRATED` are true only because the pinned
   package completed the concrete native system-service, kernel mutation,
   resolver, fail-closed ruleset observation, cleanup, and clean-restart proof
   recorded below. These flags do not assert a remote handshake or production
   traffic acceptance.

## Consequences

- Crash and acknowledgement semantics are executable on the host without
  pretending that Windows fakes are Linux kernel evidence.
- The data-plane contract has no command-line or text-secret escape hatch.
- The concrete adapters use raw route/Generic Netlink, Qt D-Bus for
  `systemd-resolved`, and libnftables in process; the command-line/text-secret
  escape hatch remains forbidden.
- Production remains `NO-GO`: the packaged daemon and all five protocol
  families have
  run as root under a real system bus/PolicyKit authority with `CAP_NET_ADMIN`,
  a WireGuard-capable kernel, `systemd-resolved`, and nftables on Ubuntu 22.04,
  including isolated authenticated Hysteria2/OpenVPN servers and bidirectional
  application echo, but public-provider and remote DNS/leak traffic,
  crash-at-every-phase, upgrade/rollback/uninstall, Ubuntu 24.04, and arm64
  matrices remain open.

## Repository verification

- `linux-encrypted-journal` passes 5/5 host cases: authenticated round trip with
  no plaintext substring, fresh nonce, exact key/binding, tamper/truncation
  rejection, and strict key/binding/plaintext bounds.
- `linux-wireguard-runtime` passes 7/7 host cases: bounded secret-free plan,
  prepare/commit/disconnect ordering, activation rollback, cleanup recovery,
  recovered-journal gate, exact/fresh native-health evaluation, and journal
  failure before publication.
- Native Debian trixie compatibility verification built the complete Qt/client/
  daemon graph with GCC 14.2, Qt 6.8.2, OpenSSL 3.5.6, and libnftables 1.1.3;
  `qmllint` passed and CTest passed 48/48. This unpinned compatibility setup is
  not the pinned Qt 6.11/vcpkg acceptance configuration.
- CPack produced a 16,105,669-byte TGZ with SHA-256
  `95D337F39410974FCEA832EC26BC26705CBDB545A9FEED301FE9BD10B9B427F3`.
  Payload audit found the daemon/systemd/D-Bus/polkit artifacts, package-local
  Qt/QML/QPA runtime, and no test or alternate-style QML modules. Both extracted
  `Devour --help` and a five-second offscreen QML startup smoke passed.
- The production static contract locks the true source and live-acceptance
  gates, source/build/test wiring, absence of subprocess/plaintext paths, and
  the strict all-protocol Linux VPN factory. The production GUI and acceptance
  probe use a bounded 90-second D-Bus request timeout against a 120-second
  privileged-service deadline horizon, which covers the 60-second OpenVPN
  authenticated-start budget while retaining two-phase acknowledgement.
- On 2026-08-12 the pinned Ubuntu 22.04 package completed `RBLA0001` through
  `RBLA0021`: root-owned agent SHA pin, system D-Bus two-phase calls and all
  nine protocol codes; encrypted WireGuard stage/connect; real Generic Netlink
  device/configuration readback; exact IPv4/IPv6 routes and rules;
  `systemd-resolved` DNS; owned fail-closed nftables policy; disconnect with no
  interface/rule/table/journal residue; and a clean service restart. The same
  run accepted an encrypted AmneziaWG v2 profile through the shared recovery
  boundary, verified the exact pinned direct-child engine, root-only userspace
  UAPI and exact v2 obfuscation readback, and exercised the common authenticated
  kernel endpoint-route lookup. The same recovery boundary accepted the exact
  pinned Xray 26.3.27 child with sealed-fd-only configuration, `rbxr0`, exact
  dual-stack host topology, TUN packet submission, and a 1,791-byte TLS
  ClientHello captured by an isolated veth/namespace peer, followed by exact
  cleanup and restart. Finally, an ephemeral Hysteria2 fixture kept YAML and
  its one-use TLS identity in sealed anonymous descriptors. All five public
  Hysteria2 codes passed pinned TLS/userpass authentication, QUIC, exact TUN
  and sing-tun policy-rule observation, fail-closed nftables, bidirectional TCP
  echo, health, cleanup, and restart. A retained sealed journal also proved
  exact native Netlink recovery of a partial Hysteria policy-rule lifecycle.
  `RBLA0018`–`RBLA0021` used an isolated ephemeral mutual-TLS OpenVPN server
  whose configuration and one-use CA/server/client private material lived only
  in sealed anonymous descriptors. The exact packaged client negotiated
  `10.67.0.2/24`, preserved the marked physical endpoint route, installed table
  51803, resolved DNS and fail-closed nftables state, moved bidirectional TCP
  echo traffic through `rbov0`, passed status/health, cleaned up exactly, and
  recovered after an agent-main `SIGKILL`. The acceptance verifier restarts a
  reused service after package extraction and hashes `/proc/<MainPID>/exe`
  before RBLA0001, so a stale deleted executable inode cannot satisfy the pin.
  The canonical agent SHA-256 is
  `3ad25e68489dfa17fb9901132fb8c39dcfd6cb3a752f919b4c3576f981553da4`;
  the 92,371,235-byte TGZ SHA-256 is
  `15528e0b9203abed315d2c91fe6399c6777ebd67b9d9840042af263fe029dc47`.
  Build/package evidence is 103,628 bytes / SHA-256
  `2512d3887c02e2bbebc1979ab4a4041133d37d3de3392416525aecff92cef185`;
  RBLA evidence is 12,218 bytes / SHA-256
  `b8fa4218563b638971f271e22c55380ac5317ed378a00e71d1f812f7c6a89929`.
  The test endpoints were TEST-NET fixtures, so no public provider,
  production account, remote-internet DNS/leak matrix, or public-network
  performance was accepted.

## Authoritative references

- WireGuard Linux Generic Netlink UAPI:
  https://git.zx2c4.com/wireguard-linux/tree/include/uapi/linux/wireguard.h
- WireGuard tools' in-process Linux netlink implementation:
  https://git.zx2c4.com/wireguard-tools/tree/src/ipc-linux.h
- Linux kernel Netlink handbook:
  https://docs.kernel.org/userspace-api/netlink/index.html
- libnftables API:
  https://git.netfilter.org/nftables/tree/doc/libnftables.adoc
- nftables atomic replacement model:
  https://wiki.netfilter.org/wiki-nftables/index.php/Atomic_rule_replacement
