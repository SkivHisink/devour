# ADR 0008: Windows WireGuard backend boundary

Status: accepted for the strict configuration/parser, injectable WireGuardNT
adapter-lifecycle boundary, durable network/session journals, restart
reconciliation, connect/disconnect/status/health IPC and explicit opt-in service
composition; installer and real-network acceptance remain pending  
Date: 2026-07-28

## Context

Devour requires an unelevated GUI and one privileged manager service that owns
credential decryption, durable transaction state, failover orchestration and
network cleanup. The service must not accept arbitrary executable paths,
arguments or plaintext WireGuard INI through IPC.

Official WireGuard guidance exposes two Windows integration levels:

- `embeddable-dll-service` is the recommended high-level tunnel service and
  accepts a configuration-file path;
- WireGuardNT is the lower-level `wireguard.dll` API that accepts an in-memory
  typed configuration but leaves address, route, DNS and firewall management to
  the embedding application.

Calling `WireGuardTunnelService` inside the existing `DevourVpnAgent` service
does not match the documented lifecycle: the DLL is intended to be the body of
a separately installed `WireGuardTunnel$...` service and consumes a plaintext
file path. Creating per-candidate SCM services and temporary INI files would
also expand the current install, ACL, crash-cleanup and secret-at-rest surface.

## Decision

1. Windows uses WireGuardNT as a low-level backend inside the
   `DevourVpnAgent` process.
2. The credential plaintext is the strict fixed-array CBOR object specified by
   `contracts/wireguard-configuration-v1.md`, not a WireGuard INI file.
3. The backend may load only an installer-selected official `wireguard.dll`
   from an absolute administrator-protected path. It must use
   `LoadLibraryExW`/`GetProcAddress`, verify the pinned package identity before
   use, and expose no DLL path over IPC. Hash-before-load is not sufficient by
   itself: the installer must prove protected ownership/ACLs for every relevant
   path component and eliminate the hash-to-load replacement window. The
   capability stays disabled until that packaging gate is verified.
4. A successful config parse is not an advertised capability. Capability
   enablement additionally requires:
   - official DLL packaging and license evidence;
   - adapter create/configure/up/down observation;
   - interface address, MTU, endpoint-exemption, IPv4/IPv6 route and DNS
     transaction;
   - kill switch before default-route mutation;
   - idempotent restart recovery and cleanup;
   - LocalSystem/SCM/installer and real packet/leak acceptance.
5. The official DLL and installed WireGuard services are not invoked during
   parser/unit acceptance.
6. Network-policy `prepare`/`commit` operations are fail-closed and restart
   retryable. `rollback`/`release` are idempotent and safe after any partial
   predecessor because adapter cleanup invokes them conservatively.
7. The transaction ordering is specified in
   `contracts/windows-wireguard-network-policy-v1.md`. The current coordinator
   accepts only a public network plan. Its concrete IP Helper/DNS boundary
   injects the native API and leak guard in tests. The persistent WFP policy is
   specified in `contracts/windows-wfp-leak-guard-v1.md`; it fixes stable object
   identities, an ALE IPv4/IPv6 filter matrix, atomic replacement/removal,
   ownership tags and exact observation. Both system-forwarding boundaries are
   compiled but neither is instantiated by the service or exercised against
   the live OS.
8. Profile staging and network connection are separate transactions.
   `contracts/windows-wireguard-session-v1.md` binds an explicit
   profile/device/manifest/candidate selection to an applied durable stage
   record, reopens only that candidate envelope and invokes the adapter only
   after startup network recovery. Staging never implicitly connects.
9. The public network transaction is durably checkpointed according to
   `contracts/windows-wireguard-network-journal-v1.md`. Forward cleanup intent
   is stored before every OS mutation. Recovered state blocks new activation
   until route/DNS rollback, exact adapter open/LUID verification/down/close,
   address/MTU release, final guard removal and journal clear succeed.
10. Connect/disconnect command intent, outcome, current state and response
    acknowledgement use the separate journal in
    `contracts/windows-wireguard-session-journal-v1.md`. The named-pipe server
    emits a final acknowledgement receipt only after the durable transition.
11. The service contains an explicit `EnableWireGuard=1` composition. It
    requires installer-provided pinned DLL path/hash, fixed adapter name/type
    and GUID plus two independent probe endpoint records, constructs WFP/IP
    Helper/DNS/network policy/adapter/session/probe objects and completes
    session recovery before serving. The default missing gate constructs none
    of those objects and advertises no protocols.
12. Agent-native observation and the `Online` gate follow
    `docs/ADR/0010-agent-native-health-and-online-gate.md`.
    `WireGuardGetConfiguration` evidence is cleansed and exact-bound over IPC.
    Tunnel DNS/HTTPS egress follows
    `docs/ADR/0011-tunnel-bound-dns-https-health-probe.md`; deterministic
    acceptance is implemented while live endpoint/leak acceptance is pending.

## Consequences

- No plaintext config file is required for the selected backend.
- Devour accepts the larger implementation burden that the high-level
  embeddable service would otherwise cover.
- The configuration parser and its tests can be cross-platform; only the
  backend and Windows network transaction are platform-specific.
- The local backend boundary pins the official x64 structure sizes/offsets at
  compile time, packs private material only in cleansing memory, and tests
  lifecycle ordering through fake API/policy objects. This is not evidence that
  an official DLL was loaded or that Windows networking was mutated correctly.
- The network transaction reserves its cleanup ledger before the first OS
  mutation, retains the guard across rollback, and removes it only after
  adapter close plus complete cleanup. Its bounded public state and conservative
  cleanup intent are persisted before native mutations; failed cleanup
  checkpoints retain earlier evidence for idempotent retry.
- A valid recovered generation blocks all new activation. The adapter recovery
  path opens only the fixed-name WireGuardNT adapter, verifies the exact LUID,
  drives it down and closes it before final network release; an absent adapter
  is treated as already closed. Open/LUID/down/cleanup failures retain the
  persistent guard and journal. Fake-native and current-identity storage tests
  do not prove service-start integration, LocalSystem ACLs, real adapter
  ownership, power-loss durability or absence of leaks.
- The concrete Windows IP Helper/DNS boundary snapshots both IPv4/IPv6 MTU and
  ordinary/profile DNS, maps typed addresses and routes to IP Helper rows,
  observes the expected state, and conservatively restores DNS after a partial
  multi-family write. Fake-native tests prove mapping and ordering only; they do
  not prove real Windows ownership, conflict, DNS, LocalSystem or leak behavior.
- The WFP boundary creates a persistent provider owned by
  `DevourVpnAgent`, a persistent sublayer and nine family-specific filters. It
  keeps tunnel, exact endpoint, loopback and bounded DHCP permits soft, places
  them above terminating IPv4/IPv6 blocks, and replaces or removes the owned
  generation in one transaction. It rejects non-canonical plans and
  mismatched ownership/LUID state. Fake-native tests prove normalization and
  adapter behavior only; they do not prove effective ACLs, BFE/reboot
  persistence, ALE reauthorization on a live host, interoperability with other
  WFP providers or absence of packet/DNS leaks.
- The stage-profile, session-operation and network journals remain separate
  transaction boundaries because staging, command delivery and OS mutation are
  different facts. Exact references and startup ordering connect them without
  claiming a cross-file atomic transaction.
- The compiled service capability remains empty by default. The explicit
  enabled branch advertises `wg_adaptive` only after configuration validation,
  official-DLL load and successful recovery, and exposes read-only native
  health. DNS/egress remain false. No installer currently authorizes that
  branch and it has not passed live-network acceptance.
- This ADR does not authorize distribution of WireGuard binaries. Exact
  version, archive digest, bundled license and updater policy require a separate
  release decision.
