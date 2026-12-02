# Linux system-bus privileged-agent contract v1

Status: repository client, policy, privileged service, encrypted journal,
sender-bound polkit authorizer, runnable daemon, durable root stores, native WireGuard/route netlink,
resolved-DNS, and libnftables implementations are
present and compile on native Linux. Live privileged/kernel acceptance and the
application-factory integration gate remain false, so production is `NO-GO`.

## Endpoint and ownership

- The GUI may use only the system bus endpoint
  `app.devour.client.Agent1` at `/app/devour/client/Agent1`, interface
  `app.devour.client.Agent1`.
- Only UID 0 may own the well-known name. The client resolves it to a unique
  owner, obtains the Unix UID and PID from the bus daemon, hashes the running
  `/proc/<pid>/exe`, and requires the build-pinned SHA-256.
- Calls target the resolved unique owner rather than the replaceable
  well-known name. The complete owner/UID/PID/digest tuple is re-resolved after
  the response and again after its acknowledgement receipt. Any change fails
  closed.

## Wire protocol

- `Exchange(ay) -> ay` carries the existing bounded `LocalAgentWire` protocol
  version 6. It does not introduce JSON, command-line arguments, environment
  variables, file paths, or plaintext WireGuard configuration.
- `Acknowledge(ay) -> ay` preserves the existing two-phase response commit.
  Request-ID mismatch, malformed response, missing receipt, timeout, owner
  replacement, bus loss, or identity failure returns unavailable and must not
  publish a connection. Public capability discovery and ordinary refusals
  are stateless and require only a pinned, request-ID-bound `Exchange` reply.
  Owner-release requests still require their refreshed ACK-time snapshot.
- The stage command carries already encrypted candidate envelopes. Selected
  private keys are decrypted only inside the privileged backend immediately
  before the in-process Generic Netlink adapter consumes them.
- The service shell verifies the unique sender's UID with the system bus
  before decoding a normal request. It checks the deadline before policy or
  backend calls, caps pending operations at 64 total, four per UID and one per
  sender, and hashes stateful requests for exact replay. The bus daemon's
  `NameOwnerChanged` signal marks a departed sender. The request worker drops
  the sender's pending response and abandons its uncommitted backend work.
  A successful exchange still requires reauthorization before commit.
- Durable records use the bounded `RBLJ0001` AES-256-GCM envelope with a fresh
  nonce and external journal/installation binding. The daemon composes a
  root-owned encryption-identity store and descriptor-relative durable record
  stores; live installed ownership, rotation, crash, and recovery acceptance is
  still required.
- The runtime shell journals intent before mutation, installs the atomic leak
  guard before link/device/network activation, observes exact topology before
  commit, and removes the guard last. Private and preshared keys exist only at
  the in-process Generic Netlink apply boundary and never enter the
  runtime plan, observation, health result, or journal.

## Authorization

- The D-Bus policy permits delivery but does not grant operation authority.
  The privileged mechanism must treat the unique sender as untrusted and check
  the matching `app.devour.client.agent.*` polkit action on every mutation.
- The repository client never requests interactive authorization from its
  synchronous/background exchange. Any explicit UI authorization flow
  must be separate and may enable interaction only for a direct user action.
- The independent `NetworkRestore1.RestoreNetwork` fallback authorizes its
  bus sender for `app.devour.client.agent.restore-network` when logind confirms
  that the sender owns the active local seat. Other sessions must complete a
  fresh `app.devour.client.agent.restore-network-interactive` administrator
  challenge. The helper rejects a session UID mismatch, an unconditional or
  retained grant for the interactive action, and a sender that disappears
  while authorization is pending. The JS and PKLA administrator rules grant
  stage, connect, ordinary disconnect and cross-owner tunnel management. An explicit restore call sets
  `AllowInteractiveAuthorization` and the terminal client registers the
  system `pkttyagent` for the duration of that call when a terminal is present.
- A successful forced restore returns a clean receipt or reports the remaining
  objects. The bounded 64 KiB receipt includes the number of names that did not
  fit and renders control bytes in names as `%HH`.
- The daemon must bind authorization to the D-Bus unique sender name, never a
  caller-supplied PID, UID, or profile field.
- Ordinary disconnect, protection release and journal access use the admitted
  sender. Another sender must have `app.devour.client.agent.manage-other-owner`
  authorization, which defaults to denial on every seat. A fresh connection
  with the same bus-verified UID can adopt the owner after the original sender
  leaves. Guard ownership persists between Disconnect and ReleaseProtection.
- The active journal logs only socket traffic with the admitted owner's UID.
  The capture rules match that UID and the processor independently discards
  foreign or unknown UIDs, including DNS hints. Administrators read the same
  scoped journal. Xray dispatcher logs have no UID. Xray instead uses the
  same socket-owned observations and labels a packet delivered to its TUN
  as tunnel ingress, with no claim about the engine's ultimate decision.

## Native retirement boundaries

- Restore binds its Stop to the admitted systemd invocation and main PID and
  rereads the unit, cgroup, and bus ownership immediately before submitting
  the stop job. It rejects replacements seen by the reread. Systemd's StopUnit
  addresses a unit name, so a replacement between that reread and acceptance
  by PID 1 remains possible. The stopped-cgroup check also verifies bus
  ownership before native retirement proceeds.
- Link deletion can affect addresses and routes through kernel dependency
  cleanup. The last identity, address and route inventory check is required
  even after owned routing and DNS have been retired. A writer that attaches a
  new dependency between that check and link deletion still needs an
  installed-system race test.

## Acceptance boundary

The implementation, native compile, unit-test, and package-smoke evidence does
not authorize enabling the Linux VPN factory. The TGZ contains the root daemon,
systemd unit, D-Bus policy/service, polkit actions, Qt runtime, QML modules, and
QPA plugins, but it has not been installed and exercised under a real system
bus, polkit authority, Secret Service session, `systemd-resolved`, WireGuard
kernel family, nftables ruleset, or independent packet/leak observer. Root-file
ownership, upgrade/rollback/uninstall, crash recovery, handshake health, and the
supported-distribution matrix also remain gated. Until those gates pass,
`makeLocalAgentVpnAgentFactory()` remains empty, all four Linux acceptance flags
remain false, and production is `NO-GO`.
