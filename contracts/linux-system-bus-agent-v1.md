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
  version 5. It does not introduce JSON, command-line arguments, environment
  variables, file paths, or plaintext WireGuard configuration.
- `Acknowledge(ay) -> ay` preserves the existing two-phase response commit.
  Request-ID mismatch, malformed response, missing receipt, timeout, owner
  replacement, bus loss, or identity failure returns unavailable and must not
  publish a connection.
- The stage command carries already encrypted candidate envelopes. Selected
  private keys are decrypted only inside the privileged backend immediately
  before the in-process Generic Netlink adapter consumes them.
- The service shell validates the unique sender and deadline before calling an
  authorizer or backend, caps pending callers at 64, hashes each request for
  exact replay, rejects a conflicting in-flight request, reauthorizes an applied
  mutation before acknowledgement, and invokes the backend recovery hook when
  an applied response expires or the service object is destroyed.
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
- The daemon must bind authorization to the D-Bus unique sender name, never a
  caller-supplied PID, UID, or profile field.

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
