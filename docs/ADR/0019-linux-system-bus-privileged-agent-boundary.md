# ADR 0019: Linux system-bus privileged-agent boundary

- Status: Accepted for repository implementation and native build/package
  evidence; live system-bus/polkit/root/kernel/distribution acceptance gated
- Date: 2026-08-10

## Context

The Linux desktop lifecycle already stores typed state through encrypted Secret
Service sessions and ownership/mode-checked XDG runtime locks. That is not a VPN
runtime: an unprivileged Qt GUI must not configure WireGuard, routes, DNS, or a
leak guard directly, and passing a decrypted profile to a command-line helper
would weaken the existing local-agent boundary.

WireGuard's official embedding guidance identifies the single-file
`embeddable-wg-library`, `wgctrl-go`, and NetworkManager/systemd/connman D-Bus
APIs as Linux integration surfaces. Devour additionally needs privileged
decryption immediately before activation, durable recovery, native health, and
fail-closed leak protection. A dedicated system mechanism is therefore the
bounded place to own those responsibilities; NetworkManager or raw netlink can
be selected behind that mechanism without giving the GUI network privileges or
plaintext keys.

The D-Bus bus daemon can resolve a well-known name to a unique connection and
report that connection's Unix UID and PID. polkit is designed for privileged
mechanisms to authorize untrusted subjects over the system bus. Qt exposes the
required system-bus, owner, UID, PID, timeout, and non-interactive-authorization
APIs.

## Decision

1. Linux uses one root-owned system-bus mechanism named
   `app.devour.client.Agent1`, object `/app/devour/client/Agent1`, interface
   `app.devour.client.Agent1`. The GUI never uses the session bus for privileged
   tunnel operations.
2. The client resolves the well-known name to its unique owner and requires
   UID 0 and a nonzero PID. Read-only systemd `GetUnitByPID`, `Unit.Id`,
   `Service.MainPID`, and `Service.ExecStart` must bind that PID to exactly
   `devour-vpn-agent.service`, its main process, and the compiled absolute agent
   install path. The client hashes that installed file through descriptors:
   every parent must be a root-owned directory without group/world write
   permissions, and the file must be regular, root:root, nonempty, and not
   group/world writable. No path component may be a symlink; no normalization
   or portable/manual-agent fallback is allowed. Metadata is checked again
   after hashing, and the bus owner/UID/PID must remain unchanged. The digest
   must equal the nonzero build-pinned SHA-256. This avoids the ptrace-read
   restriction on `/proc/<root-pid>/exe` for an ordinary desktop user.
   Calls target the unique owner. The complete identity is re-resolved after
   the response and after its acknowledgement receipt; replacement fails
   closed. Only an actually absent bus owner means `ServiceUnavailable`;
   unverifiable systemd, filesystem, digest or ownership evidence is an
   explicit `ServerIdentityRejected` with a fixed diagnostic reason code.
3. `Exchange(ay) -> ay` and `Acknowledge(ay) -> ay` carry only bounded
   `LocalAgentWire` v5. The existing request ID, deadline, idempotency key,
   response validation, and two-phase acknowledgement remain mandatory. No new
   JSON, shell, file-path, environment-variable, `wg-quick`, or plaintext
   WireGuard configuration boundary is allowed.
4. The stage request contains encrypted candidate envelopes. The daemon owns
   its encryption identity and decrypts the selected candidate only
   immediately before its in-process netlink/backend adapter consumes it.
5. System-bus policy permits message delivery but only UID 0 may own the
   well-known name. The privileged daemon must treat the D-Bus unique sender as
   untrusted and check the matching `app.devour.client.agent.*` polkit action for
   every mutation. It must never authorize a caller-supplied PID or UID.
6. The synchronous/background repository client never requests interactive
   authorization. A future explicit UI authorization flow may allow interaction
   only for a direct user action; automatic refresh/failover paths must return
   authentication-required rather than opening a prompt or blocking the GUI
   event loop reentrantly.
7. Repository gates record the client, root identity pin, two-phase wire, and
   D-Bus/polkit contract as present. The runnable service validates the unique
   sender, bounded frame, and 30-second maximum deadline, caps pending callers at
   64, hashes requests for exact replay, rejects conflicting in-flight requests,
   requires non-interactive sender authorization before handling and again
   before committing a mutation, and invokes recovery on expiry/destruction.
   Its Qt object obtains the sender from `QDBusContext::message()` and exposes
   only the two byte-array methods. The concrete Qt polkit transport binds
   authorization to the D-Bus sender, the root daemon composes the sealed
   journal and native backend, and the package installs systemd, D-Bus, and
   polkit artifacts. Privileged-daemon, WireGuard/netlink, nftables leak-guard,
   and overall Linux acceptance gates remain false until live root/system-bus,
   kernel mutation, packet/leak, recovery, and supported-distribution evidence
   exists.
   `makeLocalAgentVpnAgentFactory()` stays empty.

## Consequences

- The GUI-side IPC trust boundary and native Linux implementation are explicit
  and independently testable without treating build/package evidence as live
  privileged tunnel acceptance.
- A replaceable well-known name cannot silently redirect an in-flight request:
  the call is addressed to the accepted unique owner and identity is checked
  around both phases.
- ADR 0020 fixes encrypted-journal, activation-order, cleanup, observation, and
  native-health semantics. Concrete sender-bound polkit, root identity/durable
  storage, route/Generic Netlink, systemd-resolved, libnftables, daemon entry
  point, and package artifacts now exist. Installed-root, upgrade/rollback,
  packet/leak, and supported-distribution acceptance remain open.
- Production remains `NO-GO`; native compilation and package smoke are not live
  system-bus, `/proc`, polkit, kernel-mutation, packet, or leak evidence.

## Repository verification

- `linux-system-bus-agent-client` has 6/6 host cases for accepted root identity
  and acknowledgement, bounded encrypted stage, unavailable bus and rejected
  identity before mutation, owner replacement, mismatched response/missing
  receipt, and configuration validation.
- The Qt system-bus transport compiles warning-clean against Qt 6.11 and uses
  `serviceOwner`, `serviceUid`, `servicePid`, `/proc/<pid>/exe`, blocking calls
  without GUI-event reentrancy, bounded frames, and disabled interactive
  authorization.
- `linux-privileged-agent-service` has 7/7 host cases for two-phase capability
  handling, sender authorization before handle and commit, authentication-
  required mapping, invalid sender/frame/deadline rejection, stable replay and
  conflict rejection, revoked-commit recovery, and bounded callers plus
  acknowledgement identity. The Qt service object, sender-bound polkit
  transport, runnable daemon, sealed stores, backend, and native adapters all
  compile in the Linux graph.
- Native Debian trixie compatibility verification built and packaged the full
  client/daemon graph; `qmllint` passed and CTest passed 48/48. The extracted
  package passed `--help` and a five-second offscreen QML startup smoke. This
  unpinned Qt 6.8.2 environment is compatibility evidence, not the pinned
  Qt 6.11 acceptance configuration.
- The production static contract locks the true repository source gates, all
  four false Linux acceptance gates, source/build/test/install wiring,
  root-only D-Bus ownership, two byte-array methods, non-interactive polkit
  defaults, and the still-empty Linux VPN factory.
- No installed daemon was registered or executed on a real system bus, and no
  root journal, polkit decision, kernel mutation, packet path, or leak test was
  exercised.

## Authoritative references

- WireGuard Linux embedding surfaces:
  https://www.wireguard.com/embedding/
- Qt `QDBusConnection` system-bus API:
  https://doc.qt.io/qt-6/qdbusconnection.html
- Qt bus owner, UID, and PID queries:
  https://doc.qt.io/qt-6/qdbusconnectioninterface.html
- Qt D-Bus call modes and GUI reentrancy warning:
  https://doc.qt.io/qt-6/qdbus.html
- D-Bus `GetNameOwner`, `GetConnectionUnixUser`, and process-ID contract:
  https://dbus.freedesktop.org/doc/dbus-specification.html
- polkit privileged-mechanism model and system-bus authorization:
  https://polkit.pages.freedesktop.org/polkit/polkit.8.html
- polkit authorization API and interaction constraints:
  https://polkit.pages.freedesktop.org/polkit/PolkitAuthority.html
