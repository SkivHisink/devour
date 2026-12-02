# ADR 0005: Windows privileged agent and authenticated local IPC

Status: accepted for IPC protocol v5, local agent-owned X25519 identity,
authenticated envelope-open, durable session commands and configured GUI
bridge; production SCM/installer/live-network acceptance and legacy-device
migration remain pending  
Date: 2026-07-28

Current implementation status (0.5.26): the wire protocol is v6. See
[Local Agent CBOR Protocol v6](../../contracts/local-agent-cbor-v6.md) for the
current contract. The original decision below records the v5 rollout.

## Context

The GUI must remain unelevated and must not mutate routes, DNS, firewall state
or protocol services. A separate Windows Service must own those operations.
The boundary carries credential envelopes and therefore cannot rely only on
the fact that a pipe is local: another process under the same interactive user
can normally open user-accessible named pipes.

Legacy/default enrollment can generate both DPoP signing and X25519 encryption
private keys in the GUI process and store them with current-user DPAPI. That is
acceptable for the bounded client-core/default-package tests already completed,
but it is not the production ownership model for protocol configuration. An
explicit agent-IPC build therefore requires the agent public encryption
identity before enrollment and fails closed instead of generating a fallback
X25519 private key in the GUI.

## Decision

### Process and privilege boundary

Windows uses a separate `DevourVpnAgent` Windows Service. The GUI never runs
elevated. Only the service may eventually:

- decrypt protocol credential envelopes;
- create or remove tunnel interfaces;
- mutate IPv4/IPv6 routes, DNS and firewall policy;
- supervise protocol engines and crash cleanup.

The default service configuration is fail-closed and network-inert. It
loads pipe/peer configuration plus an `IdentityDirectory` from the 64-bit
`HKLM\SOFTWARE\Devour\VpnAgent` registry key, creates or loads an X25519 identity
under the service process identity, exposes only the public identity over IPC,
and owns the private material needed by the envelope-open boundary. It
advertises no protocol capabilities and performs no network mutation.

An explicit `EnableWireGuard=1` branch additionally requires an
installer-selected DLL path/hash, fixed adapter identity, two independent
probe endpoint records and successful session/network recovery before serving
or advertising `wg_adaptive`. That object graph is compiled but has not been
installed or run against live Windows networking; the presence of the branch
is not production acceptance.

### IPC endpoint and peer identity

Protocol v5 uses a local Windows named pipe whose name must match
`\\.\pipe\Devour.*`.

The server:

- creates the first pipe instance with `FILE_FLAG_FIRST_PIPE_INSTANCE`;
- uses `PIPE_REJECT_REMOTE_CLIENTS`;
- applies a protected DACL granting access only to `LOCAL_SYSTEM` and the
  installed GUI user SID;
- obtains the connected client PID from the pipe;
- verifies the client token SID and the administrator-configured uppercase
  SHA-256 of the running GUI executable before reading a command.

The client:

- rejects UNC/remote or non-`Devour.*` pipe names;
- opens the pipe with `SECURITY_IDENTIFICATION`, preventing the service from
  impersonating the GUI for resource access;
- obtains the server PID from the pipe;
- verifies the expected service SID and build-time pinned agent executable
  SHA-256 before sending application data.

The SHA-256 pins are an integrity bridge for the unsigned development slice.
Production still requires Authenticode verification, protected installation
paths and an updater that atomically updates the app/agent compatibility
record. A same-user process is not trusted merely because its SID matches.

### Protocol

The normative wire contract is
`contracts/local-agent-cbor-v5.md`.

Messages are fixed-length CBOR arrays inside a four-byte big-endian bounded
frame. Maps are deliberately not used, preventing duplicate-key
interpretation. The protocol includes:

- exact protocol version negotiation;
- a two-nonce mutual liveness challenge after OS/process identity checks;
- allowlisted capability, profile-stage and exact session commands only;
- canonical UUIDv4 request IDs;
- bounded absolute deadlines;
- deterministic idempotency keys;
- request-ID-bound response acknowledgement plus a final receipt emitted only
  after durable acknowledgement;
- strict size, shape, token, candidate, recipient and protocol validation.

Protocol v5 has no arbitrary command, executable path, native handle, endpoint
URL, route, DNS, firewall or argument field. Connect/disconnect carry only an
exact durable profile selection or no payload; status/health are read-only.
Probe endpoints remain installer-owned HKLM configuration.

### Credential ownership

The accepted model is:

1. The privileged service creates and owns the X25519 encryption private key.
2. Only its public key and stable key ID cross IPC to the GUI for enrollment.
3. The GUI continues to own the DPoP signing private key used for Client API
   authentication.
4. Signed profile manifests remain verified by the GUI and are staged to the
   agent without decryption.
5. The agent verifies envelope version/recipient binding again and decrypts
   only in service memory immediately before adapter preparation.
6. At-rest agent key material uses service-identity DPAPI plus a
   service/Administrators-only file ACL. Plain private-key files are forbidden.
7. Protocol plaintext may exist only in bounded locked service memory or a
   service-owned temporary object with restrictive ACL, delete-on-close and
   crash cleanup.

Items 1–4, the authenticated-open portion of item 5, and the DPAPI portion of
item 6 are implemented in the local Windows slice:

- `WindowsDpapiAgentEncryptionIdentityStore` generates one X25519 key pair,
  binds its protected record to the current service/process identity with DPAPI
  (without machine scope), and applies a protected DACL for that identity plus
  Administrators;
- the store rejects relative/oversized paths, reparse points, malformed or
  undecryptable records and concurrent create races; corruption fails closed
  and never causes silent key rotation;
- protocol command `2` returns only the canonical public key/key ID;
- an explicit IPC-enabled desktop composition requires that public identity for
  enrollment. Client credential and pending-enrollment stores persist a
  backward-compatible empty-private-key sentinel and reconstruct
  `LocalAgent` ownership without ever receiving the agent private key;
- in explicit IPC mode, resuming a pending enrollment or loading stored
  credentials also requires `LocalAgent` ownership and exact public-key/key-ID
  equality with the currently pinned agent. Legacy or mismatched records enter
  recovery before an API call or cached-profile load;
- `contracts/credential-envelope-v1.md` fixes RFC 9180 HPKE Base mode and exact
  metadata AAD. The real named-pipe server rechecks its service-owned recipient
  and opens every candidate before stage success; any tamper or mismatch rejects
  the whole request. Until an adapter exists, decrypted move-only buffers are
  destroyed immediately and only the encrypted request remains staged.

The store and cross-process protocol have been tested under an interactive
Windows user, not under an installed LocalSystem service. Adapter consumption,
locked-memory/temporary-object policy, protected installer-created parent/HKLM
state and SCM lifecycle therefore remain production gates.

Existing combined GUI-owned identities are not silently migrated. Enabling a
production agent requires explicit device re-enrollment or a separately
reviewed authenticated key migration transaction.

### Idempotency and restart

The stage-profile idempotency key is exactly:

```text
stage-profile:<profile_id>:<manifest_version>
```

Same key plus same canonical payload digest replays the durable result; the
same key with a different digest fails. The Windows server now uses the
`prepared`/`applied`/`acknowledged` record specified by
`contracts/stage-profile-journal-v1.md`, and only advances acknowledgement after
the request-ID-bound CBOR ack. The server then emits a matching receipt, so the
client does not confuse an acknowledgement write with a durable transition.
Prepared/applied records and the persisted service identity recover across
process restart.

Connect/disconnect use separate canonical UUIDv4 operation keys and the journal
specified by `contracts/windows-wireguard-session-journal-v1.md`. A pending
connect recovers offline with a typed recovery failure; a pending disconnect
recovers as disconnected. The GUI failover bridge retains and reuses an
ambiguous operation key until it receives the final receipt.

For the stage journal, `applied` means only encrypted profile staging after
authenticated envelope open. The separate session and network journals cover
command outcome and public OS cleanup intent respectively. Their local tests
still do not prove crash-safe live tunnel/routes/DNS/firewall behavior under
LocalSystem.

## Rejected alternatives

### Run the GUI as Administrator

Rejected because every parser, QML/plugin and network-facing code path would
inherit unnecessary privileges.

### Trust any process under the interactive user SID

Rejected because malware running as the same user could call privileged
commands.

### Pass plaintext WireGuard configuration through the GUI

Rejected because it expands secret exposure to Qt, logs, crash dumps and the
unprivileged process.

### Let the GUI send arbitrary engine paths or arguments

Rejected because it creates a privileged command-injection boundary. Adapters
must be compiled/installed allowlisted implementations.

### Treat the nonce exchange as authentication

Rejected. Nonces provide freshness and bind the live duplex exchange; peer
authorization comes from pipe locality, ACL, SID and executable identity
checks, and eventually Authenticode.

## Consequences

- The checked Windows transport can stage encrypted profiles across a real
  process boundary and now authenticates/decrypts them in the agent process
  without touching live VPN state.
- The checked Windows identity path keeps the agent X25519 private key out of
  the GUI process and IPC payloads; this is a local implementation claim, not
  LocalSystem/installer acceptance.
- Default builds remain fail closed and use `UnavailableLocalAgentClient`.
- Explicit IPC builds require lifecycle enablement, a local pipe name, a
  canonical service SID and a 64-character uppercase agent SHA-256.
- A rebuilt agent changes its SHA-256, so the GUI configuration must be rebuilt
  or updated atomically. This is intentional until signed updater metadata
  replaces raw build-time pinning.
- The service skeleton is not installed by CPack and advertises no protocol.
- Production remains NO-GO until service-identity behavior under LocalSystem,
  installer-created protected state, production envelope issuance,
  re-enrollment or migration, a WireGuard adapter wired into the durable
  transaction, bounded adapter-time plaintext ownership, route/DNS/firewall
  policy, signing and real-network acceptance are complete.
