# Devour local-agent CBOR protocol v3

Status: superseded by `contracts/local-agent-cbor-v5.md`; retained as the
historical native-health contract and later upgrade boundary. It was
implemented for Windows named-pipe capability discovery, agent
encryption-public-identity discovery, encrypted profile staging, exact
connect/disconnect/status session commands and read-only session health.
Session and health commands are advertised only by an explicitly configured
backend that completed startup recovery. Native WireGuardNT engine,
handshake and byte-counter evidence is implemented. Tunnel-bound DNS and
HTTPS-egress probes and live LocalSystem/network acceptance remain pending.

Version 3 is intentionally wire-incompatible with v2. The fixed capabilities
payload gained `health_command_available`, command `6` and its fixed health
payload were added, and the credential-envelope context is bound to protocol
version 3. GUI and service reject a peer on another version. Existing v2
staged envelopes must be issued and staged again; they are not reinterpreted
under the new context.

## Transport boundary

- Windows endpoint: local `\\.\pipe\Devour.*` named pipe only.
- Server pipe flags include `PIPE_REJECT_REMOTE_CLIENTS`,
  `FILE_FLAG_FIRST_PIPE_INSTANCE` and overlapped byte-mode I/O.
- The pipe DACL grants access only to `LOCAL_SYSTEM` and the configured GUI
  user SID.
- After connection, each side obtains the peer process ID from the pipe and
  verifies both the expected Windows user/service SID and a pinned uppercase
  SHA-256 of the peer executable before sending application data. Peer
  executables larger than 256 MiB and files whose size changes while hashing
  are rejected.
- The client requests `SECURITY_IDENTIFICATION` impersonation level. The agent
  cannot use the pipe connection to impersonate the GUI for resource access.
- Frames use a four-byte unsigned big-endian length followed by strict CBOR.
  Empty frames and frames larger than 5 MiB are rejected.
- Reads, writes, connection establishment and each request have bounded
  deadlines. Timed-out overlapped operations are cancelled.

The SHA-256 pin is an installation-time integrity seam, not a replacement for
Authenticode. Production installation still requires signed binaries,
administrator-protected service configuration and updater verification.

The service reads `PipeName`, `AllowedClientSid`, `AllowedClientSha256` and
`IdentityDirectory` from the 64-bit
`HKLM\SOFTWARE\Devour\VpnAgent` key. No current package creates or protects
that registry configuration; installer/SCM acceptance remains outside this
protocol slice.

## CBOR rules

Every message is a fixed-length CBOR array. Maps are not used, so duplicate
critical fields cannot be hidden through last-key-wins parsing. Decoders
reject extra or missing array elements, unknown message/command/error numbers,
non-canonical identifiers, invalid string bounds, contradictory health
evidence and trailing CBOR data.

All integer fields are non-negative unless explicitly described otherwise.
Binary fields use CBOR byte strings, not base64 text.

### Handshake

Client hello:

```text
[3, 0, client_nonce_bstr_32]
```

Server hello:

```text
[3, 1, echoed_client_nonce_bstr_32, server_nonce_bstr_32]
```

Client finish:

```text
[3, 2, echoed_server_nonce_bstr_32]
```

Both nonces come from the OS/OpenSSL cryptographic random source. A mismatch,
wrong protocol version, wrong shape or disconnect fails the connection before
any command is processed. The challenge proves freshness and binds the live
duplex exchange; peer authorization comes from the SID and executable hash
checks described above.

### Request envelope

```text
[
  3,
  3,
  command,
  [request_id_uuid_v4, deadline_unix_ms, idempotency_key],
  payload
]
```

- `request_id_uuid_v4` is lowercase canonical RFC 4122 form.
- `deadline_unix_ms` must be in the future and no more than 30 seconds beyond
  the agent clock.
- `idempotency_key` is empty for read-only capabilities, encryption-identity,
  session-status and session-health discovery. It is required for staging and
  session mutations and contains at most 128 ASCII characters from
  `[A-Za-z0-9._:-]`.

### Response envelope

```text
[3, 4, echoed_request_id_uuid_v4, error, payload]
```

The client rejects a response whose request ID does not equal the active
request. After accepting a response it sends a bounded acknowledgement:

```text
[3, 5, echoed_request_id_uuid_v4]
```

The server validates the acknowledgement, durably marks a pending stage or
session operation `acknowledged`, then returns an acknowledgement receipt:

```text
[3, 6, echoed_request_id_uuid_v4]
```

The client does not report a command result until the matching receipt is
read. The server flushes that final receipt before disconnecting. If response,
acknowledgement, durable acknowledgement or receipt is lost, the caller
reuses the exact operation idempotency key.

Outer error values:

| Value | Meaning |
|---:|---|
| 0 | none |
| 1 | unavailable |
| 2 | protocol version mismatch |
| 3 | authentication required |
| 4 | invalid request |
| 5 | capability unavailable |
| 6 | rejected |

## Commands

### Capabilities

Command value: `0`.

Request payload: `null`; idempotency key must be empty.

Successful response payload:

```text
[
  available,
  protocol_version,
  maximum_request_bytes,
  [protocol_codes...],
  session_commands_available,
  health_command_available
]
```

Protocol codes are unique bounded lowercase tokens. A protocol is usable only
when the pinned agent advertises it. `session_commands_available=true`
requires at least one advertised protocol and an initialized session core.
`health_command_available=true` additionally requires session commands and a
session core able to obtain native adapter evidence. It means the read-only
command exists; it does not assert that DNS/egress evidence is currently
healthy. The default service configuration advertises no protocols and sets
both flags to `false`.

### Encryption identity

Command value: `2`.

Request payload: `null`; idempotency key must be empty.

Successful response payload:

```text
[key_id, public_key_bstr_32]
```

`key_id` is the canonical 63-character lowercase
`x25519-<56 lowercase hex characters>` identifier derived from SHA-256 of the
32-byte X25519 public key. The private key is created and retained by the
agent identity store and is never encoded by this protocol.

### Stage profile

Command value: `1`.

The idempotency key is exactly:

```text
stage-profile:<profile_id>:<manifest_version>
```

Payload:

```text
[
  profile_id,
  device_id,
  manifest_version,
  [
    [
      candidate_id,
      entry_code,
      fault_domain,
      protocol,
      priority,
      transport,
      envelope_version,
      recipient_key_id,
      encrypted_configuration_bstr
    ],
    ...
  ]
]
```

Transport values are `0=UDP`, `1=UDP/QUIC`, `2=TCP` and `3=TCP/TLS`.
The decoder requires 2–16 unique candidate IDs, manifest version greater than
zero, envelope version 1, a common recipient key ID and no encrypted envelope
larger than 196608 bytes. It never accepts plaintext protocol configuration.
Envelope version 1 is the normative RFC 9180 construction in
`contracts/credential-envelope-v1.md`, with protocol version 3 in its exact
context. For a new stage transaction, the agent rechecks the recipient and
authenticates/decrypts every candidate before returning success.

The agent derives SHA-256 over the canonical CBOR stage payload. Repeating the
same idempotency key with the same digest returns the original typed result.
Reusing it for a different digest returns `invalid request`.

On Windows, `contracts/stage-profile-journal-v1.md` makes the exact encrypted
payload and its `prepared`/`applied`/`acknowledged` state durable.

### Connect session

Command value: `3`.

The idempotency key is exactly:

```text
connect-session:<operation_uuid_v4>
```

Payload:

```text
[profile_id, device_id, manifest_version, candidate_id]
```

All identifiers are canonical lowercase UUIDs and `manifest_version` is
positive. The agent exact-matches the selection against the applied durable
stage record, reopens only the selected encrypted envelope and performs the
adapter mutation behind the durable session-operation journal. Successful
adapter activation establishes `Connecting`; it is not sufficient evidence
for `Online`.

### Disconnect session

Command value: `4`.

The idempotency key is exactly:

```text
disconnect-session:<operation_uuid_v4>
```

Payload: `null`.

Disconnect cleans the active or cleanup-required exact selection. A lost
response is retried with the same key. A different operation cannot replace
an unacknowledged operation.

### Session status

Command value: `5`.

Request payload: `null`; idempotency key must be empty. This command is
read-only and reports the durable state after successful startup recovery.

Successful connect, disconnect and status responses carry:

```text
[
  "session",
  connection_state,
  session_error,
  adapter_error_code,
  selection_or_null
]
```

Connection states are `1=disconnected`, `2=connected` and
`3=cleanup-required`. A connected or cleanup-required response must carry the
exact four-field selection; a disconnected response must carry `null`.
`session_error` is the fixed `LocalAgentSessionError` enumeration.

### Session health

Command value: `6`.

Request payload: `null`; idempotency key must be empty. This command is
read-only. A successful health payload is:

```text
[
  "health",
  0,
  "",
  [profile_id, device_id, manifest_version, candidate_id],
  engine_healthy,
  native_authenticated,
  rx_observed,
  dns_healthy,
  egress_probe_healthy,
  hard_failure,
  rx_bytes,
  tx_bytes
]
```

The four-field selection must exactly match the active session. The GUI bridge
rejects health from any other profile, device, manifest version or candidate.
`rx_observed` must equal `rx_bytes != 0`. A hard failure cannot simultaneously
claim a healthy engine.

For the Windows WireGuardNT backend:

- `engine_healthy` requires the adapter state to be up and exact read-only
  observation of the committed public route/DNS/guard plan;
- `native_authenticated` requires a nonzero WireGuardNT handshake timestamp
  no more than 180 seconds old and not in the future;
- `rx_observed` comes from the current adapter's WireGuardNT peer RX counter;
- `rx_bytes` and `tx_bytes` are the native counters;
- inability to read native statistics is a soft unhealthy sample while loss
  of the adapter or committed network plan is a hard failure;
- the returned WireGuardNT configuration buffer contains key material and is
  cleansed before release.

This protocol version intentionally returns `dns_healthy=false` and
`egress_probe_healthy=false` until independent tunnel-bound DNS and controlled
HTTPS probe implementations are composed. Adapter `Connected`, route
observation, handshake or RX must not synthesize either signal.

When health cannot be tied to an active recovered session, the payload is:

```text
[
  "health",
  health_unavailable_session_error,
  adapter_error_code_or_empty,
  null,
  false, false, false, false, false, true, 0, 0
]
```

That typed inner failure is distinct from an outer protocol/authentication
error. Transport failure, malformed evidence and selection mismatch are
reduced by the GUI bridge to a hard fail-closed sample.

The normative durable session transitions remain specified by
`contracts/windows-wireguard-session-journal-v1.md` and
`contracts/windows-wireguard-session-v1.md`.

## Explicit non-capabilities

Protocol v3 does not contain:

- arbitrary shell commands or child-process arguments;
- arbitrary route, DNS, firewall or kill-switch mutation commands;
- plaintext WireGuard or other protocol configuration;
- encryption-private-key transfer in either direction;
- tunnel-bound DNS or HTTPS-egress probe implementation;
- service installation, registry ACL creation or live OS acceptance;
- network-change, endpoint re-resolution, BFE restart or sleep/resume events;
- persisted failover budget or network-scoped last-good state.

Session and health commands cannot be inferred from successful profile
staging; each requires its explicit capability bit. Native/fake acceptance
does not prove packet flow, IPv4/IPv6/DNS leak freedom or production VPN
readiness.
