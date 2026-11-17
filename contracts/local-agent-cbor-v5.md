# Devour local-agent CBOR protocol v5

Status: implemented locally for the Windows named-pipe boundary, encrypted
profile staging, exact session lifecycle, native/tunnel health, and the
privileged connect watchdog. Deterministic unit and cross-process acceptance
is required before this contract can be called release-ready. Installer,
LocalSystem, live tunnel, packet-flow, leak, reboot, and production endpoint
acceptance remain separate gates.

Date: 2026-07-28

Protocol v5 is intentionally incompatible with v4. It carries the signed
connect grace into the LocalSystem-owned session, persists it in the stage
journal, and authenticates it in credential-envelope AAD. A v4 stage payload,
credential envelope, or stage journal must fail closed. Upgrade requires a
disconnected client/agent rollout and newly issued v5 envelopes.

## Transport and peer authorization

- The Windows transport is a local `\\.\pipe\Devour.*` named pipe.
- The server uses `PIPE_REJECT_REMOTE_CLIENTS`,
  `FILE_FLAG_FIRST_PIPE_INSTANCE`, overlapped byte-mode I/O, and an ACL for
  `LOCAL_SYSTEM` plus the configured GUI SID.
- Both peers verify the other process SID and a pinned uppercase SHA-256 of
  the peer executable before application data.
- The client uses `SECURITY_IDENTIFICATION`; the service cannot impersonate
  the GUI to access ambient resources.
- A frame is a four-byte unsigned big-endian length followed by strict CBOR.
  Empty frames and frames larger than 5 MiB are rejected.
- Connect/read/write/request deadlines are bounded and timed-out overlapped
  operations are cancelled.

The executable hash is an installation-time integrity seam. It does not
replace Authenticode, protected installation paths, HKLM ACL acceptance, or
updater/rollback verification.

## Strict CBOR

Every message is a fixed-length CBOR array. Maps, indefinite-length values,
trailing data, non-canonical re-encoding, unknown values, contradictory
evidence, invalid identifiers, and out-of-range strings or integers are
rejected. Binary fields are CBOR byte strings.

### Handshake

```text
client hello  = [5, 0, client_nonce_bstr_32]
server hello  = [5, 1, echoed_client_nonce_bstr_32, server_nonce_bstr_32]
client finish = [5, 2, echoed_server_nonce_bstr_32]
```

Both nonces are cryptographically random. A shape, version, nonce, or peer
authorization failure closes the connection before command processing.

### Request, response, and durable acknowledgement

```text
request =
[
  5,
  3,
  command,
  [request_id_uuid_v4, deadline_unix_ms, idempotency_key],
  payload
]

response = [5, 4, echoed_request_id_uuid_v4, error, payload]
ack      = [5, 5, echoed_request_id_uuid_v4]
receipt  = [5, 6, echoed_request_id_uuid_v4]
```

- Request IDs are canonical lowercase RFC 4122 UUIDv4 text.
- A request deadline is in the future and at most 30 seconds after the agent
  clock.
- Read-only commands use an empty idempotency key.
- Mutations use a command-specific key of at most 128 ASCII characters from
  `[A-Za-z0-9._:-]`.
- The client accepts only its active request's response. It reports the result
  only after sending `ack` and receiving the receipt for a durably
  acknowledged operation.
- An ambiguous mutation is retried with the exact logical idempotency key.

Outer errors are:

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

### Capabilities — command `0`

Request payload: `null`.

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

Protocol codes are unique bounded lowercase tokens. Session availability
requires an initialized session core and at least one supported protocol.
Health availability means the exact native/probe command is composed; it does
not claim that the current tunnel is healthy.

### Stage profile — command `1`

Idempotency key:

```text
stage-profile:<profile_id>:<manifest_version>
```

Payload:

```text
[
  profile_id,
  device_id,
  manifest_version,
  expected_exit_region,
  connect_grace_seconds,
  [
    [
      candidate_id,
      entry_code,
      fault_domain,
      protocol,
      priority,
      transport,
      probe_policy,
      envelope_version,
      recipient_key_id,
      encrypted_configuration_bstr
    ],
    ...
  ]
]
```

`expected_exit_region` is the signed `exit_policy.region`: 2–32 canonical
lowercase ASCII characters from `[a-z0-9-]`.
`connect_grace_seconds` is the signed `failover.connect_grace_sec`: an
unsigned integer from 5 through 120 inclusive. The current issued default is
30 seconds. The GUI must not substitute a prototype or QML default.

Transport values are `0=UDP`, `1=UDP/QUIC`, `2=TCP`, and `3=TCP/TLS`.
Probe-policy value `0` means `tunnel-native+https204`; there is no
assume-healthy value.

The decoder requires:

- protocol version 5 and positive manifest version;
- the exact six-field top-level payload;
- signed connect grace in the inclusive 5–120 range;
- 2–16 candidates with unique canonical IDs;
- one common canonical recipient key ID;
- envelope version 1 and no more than 196,608 encrypted bytes per candidate;
- bounded canonical metadata and supported transport/probe values;
- no plaintext protocol configuration.

The expected region, connect grace, and candidate probe policy are included in
the RFC 9180 credential-envelope AAD from
`contracts/credential-envelope-v1.md`. The service authenticates/decrypts
every candidate before a new stage succeeds. SHA-256 over canonical stage
CBOR is the durable logical digest. Same key plus same digest replays the
result; same key plus a different digest is invalid.

The exact six-field payload is persisted by
`contracts/stage-profile-journal-v1.md`.

### Encryption identity — command `2`

Request payload: `null`.

```text
[key_id, public_key_bstr_32]
```

The key ID is
`x25519-<first 56 lowercase hex characters of SHA-256(raw public key)>`.
The agent-owned private key is never encoded by this protocol.

### Connect session — command `3`

Idempotency key:

```text
connect-session:<operation_uuid_v4>
```

Payload:

```text
[profile_id, device_id, manifest_version, candidate_id]
```

The session exact-matches the applied durable stage, authenticates and opens
only the selected candidate, activates the adapter, obtains the exact nonzero
interface LUID, and arms tunnel health with the same selection, signed region,
and probe policy. It then arms an independent privileged watchdog from the
authenticated `connect_grace_seconds`.

The watchdog uses `std::chrono::steady_clock`, evaluates immediately, polls at
a bounded interval, and wakes at the exact monotonic deadline:

- complete non-hard native plus tunnel health retires the connect watchdog
  while leaving ordinary health observation active;
- a hard binding/native/probe failure bypasses grace and triggers cleanup;
- incomplete soft health before the deadline remains `Connecting`;
- incomplete soft health at or after the deadline triggers cleanup and
  `connect_deadline_exceeded`;
- disconnect, recovery, and destruction invalidate the callback generation
  and wait for any in-flight callback to finish;
- an exact in-memory connect replay does not re-arm or extend the deadline.

The cleanup result atomically replaces an already `Applied` or
`Acknowledged` connect journal outcome:

- successful hard-failure cleanup:
  `health_unavailable + disconnected`;
- successful deadline cleanup:
  `connect_deadline_exceeded + disconnected`;
- failed cleanup:
  `cleanup_failure + cleanup-required`;
- failed terminal journal write: session recovery becomes mandatory.

Process restart does not resume the timer. Startup recovery conservatively
stops probe/watchdog work, cleans the adapter, and reconciles an ambiguous
connect as a typed recovered failure.

### Disconnect session — command `4`

Idempotency key:

```text
disconnect-session:<operation_uuid_v4>
```

Payload: `null`.

A valid disconnect synchronously invalidates the pending connect watchdog,
stops probe binding, and then performs adapter/network cleanup. An invalid
disconnect key does not disable the watchdog. Failed cleanup retains exact
cleanup-required state for retry.

### Session status — command `5`

Request payload: `null`.

```text
[
  "session",
  connection_state,
  session_error,
  adapter_error_code,
  selection_or_null
]
```

Connection states are `1=disconnected`, `2=connected`, and
`3=cleanup-required`. Connected and cleanup-required states carry the exact
selection; disconnected carries `null`.

Session errors are:

| Value | Meaning |
|---:|---|
| 0 | none |
| 1 | recovery required |
| 2 | recovery failure |
| 3 | profile unavailable |
| 4 | profile not applied |
| 5 | selection mismatch |
| 6 | candidate unavailable |
| 7 | unsupported protocol |
| 8 | decryption failure |
| 9 | adapter failure |
| 10 | cleanup failure |
| 11 | journal failure |
| 12 | health unavailable |
| 13 | connect deadline exceeded |

### Session health — command `6`

Request payload: `null`.

Successful payload:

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

The selection must equal the active session. `rx_observed` equals
`rx_bytes != 0`; hard failure cannot claim a healthy engine. A complete sample
requires all five health dimensions and no hard failure.

Native health proves WireGuardNT `UP`, the exact committed network plan, a
fresh non-future authenticated handshake, and real RX/TX statistics. The
background probe uses the exact adapter LUID, two installer-owned
fault-domain-separated endpoints, interface-bound DNS, direct HTTPS with
system certificate validation and revocation, exact exit-region response,
source-address ownership, and `GetBestRoute2` selection. Its detailed
contract remains in `contracts/local-agent-cbor-v4.md` and
`docs/ADR/0011-tunnel-bound-dns-https-health-probe.md`; v5 changes the
authenticated connect deadline, not those probe semantics.

Unavailable exact binding is:

```text
[
  "health",
  health_unavailable_session_error,
  adapter_error_code_or_empty,
  null,
  false, false, false, false, false, true, 0, 0
]
```

Transport, shape, session, or selection failure becomes hard fail-closed
evidence in the GUI bridge. Adapter activation alone is `Connecting`, never
`Online`.

## Explicit non-capabilities and acceptance boundary

Protocol v5 does not provide:

- arbitrary commands, endpoint URLs, routes, DNS, firewall, or process
  arguments from GUI input;
- plaintext tunnel configuration or encryption-private-key transfer;
- automatic v4 journal/envelope migration or mixed-version rollback;
- persistence/resumption of an in-progress grace timer across process restart
  (restart instead cleans and reconciles fail-closed);
- proof of LocalSystem scheduler timing under load or production grace tuning;
- installer, HKLM ACL, Authenticode, endpoint ownership, or TLS deployment;
- proof of packet flow, expected public IP, or absence of IPv4/IPv6/DNS leaks;
- live WireGuardNT/WFP/BFE, reboot, power-loss, network-change, sleep/resume,
  endpoint outage, or chaos acceptance;
- persisted failover switch budget, cooldown, or network-scoped last-good
  state.

Deterministic fake-native, journal, scheduler, and named-pipe tests prove
strict local orchestration and false-positive resistance. They do not make
the current artifact a production VPN client.
