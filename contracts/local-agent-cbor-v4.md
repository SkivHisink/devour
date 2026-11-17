# Devour local-agent CBOR protocol v4

Status: superseded by `contracts/local-agent-cbor-v5.md`; retained as the
historical expected-exit/probe-policy contract and protocol-v5 upgrade
boundary. New implementations must use v5.

Date: 2026-07-28

Version 4 is intentionally wire- and credential-context-incompatible with v3.
The signed manifest's expected exit region and each candidate's probe policy
are now carried by `stage-profile`, persisted in the stage journal and
authenticated by credential-envelope AAD. Existing v3 envelopes and stage
journals are not relabelled or silently migrated. They require a coordinated
disconnected upgrade and newly issued/staged v4 material.

## Transport and authorization boundary

- The Windows endpoint is a local `\\.\pipe\Devour.*` named pipe only.
- The server uses `PIPE_REJECT_REMOTE_CLIENTS`,
  `FILE_FLAG_FIRST_PIPE_INSTANCE` and overlapped byte-mode I/O.
- Its DACL grants access only to `LOCAL_SYSTEM` and the configured GUI user
  SID.
- Both peers obtain the other process ID and verify the expected SID plus a
  pinned uppercase SHA-256 of the peer executable before application data.
  Files larger than 256 MiB or changing while hashed are rejected.
- The client requests `SECURITY_IDENTIFICATION`; the service cannot
  impersonate the GUI for resource access.
- A frame is a four-byte unsigned big-endian length plus strict CBOR. Empty
  frames and frames larger than 5 MiB are rejected.
- Connect, read, write and request deadlines are bounded; timed-out
  overlapped operations are cancelled.

The executable hash is an installation-time integrity seam, not an
Authenticode replacement. Production still requires signed binaries, an
administrator-protected install path and HKLM configuration, and verified
updater/rollback behavior.

## Strict CBOR rules

Every message is a fixed-length CBOR array. Maps, indefinite-length values,
trailing CBOR data, unknown command/error values, non-canonical identifiers,
out-of-range strings/integers and contradictory evidence are rejected.
Binary data uses CBOR byte strings.

### Handshake

```text
client hello  = [4, 0, client_nonce_bstr_32]
server hello  = [4, 1, echoed_client_nonce_bstr_32, server_nonce_bstr_32]
client finish = [4, 2, echoed_server_nonce_bstr_32]
```

Both nonces are cryptographically random. Shape, version, nonce or peer
authorization failure closes the connection before a command is processed.

### Request, response and durable acknowledgement

```text
request =
[
  4,
  3,
  command,
  [request_id_uuid_v4, deadline_unix_ms, idempotency_key],
  payload
]

response = [4, 4, echoed_request_id_uuid_v4, error, payload]
ack      = [4, 5, echoed_request_id_uuid_v4]
receipt  = [4, 6, echoed_request_id_uuid_v4]
```

- `request_id_uuid_v4` is canonical lowercase RFC 4122 text.
- The deadline is in the future and no more than 30 seconds after the agent
  clock.
- Read-only commands use an empty idempotency key.
- Mutations require a command-specific key of at most 128 ASCII characters
  from `[A-Za-z0-9._:-]`.
- The client accepts only the response for its active request, sends `ack`,
  and reports the result only after the service durably records the
  acknowledgement and flushes the matching `receipt`.
- An ambiguous operation is retried with the exact logical idempotency key.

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

Protocol codes are unique lowercase bounded tokens.
`session_commands_available=true` requires an initialized session core and at
least one supported protocol. `health_command_available=true` additionally
requires the exact-session health command and composed native/probe
boundaries. It does not claim that a current sample is healthy. The disabled
service branch advertises no protocols and both flags are false.

### Encryption identity — command `2`

Request payload: `null`.

```text
[key_id, public_key_bstr_32]
```

`key_id` is
`x25519-<first 56 lowercase hex characters of SHA-256(raw public key)>`.
The agent-owned private key is never encoded by this protocol.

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

`expected_exit_region` is the signed manifest `exit_policy.region`: 2–32
canonical lowercase ASCII characters from `[a-z0-9-]`. The client also
requires signed `server_managed_failover=true`.

Transport values are `0=UDP`, `1=UDP/QUIC`, `2=TCP`, `3=TCP/TLS`.
Probe policy value `0` is `tunnel-native+https204`; no fallback or
"assume healthy" value exists.

The decoder requires:

- protocol version 4 and positive manifest version;
- 2–16 candidates with unique canonical IDs;
- one common canonical recipient key ID;
- envelope version 1 and at most 196,608 encrypted bytes per candidate;
- bounded canonical metadata and only supported transport/probe values;
- no plaintext protocol configuration.

The expected region and probe policy are included in the exact RFC 9180
credential-envelope AAD defined by `contracts/credential-envelope-v1.md`.
For a new transaction, the service authenticates/decrypts every candidate
before success. SHA-256 over canonical CBOR is the durable logical digest.
Same key plus same digest replays the result; same key plus a different digest
is invalid.

`contracts/stage-profile-journal-v1.md` defines the Windows durable
`prepared -> applied -> acknowledged` record.

### Connect session — command `3`

Idempotency key:

```text
connect-session:<operation_uuid_v4>
```

Payload:

```text
[profile_id, device_id, manifest_version, candidate_id]
```

The session exact-matches the applied durable stage generation, opens only the
selected candidate, activates the adapter, obtains its exact nonzero interface
LUID and arms health with the same selection, signed expected region and
candidate probe policy. If that binding cannot be armed, the new adapter is
cleaned and a durable `health_unavailable + disconnected` result is recorded.
Adapter activation alone establishes `Connecting`, never `Online`.

### Disconnect session — command `4`

Idempotency key:

```text
disconnect-session:<operation_uuid_v4>
```

Payload: `null`.

The probe binding is stopped before adapter/network cleanup. A failed cleanup
retains cleanup-required state for exact retry.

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

Connection states are `1=disconnected`, `2=connected`,
`3=cleanup-required`. Connected/cleanup-required carries the exact
profile/device/version/candidate selection; disconnected carries `null`.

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
`rx_bytes != 0`; a hard failure cannot claim a healthy engine.

Windows native evidence is:

- `engine_healthy`: WireGuardNT state is `UP` and the committed public
  route/DNS/WFP plan is observed exactly;
- `native_authenticated`: the current peer has a nonzero handshake timestamp
  no more than 180 seconds old and not in the future;
- RX/TX: counters from a bounded, cleansed `WireGuardGetConfiguration`
  buffer;
- missing statistics: soft unhealthy;
- adapter/current-plan loss: hard failure.

The tunnel probe runs on a bounded background worker, so the GUI's one-second
health poll does not execute DNS/HTTPS synchronously. The service uses exactly
two installer-owned endpoints in different host and operator-declared fault
domains. For each endpoint:

1. the active LUID is converted to its interface index;
2. A and AAAA are resolved with `DnsQueryEx`, exact `InterfaceIndex`,
   bypass-cache/no-hosts/wire-only/no-multicast/FQDN flags and a bounded
   cancellation deadline;
3. WinHTTP uses direct/no-proxy HTTPS, TLS 1.2, system certificate validation
   with revocation, no redirects, ambient auth, cookies or connection reuse;
4. success requires HTTP 204 and exactly one
   `X-Devour-Exit-Region` header equal to the signed expected region;
5. `WINHTTP_CONNECTION_INFO` must report remote port 443 and a remote address
   from the tunnel DNS result;
6. the local source address must belong to the exact LUID and
   `GetBestRoute2` for that remote address must select that same LUID.

At least one endpoint must complete DNS plus HTTPS. A second soft endpoint
failure is tolerated; any interface/source/route/system binding failure
dominates as hard. Results are generation-bound, expire after 45 seconds,
and late results from a stopped/re-armed selection are discarded.

Relevant platform contracts:

- [DNS_QUERY_REQUEST and InterfaceIndex](https://learn.microsoft.com/en-us/windows/win32/api/windns/ns-windns-dns_query_request)
- [ConvertInterfaceLuidToIndex](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-convertinterfaceluidtoindex)
- [WINHTTP_CONNECTION_INFO](https://learn.microsoft.com/en-us/windows/win32/api/winhttp/ns-winhttp-winhttp_connection_info)
- [GetBestRoute2](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-getbestroute2)

Unavailable exact binding is encoded as:

```text
[
  "health",
  health_unavailable_session_error,
  adapter_error_code_or_empty,
  null,
  false, false, false, false, false, true, 0, 0
]
```

Transport/shape/session/selection failures become hard fail-closed evidence in
the GUI bridge. Only a complete non-hard sample can move failover from
`Connecting` to `Online`.

## Installer-owned probe configuration

With `EnableWireGuard=1`, the 64-bit
`HKLM\SOFTWARE\Devour\VpnAgent` key must contain all existing pinned
WireGuard/service values plus:

```text
ProbePrimaryHost
ProbePrimaryPath
ProbePrimaryFaultDomain
ProbeSecondaryHost
ProbeSecondaryPath
ProbeSecondaryFaultDomain
```

Hosts are canonical DNS names, never IP literals. Paths are absolute ASCII
paths without query or fragment. Hosts and fault domains must differ. These
values are never accepted from GUI IPC. Missing or invalid enabled
configuration stops the service before named-pipe serving.

## Explicit non-capabilities and acceptance boundary

Protocol v4 does not provide:

- arbitrary commands, endpoint URLs, routes, DNS, firewall or process
  arguments from the GUI;
- plaintext tunnel configuration or encryption-private-key transfer;
- automatic v3 journal/envelope migration;
- installer, HKLM ACL, Authenticode, endpoint ownership or TLS deployment;
- direct proof that WinHTTP performed no additional resolver activity;
- live LocalSystem, WFP/BFE, WireGuardNT, packet-flow, IPv4/IPv6/DNS leak,
  reboot, network-change, sleep/resume or chaos acceptance;
- persisted failover switch budget, cooldown or network-scoped last-good
  state.

Deterministic fake-native and named-pipe tests prove strict orchestration and
false-positive resistance. They do not make the current artifact a production
VPN client.
