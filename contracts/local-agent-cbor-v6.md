# Devour local-agent protocol v6

Status: normative local wire and encrypted-stage contract  
Date: 2026-09-22

Protocol v6 carries the complete signed schema-2 validity policy into the
privileged agent. Every candidate envelope authenticates that policy. A
schema-1 manifest uses explicit `null` validity and cannot be relabelled as
schema 2 without invalidating every candidate's authentication tag.

Schema 2 additionally binds the issuer's authorization to an opaque proof of
the privileged agent's current boot and elapsed-time sample. A signed but
unstaged cached higher version cannot establish a fresh lifetime, including
when an unprivileged caller supplies a forged future elapsed sample.

The transport, peer authorization, strict canonical CBOR, command IDs,
idempotency, durable acknowledgement, session selection, connect watchdog,
health evidence and error conventions of
[protocol v5](local-agent-cbor-v5.md) remain applicable except for the changes
specified here. Every message's first element and the reported capability
version are now `6`. v5 messages and six-field stage payloads are rejected.

Before decoding, every frame is limited to seven nested arrays and 10,013
CBOR items, including container headers. Seven levels cover a routing-rule
matcher list within a connection-owned split policy. The largest item count
covers a reply with 1,000 nine-field v2 traffic journal rows. Byte and text
strings count as one item each and still fall under the frame byte limit.

## Connection-owned split policy

ConnectSession and PrepareStandby accept these exact tagged payloads while
retaining protocol version 6 and their existing command IDs:

```text
["connect_policy_v1", [profile_id, device_id, manifest_version, candidate_id], [mode, [[ipv4_address, prefix_length], ...]]]
["prepare_policy_v1", [profile_id, device_id, manifest_version, candidate_id], [mode, [[ipv4_address, prefix_length], ...]]]
```

Mode `0` is Off and requires an empty prefix array; mode `1` is Exclude.
The existing bounded canonical public IPv4 prefix validation applies. Unknown
tags, additional fields and invalid policies fail before ownership or network
mutation. An older service rejects the tagged shape; clients must surface
that rejection and must not retry with a policy-free request.

The legacy four-field selection payload remains accepted and always means
explicit Off. It never inherits a previous connection owner's exclusions.
Connect binds the complete policy to the authenticated principal and
authorization epoch inside the admitted machine connection lease, before the
network operation. Its idempotency digest includes the effective policy.
Prepare verifies the same principal, epoch and already accepted active policy
under that lease; it cannot change the active policy, including on replay.
After service restart an unbound reserve requires a fresh Connect. Pending
client requests retain their original policy and idempotency key on replay.

The legacy standalone SetSplitTunnelPolicy command is decoded for compatibility
but returns CapabilityUnavailable after ownership admission. A successful
Connect/Prepare response acknowledges the inline policy; changing an active
policy requires a controlled reconnect.

## Capabilities

Command `0` response payload is now an exact eight-element array:

```text
[available, protocol_version, maximum_request_bytes, [protocol_codes...],
 session_commands_available, health_command_available,
 profile_boot_id_or_null, profile_boot_elapsed_milliseconds_or_null]
```

The final pair is an agent-authenticated issuance proof as exactly 64 lowercase
hexadecimal characters and its unsigned elapsed milliseconds (including
suspend), sampled together, or two null values when unavailable. The proof is
not the raw OS boot identity and changes with the elapsed value. An incomplete
pair, malformed values and old shapes are rejected. The client obtains a fresh
pair immediately before an issuance request and sends it to the authenticated
issuer; the issuer echoes and signs the opaque pair
as `boot_session_id` and `boot_elapsed_milliseconds` and authenticates both
in every candidate envelope. An absent
identity cannot authorize schema-2 issuance or activation.

## Stage profile

Command `1` carries an exact seven-element array:

```text
[
  profile_id,
  device_id,
  manifest_version,
  expected_exit_region,
  connect_grace_seconds,
  [candidate, ...],
  validity_or_null
]
```

Each candidate retains the exact ten-field v5 shape, including probe policy
and encrypted configuration. Candidates remain at position `5`.

Starting with client/agent 0.3.50, the stage limit is 2–40 unique candidates.
This replaces the inherited 2–16 limit so the five transports can each carry
two entry choices and existing transport variants remain bounded. The byte
limit and authenticated candidate shape remain the same.

`validity_or_null` is CBOR null for schema 1 or an exact nine-element array
for schema 2:

```text
[
  issued_at_unix_seconds,
  refresh_after_unix_seconds,
  not_before_unix_seconds,
  offline_usable_until_unix_seconds,
  continue_existing_until_unix_seconds,
  not_after_unix_seconds,
  epoch,
  boot_session_id,
  boot_elapsed_milliseconds
]
```

The first seven values and `boot_elapsed_milliseconds` are unsigned integers.
The elapsed value is sampled by the privileged agent before the issuance
request; zero is a valid initial boot sample. `boot_session_id` is exactly
64 lowercase hexadecimal ASCII characters and is the signed manifest field
of the same name. Timestamps are positive and no later than
Unix second `4102444800` (2100-01-01T00:00:00Z); `epoch` is positive. The exact
order is:

```text
issued_at <= not_before <= refresh_after < offline_usable_until
          <= continue_existing_until <= not_after
```

The maximum interval from `issued_at` to `offline_usable_until` is 172,800
seconds (48 hours). The maximum interval from `offline_usable_until` to
`continue_existing_until` is 86,400 seconds (24 hours). Equality at those
maximum intervals is permitted. These checks are shared by the wire decoder
and credential-envelope AAD construction. Wrong array length, missing or
extra fields, missing or malformed boot-session identity, zero epoch,
negative/floating values and invalid ordering are
rejected before staging or decryption.

The canonical stage digest includes the optional validity value and every
field. Durable journals must preserve the complete canonical v6 payload;
omitting validity changes the digest and invalidates envelope authentication.
Every candidate uses the updated AAD in
[credential envelope v1](credential-envelope-v1.md).

## Privileged validity enforcement

The agent first verifies signed `boot_session_id` in constant time against:

```text
lowercase_hex(HMAC-SHA256(
  agent_x25519_raw_private_key,
  ascii("Devour.ProfileValidity.Issuance.v1") ||
  ascii(raw_os_boot_identity_64_lowercase_hex) ||
  u64be(boot_elapsed_milliseconds)))
```

There is no terminator or separator in this fixed-width domain-separated
input. Only the privileged agent holds the key; neither GUI nor issuer can
mint a proof for a chosen future elapsed value. Capabilities expose only a
proof for the current native sample, never a caller-supplied elapsed value.
The raw OS boot identity must be stable across service-process restarts in
one boot and different after reboot. It remains local protected anchor
metadata, never accepted from an IPC caller. A missing proof or mismatch
returns `clock_untrusted`. Raw clocks without the authenticated wrapper fail
closed for schema 2. A changed proof in a later capabilities response does
not by itself invalidate an older signed profile: the agent verifies it for
that profile's signed elapsed value and current raw boot identity.

The agent also rejects a signed elapsed sample later than its current sample.
Its effective time is at least `issued_at + (current_elapsed_ms -
boot_elapsed_milliseconds) / 1000`, as well as current wall time and protected
prior time evidence. This preserves the age of signed but never-staged cache
entries within the same boot: staging later cannot reset their issuance age.

The runtime must reject stage and new connect before `not_before` and at or
after `offline_usable_until`. `refresh_after` is a refresh scheduling point,
not a deadline that extends any other field. An existing authenticated
session may continue only before `continue_existing_until` and `not_after`.
Reconnect is a new connect and must obey `offline_usable_until`.

Deadline enforcement must remain active independently of GUI polling and
the connect-health watchdog. A wall-clock rollback or an unavailable trusted
clock must not extend a validity interval. Recovery must restore the signed
policy, or fail closed and clean the adapter. Passing wire/cryptographic
tests alone does not establish these runtime properties.

## Additional typed session errors

The outer stage-result error keeps values `0` through `6` unchanged and adds
`7=profile_expired`, `8=clock_untrusted`, `9=profile_not_yet_valid`. These
distinct errors permit authenticated higher-version renewal after a clock
anchor is invalidated or the signed connection deadline expires. A malformed
request or rejected credential envelope must not be misclassified as a clock
recovery request. Unknown outer error values remain rejected.

Outer error `10=split_policy_recovery_required` is a read-only Connect admission
result, before durable ConnectIntent or native effects. It means a live admitted
actor's unchanged Off request conflicts with that same principal's retained
durable split preference. A client with truly absent user intent may send one
explicit authenticated Off update and retry the primary Connect once. Other
errors, enabled/empty user intent, foreign owners and reserve preparation do
not authorize this recovery. Old clients reject the unknown error safely.

Outer error `11=routing_rule_network_unsupported` means a WireGuard or
AmneziaWG Connect or Prepare requested a TCP- or UDP-only Direct or Proxy
rule. Windows routes cannot select the transport protocol. The client can
set that rule to Any or use a destination-routing engine that supports it.

Existing values `0` through `13` are unchanged. Both session and health
results additionally accept:

| Value | Stable code | Meaning |
|---:|---|---|
| 14 | `profile_not_yet_valid` | Signed not-before boundary has not been reached. |
| 15 | `profile_expired` | The applicable signed connection boundary has been reached. |
| 16 | `clock_untrusted` | Time evidence cannot safely authorize the operation. |

Unknown values are rejected. Existing contradictory-evidence checks remain:
a successful connected state cannot carry a session error, and a failed
health result carries no successful snapshot. Failed cleanup is still
reported as `cleanup_failure` with the exact cleanup-required selection.

## Recovered session status acknowledgement

On Windows, a successful startup cleanup leaves an unacknowledged session
operation in its durable `Recovered`, disconnected state. An authenticated
`SessionStatus` response reports that recovered outcome. Its existing exact
response-ID acknowledgement durably acknowledges the same recovered operation
before the server sends the receipt. The operation key is native-only metadata
captured with the status snapshot; it is never added to the wire or logs.

A lost response, missing acknowledgement or mismatched response ID leaves the
`Recovered` replacement barrier intact. A new connection cannot replace that
journal entry until the recovered result has been acknowledged. This applies
also during legacy profile retirement, so a restarted client can acknowledge
cleanup and then connect a freshly issued successor without knowing the old
operation key. Status never acknowledges a live `Applied` operation or releases
network protection. Wire shapes, command IDs and version remain unchanged;
existing clients already send the required generic response acknowledgement.

## Machine-wide blocking preference (desktop)

`SetProtectionMode` uses the existing authenticated protection mutation, with
the enrolled caller, expected machine generation and idempotency key checked
before a mode change. The numeric mode values are `2` (block while VPN is on),
`3` (always block, explicit strict choice), and `4` (do not block internet).
Value `1` remains reserved for an old protected-state record.

New installations default to `4`. Authenticated older non-strict state migrates
to `4`; an older strict choice stays `3`. The machine protection journal stores
the explicit choice, independent of a GUI profile. Mode `4` suppresses every
Devour WFP block path and removes owned leftovers. Mode `2` uses a process-bound
WFP lifetime and releases old protection on service startup. Mode `3` may keep
protection across a restart, as explained in the user interface. Foreign WFP
objects are never included in any release operation.

The protection control lane also accepts authenticated protection status and
disabling requests during a tunnel operation. Disabling remains subject to the
same caller and generation checks; enabling blocking retains the ordinary
serialized transition path.

## Explicit protection release — command `7`

Request payload is exactly `null`. This is a mutation with a required logical
idempotency key `release-protection:<operation_uuid_v4>`, authenticated peer,
bounded request deadline and the existing response/acknowledgement/receipt
transaction. It returns the session-result shape and requires session-command
support; a backend without this operation must return unavailable.

The privileged service verifies that no tunnel is active, no cleanup or
recovery is outstanding, and no connection is pending before removing the
physical kill-switch guard. Success is a confirmed clean disconnected state.
An unavailable response is ambiguous and is retried with the same operation
key; failed cleanup must never be reported as released protection.

Ordinary disconnect, network loss, profile expiry, refresh and profile rebind
retain physical protection. Only an explicit user request to disable the
kill switch invokes this command. The client keeps its protection indicator
enabled until the authenticated release transaction succeeds, and resolves
an ambiguous release before starting another connection.

## Read-only tunnel route — command `8`

`GetTunnelRoute` has a null request payload and an empty idempotency key. It
uses the existing authenticated request/response/receipt exchange but creates
no durable mutation. Unsupported, disconnected, expired, cleanup-required or
unverifiable sessions return an outer typed error and null payload; they must
never supply the host's default/underlay route as fallback.

A successful payload is an exact four-element array:

```text
[session_selection, interface_id_u64, [source_ip, ...], [dns_server_ip, ...]]
```

`session_selection` is the existing four-field selection, including exact
profile, device, manifest version and candidate. `interface_id_u64` is
nonzero: the full Windows `NET_LUID` on Windows, or a positive Linux native
interface index (bounded by `INT_MAX` in the native implementation). Each
address list has 1–8 numeric unicast IPv4/IPv6 addresses. Names, prefixes,
ports, brackets, zone suffixes, ambiguous IPv4 notation, unspecified,
loopback, multicast, broadcast/reserved IPv4, IPv4-mapped IPv6 and duplicates
are rejected. Duplicate IPv6 addresses are detected by parsed bytes even
when their textual compression or letter case differs. Link-local scope is
provided by the validated native interface, never a caller-supplied suffix.

The snapshot must describe the current live tunnel and its actual owned
source addresses and configured tunnel DNS, not health-probe metadata or a
synthetic resolver. The consumer must compare the selection with its expected
connected session, validate native interface ownership, and bind all DNS and
subsequent connections to that interface/source. Windows converts the LUID
to its current index only after validating the LUID and source ownership.
Incomplete or stale evidence fails closed; a route snapshot never authorizes
host DNS, proxy inheritance or underlay fallback. Tunnel loss/rebind during a
request must therefore abort rather than migrate that request to the host.

No existing response shape or capability field changes. Unknown commands
above the assigned range remain rejected. Agents without command `8` return
unavailable; clients do not infer a route from existing health responses.

## Optional locally owned OpenVPN LAN — commands `9`–`12`

This additive v6 extension is separate from signed-profile staging and the
primary tunnel. An imported inline profile is explicitly owned by the local
user; peer-authenticated IPC does not make it server-signed. Windows hosts
the commands on a separate `<primary-pipe>-lan` lane with the same pinned
image/SID and nonce handshake. A slow LAN connection must not block primary
health, expiry, refresh or control. The LAN-only server configuration rejects
primary session, stage journal and HPKE identity ownership before recovery,
and permits only capabilities and these four commands. Its existing
capabilities shape is unchanged, with no primary protocols/session/health or
issuance-proof capability. A primary agent without this extension and Linux
agents return outer `CapabilityUnavailable` with a null payload; an older v6
agent may reject an unknown command, which clients also treat as unavailable.

| Command | ID | Request payload | Idempotency key |
| --- | --- | --- | --- |
| `ConnectOpenVpnLan` | 9 | `[profile_bytes, routes_text, server_name_override]` | `openvpn-lan-connect:<uuid_v4>` |
| `DisconnectOpenVpnLan` | 10 | null | `openvpn-lan-disconnect:<uuid_v4>` |
| `OpenVpnLanStatus` | 11 | null | empty (read-only) |
| `ReleaseOpenVpnLanProtection` | 12 | null | `openvpn-lan-release-protection:<uuid_v4>` |

Every UUID is canonical lowercase UUIDv4 with the RFC variant. Connect has
an exact three-item payload: nonempty CBOR binary profile at most 128 KiB,
nonempty routes text at most 4096 ASCII bytes (CR/LF/TAB permitted), and
an optional single-line printable ASCII server-name override at most 253
bytes. The profile parser independently rejects unsupported directives,
external references, scripts/plugins, unsafe TLS policy, nonnumeric remote
endpoints and non-private/default/overlapping routes. Raw inline credentials
are never reflected in replies or diagnostics. Temporary profile JSON,
transport frames and completed I/O buffers are wiped; plaintext profile
ownership uses move-only secret storage. No new profile journal is implied.

Connect alone uses a 45-second client request timeout and a maximum accepted
deadline horizon of 60 seconds. Server post-request I/O is bounded by the
lesser of the request's remaining deadline and 45 seconds. Existing primary
timeouts and deadline rules are unchanged.

All four successful dispatches use outer `None` and this uniquely tagged,
exact ten-item response payload, including typed operation failures:

```text
["openvpn_lan_status_v1", local_agent_error, fixed_error_code,
 available, connected, cleanup_required, protection_retained,
 interface_luid_u64, native_authenticated, [private_ipv4_cidr, ...]]
```

Errors are existing bounded `LocalAgentError` values and exact allowlisted
code literals (`isSafeOpenVpnLanErrorCode`), including safe parser categories;
never dynamic error details, profile text, endpoints or credential values.
`None` requires an empty code, errors require a nonempty allowed code.
At most 32 routes are permitted, each a strict network-aligned RFC1918 IPv4
CIDR without ambiguous decimal notation, duplicate entries or hostnames.
Connected requires available, nonzero full `NET_LUID`, authenticated native
evidence, retained protection, at least one route and no pending cleanup.
Disconnected cannot claim native authentication; retained route/LUID cleanup
evidence is permitted. Cleanup failure can truthfully report failed physical
protection rather than falsely claiming the guard remains installed.

Mutation keys bind operation and complete request content inside the LAN
session. Replaying a key returns current state and never reconnects a stopped
instance; reusing a key with different content is rejected. Only a successful
LAN mutation is acknowledged through that session's ACK hook. A successful
connect remains tentative until the authenticated response-ID ACK is accepted:
lost/mismatched ACK or failed acknowledgement abandons only that dedicated
LAN connect and retains its protection. Rejected/conflicting commands do not
acknowledge a previous connection. Receipt loss after a successful ACK is
ambiguous, not a reason to tear down an acknowledged connection; status and
the same logical key reconcile it. Primary session/journal ACK hooks are
never used for these commands. Disconnect retains LAN protection; release is
an explicit separate user operation after verified cleanup.

Commands above the assigned extension range remain unassigned and fail closed.

## Active name-rule DNS state

Command `34` (`EgressHealth`) retains its null request payload and existing
response for legacy clients. With an empty idempotency key the client can
send the exact request payload `["name_rules_dns_v1"]`. A successful active
health snapshot then uses these six fields.

```text
["counter_health_v4", health, counter_identity, liveness, actual_exit_region,
 name_rules_dns_state]
```

The first five fields retain the `counter_health_v3` layout apart from the
tag. The final unsigned integer is 0 for unavailable (including rules off
and unsupported runtimes), 1 for active, 2 for paused with profile DNS and 3
for unavailable with Strict protection. A name-rule DNS state does not change
the tunnel health verdict. Legacy reads and reserve observations carry no
name-rule DNS state. A client falls back to the null request when the agent
does not support the extension.

## Standby egress proof diagnostics and refresh

Command `35` (`StandbyHealthProof`) accepts the existing CBOR null payload
and returns the existing five-element `standby_health_v2` response. A client
may opt into proof age using this exact two-element request payload with an
empty idempotency key.

```text
["standby_proof_age_v1", expected_reserve_identity_or_null]
```

An identity has the same shape as the full reserve identity in
`PromoteStandby` and requires both a nonzero generation and the full nonzero
interface LUID. A null identity reads the health and age. Supplying an
identity requests an asynchronous proof cycle only when the current owned
reserve matches that identity. The response is a health observation at the
time of the call. Subsequent health queries observe the finished cycle.

The opt-in response payload is this exact six-element array.

```text
["standby_health_v3", session_error, adapter_error_code, standby_status,
 reserve_health_or_null, last_successful_proof_age_milliseconds_or_null]
```

The four fields after the tag retain their v2 shapes. The final field is a
CBOR unsigned integer up to 32 bits, measured on the agent's monotonic
clock from the last successful egress proof for the owned reserve. Age zero
is valid. Age may be reported even after the latest cycle fails or the proof
is too old for promotion. A CBOR null represents an unavailable age, and
age must be null when reserve health is absent. The numeric missing-age
marker in local diagnostics has no special meaning on the wire.

Clients can also request the last proof error using this exact two-element
request and receive a seven-element response. The identity rules above apply.

```text
["standby_proof_diagnostics_v1", expected_reserve_identity_or_null]
["standby_health_v4", session_error, adapter_error_code, standby_status,
 reserve_health_or_null, last_successful_proof_age_milliseconds_or_null,
 last_proof_error]
```

The first six response fields retain the v3 shapes apart from the tag.
The last field is an unsigned 32-bit Windows system, Winsock, WinHTTP, or
Schannel error. Zero means the latest cycle succeeded or no error is
available. It must be zero when reserve health is absent. The age and error
describe the same owned reserve and may describe different cycles.

Clients can request the transport of the last successful reserve proof
using this two-element request and receive an eight-element response.

```text
["standby_proof_diagnostics_v2", expected_reserve_identity_or_null]
["standby_health_v5", session_error, adapter_error_code, standby_status,
 reserve_health_or_null, last_successful_proof_age_milliseconds_or_null,
 last_proof_error, proof_kind]
```

The first seven fields retain the v4 shapes apart from the tag. Proof kind
is a CBOR unsigned integer: 0 for unavailable, 1 for HTTPS, and 2 for
bound UDP DNS. A nonzero kind requires reserve health and proof age. The
kind and age refer to the same successful cycle. The latest error may
describe a later cycle.

Clients can fall back through the v4 and v3 requests to a null-payload
read when the agent rejects an opt-in shape. Each opt-in request can
schedule an on-demand proof with a matching reserve identity.

## Upgrade and acceptance

Protocol v5 envelopes are incompatible with v6, including schema-1 envelopes:
the protocol version and explicit validity-presence tag are authenticated.
Upgrade requires disconnected client/agent deployment and reissued v6
envelopes. Relabelling old ciphertext or accepting a six-field journal as a
seven-field stage is forbidden.

Wire, crypto and deterministic runtime tests establish repository behavior.
Installer/signing, device permissions, native clocks under suspend/resume,
real tunnel cleanup, packet and leak tests, independent control-plane
issuance and deployed TLS remain separate production acceptance evidence.


## Optional local inverse site routing — command `36`

`SplitTunnelCapabilities` (`36`) is read-only, has null request payload and
an empty idempotency key. Its exact successful response payload is
`["inverse_split_capabilities_v1", available_bool]`. Legacy capability arrays
are unchanged. A missing, malformed, negative or unknown-command reply grants
no permission. Clients query this command before an Include Connect, Prepare,
or standalone policy update. The service independently refuses Include unless
its persistent owner policy, DNS classifier, routing and no-leak guard are
configured and ready; the configuration defaults to unavailable.

The existing atomic `connect_policy_v1` / `prepare_policy_v1` wrapper carries
one policy. Off/Exclude keep their exact `[mode, ipv4_prefixes]` representation.
Include (`mode = 2`) has the exact representation:

```text
[2, [[ipv4_u32_host_order, prefix_length_1_to_32], ...],
    [[ipv6_binary_16_network_order, prefix_length_1_to_128], ...],
    [canonical_domain_suffix, ...]]
```

All IP prefixes are network-aligned; duplicate/overlapping prefixes in either
family are rejected. Include also refuses any overlap with localhost, link-local,
multicast and system-reserved ranges, including wide CIDRs. Explicit private IPv4
and IPv6 ULA selectors remain allowed. Domain suffixes are lowercase ASCII/ACE DNS labels (1–63
bytes each, at most 253 total), without wildcard, trailing dot, port, scheme or
numeric-only final label. A suffix matches its apex and subdomains on a label
boundary. Duplicate and nested suffixes are rejected. Single-label private DNS
names are accepted. There are at most 256 selectors in total and 128 domains.
Empty Include is intentional: every PC destination stays direct. An Exclude
policy cannot carry IPv6 or domain fields; an Include policy cannot also carry
an exclusion list. A conflicting retained inverse policy requires explicit Off
before a later Exclude Connect.

Command `13` (`SetSplitTunnelPolicy`) accepts the same exact policy shape, with
an empty idempotency key. In a capable Windows service it updates the local
owner-bound Include policy or explicitly disables it with Off while disconnected;
legacy services refuse it. The update, persisted selector snapshot and native
block guard succeed together or the command fails. Connect revalidates and
applies the policy before starting a tunnel. Include Connect/Prepare also require
a matching trusted staged candidate using a WireGuard, AmneziaWG, Xray or Hy2
engine; OpenVPN and unknown engines are explicitly refused. Prepare cannot replace the active
policy and must match its owner and selector snapshot. The inverse capability
is local and has no account or premium requirement.

## Optional local application routing — command `37`

`ApplicationSplitTunnelCapabilities` (`37`) is a read-only identity-scope
extension with an empty idempotency key. The legacy null request payload returns
`["application_split_capabilities_v1", available_bool]`. A client may request
`["application_split_protocols_v1"]` to receive the same response with a third
field containing a bounded, unique array of canonical protocol codes. Clients
retry with a null payload on earlier agents. The legacy boolean grants only the
original Xray protocols. `wg_adaptive`, `amneziawg` and the canonical Hysteria 2
codes require an explicit per-protocol grant.
A valid false response
establishes the modern extension grammar but grants no routing capability;
unknown/malformed/absent responses establish neither. Readiness requires the
patched Xray component and healthy durable/native policy. Modern explicit Off
repair remains possible when readiness is false.

With application policy enabled on Windows, `wg_adaptive`, `amneziawg` and
Hysteria 2 use the pinned capture runtime. AmneziaWG uses the AmneziaWG-Go
device and preserves every obfuscation field accepted by the signed V1/V2
schema. Agents without the AmneziaWG capture grant return
`ApplicationSplitAmneziaWireGuardUnsupported` (error 12).

Legacy no-application Off/Exclude/Include encodings above retain their bytes.
When application mode is active, append one exact element to that policy:

```text
["applications_v1", application_mode_1_or_2, [canonical_full_exe_path_utf8, ...]]
```

The application mode must equal the overall direction. There are at most100
paths, each at most1024 BMP UTF-16 units and4096 UTF-8 bytes. Drive letter is
uppercase, separators are backslashes, and the final name ends in `.exe`.
Case-insensitive duplicates, malformed UTF-8, surrogates, UNC/device names,
traversal, ADS, variables, command lines, wildcards and reserved DOS components
are rejected. Native admission additionally requires the original long final
file path, refusing short-name and reparse aliases. Paths identify executable
locations, without automatic children/helpers or Microsoft Store packages.

An empty active list is intentional: Include selects no programs; Exclude
exempts no programs. Exclude without site prefixes is valid only when app mode
is active. In Include, sites/IPs and applications combine with OR. In Exclude,
either bypass selector exempts a flow. Opposing directions are invalid.

Explicit application-aware command13 uses
`["application_policy_v1", policy]`, including explicit release to Off or a
remaining site-only policy. Its decoded marker distinguishes it from legacy
standalone Set; a legacy Set/implicit Connect can never release retained app
protection. New clients negotiate extension grammar before wrapping an Off for
an old inverse-only service. Connect and Prepare keep their atomic policy
wrappers, independently require an admitted exact policy and support only
VLESS/VMess/Trojan/Shadowsocks Xray candidates for app mode. WG/AWG, Hy2,
OpenVPN and unknown engines refuse it before starting a child.

The authenticated service durably saves owner and selectors and atomically
protects application+site identities before acknowledgement. Disconnect,
closing the GUI, or ordinary protection-mode changes do not release them.
Changing an active executable list/direction requires disconnected VPN.
The function is local and free, with no server entitlement, API or DB change.

The Xray internal dynamic routing snapshot is machine-private state, never an
IPC/profile field. It contains only selected/learned/DNS/authorized-probe IP
prefixes and is published before any DNS/probe acknowledgement. Full-capture
routes never become selected prefixes. Snapshot or process-identity failure
conservatively chooses VPN. Shared Windows DNS is infrastructure and cannot
attribute a query to its originating application.

## Optional device routing rules

Rules mode uses one tagged extension and excludes site selectors. Connect,
Prepare and Set carry the same policy representation. Windows Xray capture
can keep a previously admitted application-only Include or Exclude policy
alongside the rules extension. The rules take precedence while enabled.

```text
[0, [], ["routing_rules_v1", final_action, [rule, ...]]]
rule = [action, domain_matchers, ip_matchers, optional_network]
```

Actions are `1=direct`, `2=proxy` and `3=block`. The final action is Direct
or Proxy. The optional network is an unsigned integer, `0=any`, `1=tcp`,
or `2=udp`. An omitted network is Any, and Any is encoded in that legacy
three-element form. Older agents refuse four-element rules. Invalid values
or surplus fields invalidate the request. The client sends enabled rules
only, in evaluation order.

Windows command 42 (`LiveRoutingRulesCapabilities`) takes a null payload and
an empty idempotency key. Its successful response payload is
`["live_routing_rules_capabilities_v1", available]`, where `available` is
a boolean. Older agents can close the optional query as an unknown command.
The base capability payload and standalone Set request format are unchanged.

With the capability, an authenticated session owner can replace or disable
the rules through command 13 without replacing the active tunnel. The agent
serializes the application with Prepare and Promote, updates the standing
reserve, and acknowledges after the dataplane and durable policy agree.
The two appended errors are `13=routing_rules_apply_failed` for a refused
update with the previous policy retained, and `14=routing_rules_rollback_failed`
when previous state could not be verified.
