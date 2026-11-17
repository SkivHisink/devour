# Optional local agent egress proof extension

This extension retains protocol version 6 and every existing capability,
session-health, counter-health and standby-health payload shape. The production
Windows client explicitly opts into negotiation; legacy consumers keep their
existing request sequence.

## Negotiation and commands

All three commands are authenticated, read-only requests with the existing
context, an empty idempotency key and a null payload:

| Command | Number | Response payload |
| --- | --- | --- |
| EgressProofCapabilities | 33 | `["egress_proof_capabilities_v1", available: bool]` |
| EgressHealth | 34 | Counter health with optional egress proof |
| StandbyHealthProof | 35 | Standby health with independent path proof |

The service advertises availability only when its native session and health
interface are configured. A missing capability, unsupported command or old
service closing the connection leaves the client on commands 30 and 16. No
independent DNS/HTTPS proof can be inferred from legacy standby health.

The new commands use the same principal, generation and read admission rules
as their legacy health counterparts. They grant no new mutation capability.

## Health response payloads

For a successful snapshot, command 34 uses:

```text
["counter_health_v3",
 legacy_health_payload,
 [counter_provenance, counter_epoch_bytes],
 [peer_statistics_available: bool, handshake_age_bucket: uint(0..4), probe_fresh: bool],
 actual_exit_region: string]
```

The legacy health payload remains the exact twelve-field `health` array. A
typed failure without a snapshot retains the existing counter-health error
payload. Legacy counter-health versions remain decodable.

Command 35 uses:

```text
["standby_health_v2", session_error, adapter_error_code,
 standby_status_payload, counter_health_v3_payload_or_null]
```

The nested snapshot preserves native counter identity and the exact reserve's
DNS/HTTPS freshness. It is validated again against the reserve identity before
the controller can promote that reserve. Authentication, handshake and traffic
counters alone do not establish internet reachability.

`actual_exit_region` is empty or exactly two lowercase ASCII letters. A
nonempty region requires `probe_fresh`, DNS health and HTTPS health. The native
producer additionally requires its optional operator probe's fresh, bound,
authenticated 204 response. Public connectivity endpoints do not establish an
operator's actual exit country. Unknown country never changes tunnel health.

Only explicitly negotiated responses use the new tags. The legacy commands
retain their old tags and shapes even when the service internally has more
evidence.

## Optional staged operator endpoint

A client with a negotiated capability may append an eighth field to the
existing seven-field stage payload:

```text
[authorized_https_origin, leaf_sha256_hex_or_empty, spki_sha256_hex_or_empty]
```

The origin comes from the currently authorized enrollment API origin or a
verified signed API endpoint, with the corresponding public TLS pins. It is an
HTTPS authority only, with an optional canonical port; credentials, paths,
queries and fragments are rejected. The native request path is fixed to
`/v1/egress-probe`. No user token or credential is sent.

The optional endpoint is separate from the two independent connectivity
origins. Its failure or an absent `X-Devour-Exit-Region` header produces unknown
country and does not count as a connectivity failure. The native probe must use
the exact tunnel or owned engine proxy and verify the authorized origin and
TLS policy. Redirects and arbitrary response text cannot supply country.

The selected authorized origin must support TCP HTTPS and actually traverse the
service exit. Adaptive routing sends Russian destinations directly at the
entry. An API door in that direct destination set therefore observes an entry
source, cannot establish an exit country, and must leave country unknown. The
operator must publish/select an appropriate authorized API door outside that
direct set before enabling this presentation in a deployment. Until then the
default is unknown country. The probe does not force Russian traffic through
service exits or infer country from a device preference. An H3-only door also
leaves this optional TCP observation unknown.

The stage digest includes the optional field. Existing manifest version and
idempotency rules are unchanged. If a pre-upgrade journal already holds this
same manifest without the optional field, activation retries the exact legacy
stage request. Country remains unknown until the next signed manifest can be
staged; the old journal is never silently rewritten.

The Home screen preserves the chosen device exit and shows a temporary country
only while fresh authoritative evidence differs from that choice. Disconnect,
failed or stale evidence, a matching region and an unknown ISO country remove
the caption. The selected device exit is never overwritten by this telemetry.
