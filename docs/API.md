# Devour Client API — operator specification

Revision: **2026-10-22**. This document describes the Devour client protocol.
It describes the implemented protocol and makes no claim that any external
service has been verified.

This document is for VPN operators who want to issue access through their own
API and use the Devour application. An operator's Telegram bot, database, and
internal method for creating VPN peers may differ from those of the reference
server.
HTTP responses, signatures, encryption, and operation behavior MUST be
compatible.

All addresses in the examples are illustrative. `api.operator.example`,
`entry.operator.example`, and `192.0.2.10` are not service addresses. Values such
as `<...>` are placeholders. They are not keys, tokens, signatures, or
ready-to-send requests.

## Contents

1. [Minimum implementation and compatibility boundaries](#minimum)
2. [Transport, headers, and formats](#transport)
3. [Complete route list](#routes)
4. [Bootstrap and access key](#bootstrap)
5. [DPoP and idempotency](#auth)
6. [Device enrollment and session](#enrollment)
7. [Catalog and public configuration](#catalog)
8. [Signatures and profile](#manifest)
9. [Configuration encryption and CBOR](#envelope)
10. [Profile retrieval, renewal, and recovery](#renewal)
11. [Exit selection and subscription](#subscription)
12. [Devices, pairing, and diagnostics](#devices)
13. [Settings, notices, and updates](#metadata)
14. [Additional transport and ruleset resources](#extensions)
15. [Errors, versions, and compatibility checks](#errors)
16. [Source and standards map](#sources)

<a id="minimum"></a>
## 1. Minimum implementation and compatibility boundaries

Ordinary activation and subsequent connection require the following:

- bootstrap: issuing a v2 access key with API addresses;
- `POST /v1/enrollment/challenge`, `POST /v1/enrollment/complete`;
- `POST /v1/session/refresh`, `GET /v1/profile`;
- a valid profile signature and HPKE envelopes for the installed agent;
- `POST /v1/profile/reconcile` for recovery and
  `DELETE /v1/devices/{device_id}` to revoke the current device;
- handling errors, retries, subscription expiry, and access revocation.

Operators SHOULD provide `GET /healthz` with `200 application/json` and
`{"ok":true}` for the origin probe. This handler is optional. The current probe
also accepts any TLS-authenticated `4xx` as evidence that the origin is
reachable. It does not parse the `200` body
(`client:src/client/QtNetworkClientApi.cpp:1084`).

Operators SHOULD publish a signed `GET /v1/catalog` to advertise their
capabilities. In the current client, the absence of the optional catalog alone
MUST NOT prevent the API reachability check. Subscription, device listing,
pairing, notices, policy, exit selection, and extended transport and ruleset
features are described separately. If a capability is unavailable, return the
defined `404` in place of a successful response with invented fields.

**Trust in the operator MUST be configured in advance.** The access key sets
the origin without authorizing a new signing key. A configured client uses the
current and optional next Ed25519 keys from the build, along with the TLS trust
settings. Running your own operator service currently requires a client with
the authorized public keys and TLS settings. The `/v1/public-configuration`
response does not enroll arbitrary operators automatically. Entering another
operator's key into an already released binary does not by itself guarantee
compatibility.

Set the public build parameters
`DEVOUR_MANIFEST_SIGNING_KEY_ID`, `DEVOUR_MANIFEST_SIGNING_PUBLIC_KEY_HEX`,
and the optional `DEVOUR_MANIFEST_NEXT_SIGNING_KEY_ID` and
`DEVOUR_MANIFEST_NEXT_SIGNING_PUBLIC_KEY_HEX`. The private signing key stays
with the operator. VPN node addresses are delivered in profiles and are never
embedded in the application.

Product rules:

- protocol selection applies to the **entry**. A device's selected exit applies
  to all of its protocols;
- adaptive mode routes Russian destinations directly from the entry node;
- the server checks the plan, Premium status, quotas, and allowed routes;
- Russian is the primary localization. A missing translation does not change
  authorization;
- a profile requires at least two supported candidates from different fault
  domains. Duplicating one node under two names provides no real fault tolerance.

<a id="transport"></a>
## 2. Transport, headers, and formats

### 2.1 Origin and HTTPS

The origin is `https://host[:port]`, with no userinfo, query, or fragment.
The paths below are appended to the origin. HTTP without TLS is allowed only
in special local tests. The client does not follow API redirects. A server
behind a TLS proxy MUST verify DPoP against the trusted external origin. It
MUST NOT use the internal HTTP address or trust a header from an arbitrary
proxy.

HTTPS/TCP is supported, as is HTTP/3 via the UDP helper when enabled in the
build. The API uses the same HTTP protocol and needs no special JSON-over-UDP
server. Build settings select TLS and CA/SPKI/leaf checks. Origin changes are
coordinated with DPoP signing. On fallback, the client does not accept a new
pin from an untrusted peer. TCP uses TLS 1.2 or later.

The client does not use cookies, automatic HTTP authentication, or the ordinary
HTTP cache. It requests `Accept-Encoding: identity`. The reference server sets
`Cache-Control: no-store` on ordinary API responses. The application's locally
verified cryptographic cache is a separate mechanism.

### 2.2 Headers

| Header | Rule |
|---|---|
| `X-Request-ID` | Canonical lowercase UUID on API requests. The response returns the same UUID. Duplicate or inconsistent values are invalid. |
| `Content-Type` | Exactly `application/json` for a JSON request body. The reference server rejects the `charset` parameter. A bodyless GET does not require this header. |
| `Accept` | Usually `application/json`. For a profile, `application/vnd.devour.profile+json`. |
| `Authorization` | `DPoP <access_token>` on session requests. `Bearer` is invalid. Enrollment/refresh/pairing follow the rules below. |
| `DPoP` | Compact JWS with proof of key possession, at most 4096 characters. |
| `Idempotency-Key` | 16–128 characters from `[A-Za-z0-9._:-]` for mutations. Reuse it for retries of the same operation. GET does not require it. |
| `If-None-Match` | Only for resources that support conditional reads. Send the previously accepted ETag. |
| `Date` | The server SHOULD send accurate HTTP time. The client uses it for a bounded session lease. It does not replace the profile signature. |
| `Retry-After` | Seconds for a temporary failure. The client also supports HTTP-date. Scheduling is capped at 86400 seconds. |
| `X-Devour-Client-Version` | Current binary version `major.minor.patch` on catalog/profile/exits. This header is not proof of authorization. |
| `X-Devour-Profile-Boot-ID` | 64 lowercase hex characters from the local agent. Send it with the next header when issuing schema2. |
| `X-Devour-Profile-Boot-Elapsed-Ms` | Decimal uint64 from the same agent sample. |
| `X-Devour-Profile-Refresh` | Value `required`, only with `X-Devour-Profile-Min-Version`. |
| `X-Devour-Profile-Min-Version` | Positive uint64 requiring a profile update. It grants no right to choose an arbitrary version. |
| `X-RB-Subscription-Schema` | `2` selects a signed subscription. Omission or `1` selects legacy schema1. |

The server also recognizes `X-RB-Profile-Capabilities: partial-renewal-v1`.
The current `QtNetworkClientApi` does not advertise this capability. Do not
require it or automatically send an extended response to an older client.
Transport and ruleset have separate capability headers. X-Devour-Client-Version
selects the exits format as described below.
The `User-Agent` string historically contains `Devour/0.1 ClientApi/1`.
Use the explicit version to determine capabilities and ignore this literal.

### 2.3 JSON and limits

- Use UTF-8 JSON with a top-level object. Duplicate keys, NaN/Infinity, extra
  fields in strict models, and invalid types are rejected. Do not replace an
  integer with a string. The server request parser limits JSON depth to 16.
- Timestamps in signed documents use `YYYY-MM-DDTHH:MM:SSZ`, UTC seconds with
  no fractional part.
- Send canonical lowercase UUIDs with hyphens.
- The API prohibits a query string except for the exact
  `/v1/notices?locale=ru|en|zh|fr|de`. Additional parameters are disallowed.
- Baseline client limits are 64 KiB for a request, 1 MiB for a response, 16 KiB
  for an error, 32 KiB for response headers, and 32 for JSON depth. Some
  resources have lower limits. The profile parser has a separate limit of
  5 MiB and a depth of 8. The HTTP transport limit still applies.
- The ordinary client deadline is 15 seconds. Enrollment/pairing completion
  and exit selection have up to 30 seconds within the overall operation
  deadline. Long-running work MUST resume safely on retry without creating
  duplicate peers.

<a id="routes"></a>
## 3. Complete route list

**session** means Authorization + proof using the device key with `ath`.
**device** means proof using the device key without an access token.
**key/code** means one of the enrollment authorization methods.
`I` indicates a required `Idempotency-Key`. Public `/v1` requests also send
`X-Request-ID`. `200/304` indicates support for conditional reads.

| Method and path | Authorization | I | Success / purpose |
|---|---|---|---|
| `GET /healthz` | public | — | `200`, origin reachability check |
| `GET /v1/catalog` | public | — | `200`, signed catalog |
| `GET /v1/public-configuration` | public | — | `200`, untrusted information for operator comparison |
| `POST /v1/enrollment/challenge` | key/code | yes | `200`, challenge + nonce |
| `POST /v1/enrollment/complete` | device + challenge nonce | yes | `200`, session + signed profile |
| `POST /v1/session/refresh` | device + refresh in body | yes | `200`, rotated session |
| `GET /v1/profile` | session | — | `200/304`, profile |
| `POST /v1/profile/reconcile` | session | yes | `202`, operation accepted |
| `DELETE /v1/devices/{device_id}` | current device session | yes | `200`, own device revoked |
| `GET /v1/subscription` | session | — | `200`, schema1; `200/304`, schema2 |
| `GET /v1/exits` | session | — | `200`, current exit and alternatives |
| `POST /v1/exits` | session | client sends it* | `200`, resulting exit selection |
| `GET /v1/locations` | session | — | `200/304`, signed locations |
| `GET /v1/devices` | session | — | `200/304`, signed device list |
| `PATCH /v1/devices/{device_id}` | account session | yes | `200`, updated signed list |
| `POST /v1/devices/{device_id}/revoke` | account session | yes | `202`, signed operation to revoke another device |
| `GET /v1/status` | session | — | `200/304`, aggregate service status |
| `POST /v1/diagnostics` | session + consent | yes | `201`, signed receipt |
| `POST /v1/pairing/claim` | device + binding nonce | yes | `200`, signed pairing state |
| `GET /v1/pairing/{pairing_id}` | device + pairing nonce | — | `200/304`, signed state |
| `POST /v1/pairing/{pairing_id}/complete` | device + pairing nonce | yes | `200`, session/profile and signed receipt |
| `GET /v1/client-config` | session | — | `200/304`, operator policy |
| `GET /v1/notices` | session | — | `200/304`, notices for the selected locale |
| `GET /v1/transport-policy` | session + capability | — | `200/304`, transport policy |
| `GET /v1/transport-control` | session + capability | — | `200/304`, transport control |
| `GET /v1/rulesets/{name}` | session + capability | — | `200/304`, signed ruleset metadata |
| `GET /ruleset-assets/{digest}` | session | — | `200/304`, verifiable binary resource |

`GET /readyz` and `GET /internal/metrics` exist for operating the reference
server and are outside the application protocol. Do not expose monitoring as
an alternative way to authorize the client.

`client_api/contracts/client-api.openapi.json` reflects an earlier baseline
contract and omits some rows in this table.

*For `POST /v1/exits`, the client generates an Idempotency-Key, but the current
server neither requires nor uses it. Setting the same exit again MUST be safe
by the semantics of the operation itself. This is an exception to the general
journal for idempotent mutations.

<a id="bootstrap"></a>
## 4. Bootstrap and access key

### 4.1 Printable v2 key

The key contains 128 random bits and one or two IPv4 origins. Fields are in
order, most significant bits first:

```text
marker 10 (2 bits)
secret (128 bits)
endpoint[0] = IPv4 (32 bits) || port (16 bits)
[endpoint[1] = IPv4 (32 bits) || port (16 bits)]
CRC (20 bits)
zero padding to a multiple of 5 bits
```

The Crockford alphabet is `0123456789ABCDEFGHJKMNPQRSTVWXYZ`.
One endpoint yields exactly 40 characters and two yield 50. For printing,
separate groups of four with `-` (49/62 characters including separators).
The parser is case-insensitive, recognizes `O→0`, `I→1`, and `L→1`, and rejects
`U`. Separators `-`, space, tab, CR, and LF are removed before decoding.

CRC-20K/3.3 uses width=20, polynomial=`0x9BDF3`, init=0, xorout=0, and no
reflection. It covers all preceding marker/secret/endpoints bits. For each
bit, compute `feedback = top_bit(remainder) XOR input_bit`, shift remainder
left, constrain it to 20 bits, and XOR it with polynomial if feedback=1.
Trailing padding MUST be zero.

An endpoint decodes to `https://IPv4:port`, including an explicit `:443`.
Port 0, `0.0.0.0`, `255.255.255.255`, and two identical origins MUST NOT be
encoded. This bootstrap format cannot represent DNS names or IPv6. Subsequent
signed API policy MAY specify HTTPS origins with DNS names.

The server still recognizes the old 28-character format for migration. The
current client returns `LegacyFormat` for it, which does not imply support
for activation with the old key format.

### 4.2 Derived values

```text
H(domain, secret) = SHA256(ASCII(domain) || 0x00 || secret)
access_key_id = lowercase_hex(first16(H("devour.access-key.id.v1", secret)))
access_signing_seed = H("devour.access-key.sign.v1", secret)
access_verifier_x = base64url_no_padding(Ed25519PublicKey(access_signing_seed))
```

The operator stores the identifier and public verifier bound to account
entitlements. The printable key is never sent to the API. Changing the
origins while retaining the secret does not change the key's identity.
Device keys and the access key are distinct.

Nonce proof for a challenge with `access_key_id`:

```text
base64url_no_padding(SHA256(
  ASCII("devour.access-key.bind.v1")
  || 0x00 || UTF8(device_signing_jwk.x)
  || 0x00 || UTF8(encryption_key_id)
  || 0x00 || UTF8(platform)
  || 0x00 || UTF8(app_version)))
```

<a id="auth"></a>
## 5. DPoP and idempotency

### 5.1 Request signature

The mechanism is based on [DPoP, RFC 9449](https://www.rfc-editor.org/rfc/rfc9449).
This is the application's specific DPoP profile and does not constitute a full
OAuth authorization server.
A compact JWS has three unpadded base64url parts separated by periods.

The protected header has exactly this shape, with `x` holding the 32 public
Ed25519 bytes:

```json
{"alg":"EdDSA","jwk":{"crv":"Ed25519","kty":"OKP","x":"<base64url public key>"},"typ":"dpop+jwt"}
```

Required claims are `htm` (exact HTTP method), `htu` (external HTTPS origin
+ path, without query), `iat` (integer Unix seconds), and `jti` (fresh canonical
UUID). Additional allowed claims are `nonce` and `ath`. Extra header/claim
fields, other algorithms, and other key types are unsupported.

- Each new HTTP request gets a fresh proof and `jti`. The server maintains
  replay protection, including across requests from different allowed origins.
- The reference server allows ±300 seconds of clock skew. On a properly bound
  `clock_skew` response, the client MAY correct its time estimate and generate
  a fresh proof.
- For a session request, `ath = base64url_no_padding(SHA256(ASCII(access_token)))`.
- Refresh is signed with the device key **without `ath` or `nonce`**. The
  credential is sent in the body and the server binds it to the device.
- Enrollment completion uses the device key and the challenge nonce, without
  `ath`.
- An access key challenge is signed with the **access key** and contains the
  binding nonce from section 4. The submitted device JWK is for the future
  session.
- A challenge using a one-time enrollment code does not require DPoP.
  Completion still proves possession of the device key.
- Pairing uses its own nonces. See section 12.

The device thumbprint is SHA256 of compact JSON with sorted keys,
`{"crv":"Ed25519","kty":"OKP","x":"..."}`, encoded as unpadded base64url.
The Authorization header is bound to the same device and public key.
An origin change requires a fresh proof with a new `htu`. The previous proof
MUST NOT be replayed.

### 5.2 Mutation retries

On timeout, it is unknown whether the server created the device, peer, or
operation. A retry MUST use the original `Idempotency-Key` and a semantically
identical body, with a new proof, `jti`, and request ID. Store the result and
operation binding durably. A single operation MUST NOT allocate duplicate
resources.

Reusing an idempotency key with a different body returns
`409 idempotency_conflict`. An operation still in progress MAY return
`409 request_in_progress` with a delay.
Temporary provisioning/recovery errors do not authorize a new operation.
Changing the origin MUST NOT create a new logical mutation either.

Idempotency does not mean replaying old secrets indefinitely. On a retry of an
enrollment/session operation, the server rechecks the validity of the device,
entitlements, and refresh family before replaying the response.
If another operation has superseded the successful result, the server returns
`409 stale_operation`. Recovering the current result MAY update the access
token. A used or revoked refresh credential MUST NOT be returned as valid.

<a id="enrollment"></a>
## 6. Device enrollment and session

### 6.1 `POST /v1/enrollment/challenge`

The body contains exactly one of `access_key_id` or `enrollment_code`, plus all
common fields:

| Field | Value / constraint |
|---|---|
| `access_key_id` | 32 lowercase hex characters, with an access key proof |
| `enrollment_code` | Alternative: 8–64 characters from `[A-Z0-9-]`, one-time grant |
| `device_signing_jwk` | `{kty:"OKP", crv:"Ed25519", x:<43 base64url chars>}` |
| `device_encryption_public_key` | 32 X25519 bytes, 43 unpadded base64url characters |
| `encryption_key_id` | `x25519-` + first 56 lowercase hex characters of SHA256(raw encryption public key) |
| `platform` | `windows`, `macos`, `linux`. Mobile is not yet accepted in this model |
| `app_version` | `major.minor.patch` |

Do not send the absent alternative credential as a string or null. Use only
the selected field. Do not send private device keys.
On Windows, the agent owns the encryption identity. The GUI receives the
public part.

Schematic request:

```json
{
  "access_key_id":"<32 lowercase hex>",
  "device_signing_jwk":{"kty":"OKP","crv":"Ed25519","x":"<43 base64url chars>"},
  "device_encryption_public_key":"<43 base64url chars>",
  "encryption_key_id":"x25519-<56 lowercase hex>",
  "platform":"windows",
  "app_version":"0.4.2"
}
```

Success is `200 application/json` with fields `challenge_id` (UUID),
`nonce` (22–128 `[A-Za-z0-9_-]` characters), and `expires_at` and `server_time`
(both UTC timestamps).
The server binds the challenge to the exact keys, platform, version, and
entitlements of the issued grant. Valid key syntax alone is insufficient.

### 6.2 `POST /v1/enrollment/complete`

The body is `{"challenge_id":"<UUID>"}`. The proof is signed with the device key
and includes the issued nonce. For schema2, include both profile-boot headers.
The server verifies current entitlements and creates candidate configurations.

Success is `200 application/json` with the following required fields:

| Field | Meaning |
|---|---|
| `token_type` | Exactly `DPoP` |
| `access_token` | Opaque ASCII string of 32–4096 characters |
| `access_expires_at` | UTC timestamp |
| `refresh_credential` | Opaque ASCII string of 32–2048 characters |
| `refresh_family_id` | Rotation family UUID |
| `device_id` | Enrolled device UUID |
| `profile_id` | Device profile UUID |
| `encryption_key_id` | The same recipient registered on challenge |
| `signed_manifest` | Signed profile as a JSON object, not a JSON string |

The client verifies the signature and the manifest's binding to the device and
recipient before activation. HTTP 200 with an unverifiable profile does not
indicate a successful connection.

### 6.3 `POST /v1/session/refresh`

The body is `{"device_id":"<UUID>","refresh_credential":"<opaque value>"}`.
No Authorization access token is required. The proof uses the device key
without `ath`/`nonce`.
The response returns only the five session fields from the table above,
without the manifest or device ID.
A successful refresh rotates the refresh credential and issues a new access
token.

Retry a successful operation with its original Idempotency-Key. Reusing a used
refresh credential in a different operation is a rotation violation that MAY
revoke the family. Access token expiry MUST NOT require the user to enter the
key again while the refresh credential and entitlements remain valid.
The operator sets the exact TTLs. The client MUST NOT infer them from token
length.

<a id="catalog"></a>
## 7. Catalog and public configuration

`GET /v1/catalog` returns a signed object with the exact fields:

```text
schema: 1
issued_at, expires_at: UTC timestamps
minimum_client_version: major.minor.patch
protocols: 1..64 unique protocol codes
signature: signature object using devour-json-v1
```

Compatible codes match `[a-z0-9][a-z0-9_-]{1,63}`. The producer sorts them.
The public names are wireguard/amneziawg/xray/hysteria2/openvpn. They do not
always match candidate.protocol values (see the table in section 9.3).
The producer allows a lifetime of 1–86400 seconds, but **this client requires
at most 3600 seconds**, issued_at≤now+300s and now<expires_at. The producer
default is 300 seconds.
For rollback protection, the catalog uses issued_at in Unix seconds as the
version. Changed unsigned content MUST have a later issued_at, even if both
publications occurred in the same second. An earlier time is a rollback. The
same issued_at with a different unsigned hash is a conflict.
A code's presence in the catalog neither installs an adapter nor grants VPN
access. The signed profile for the specific device authorizes connection. Do
not publish candidates for a new protocol to an older client without checking
its capabilities.

Schema [client-catalog.schema.json](../contracts/client-catalog.schema.json).

`GET /v1/public-configuration` has the following shape:

```text
schema: 1
kind: "devour-public-configuration"
origins: 1..4 unique HTTPS origins
manifest: {schema, local_agent_protocol_version, minimum_client_version, epoch}
signing: {alg:"ed25519", key_id, public_key_hex}
```

`public_key_hex` is the public Ed25519 key as 64 lowercase hex characters.
For schema1, epoch=0. For schema2, protocol=6 and epoch≥1. This response has
**no application-level signature**, and the reported public key is
informational. HTTPS verification **does not authorize** replacement of trust
anchors. The response is intended for comparison and configuration over an
independent trusted channel. See the schema
[public-configuration.schema.json](../contracts/public-configuration.schema.json).

<a id="manifest"></a>
## 8. Signatures and profile

### 8.1 Bytes to sign

The signature for schema1 profiles and ordinary signed resources has this
shape:

```json
{
  "alg":"ed25519",
  "canonicalization":"devour-json-v1",
  "key_id":"operator-current",
  "value":"<standard padded Base64 of 64 signature bytes>"
}
```

For schema2 profiles, the canonicalization string is `devour-json-v2`. The
algorithm is as follows:

1. Remove the **entire** top-level `signature` field.
2. Recursively sort object keys lexicographically, preserving array order.
   Serialize without spaces or line breaks, with `,` and `:` as separators.
3. Produce UTF-8 bytes with no NaN/Infinity, BOM, or trailing LF.
4. Sign with pure Ed25519 without prehashing or an additional domain prefix.
5. Encode the 64 signature bytes in **standard Base64 with padding**, exactly
   88 characters ending in `==`. `key_id` is an authorized identifier of 1–64
   characters matching `[a-z0-9][a-z0-9._-]*`.

Equivalent Python serialization for a valid document:

```python
json.dumps(unsigned, ensure_ascii=False, allow_nan=False,
           sort_keys=True, separators=(",", ":")).encode("utf-8")
```

This is Devour's own canonicalization and makes no claim to use JCS.
The reference Python signer also requires ASCII output. The safe compatible
character set for manifest text fields is therefore ASCII, although the C++
parser allows UTF-8 in `display_name`/`city`. New signed resources carry
human-readable text as `*_b64` (UTF-8 within standard Base64).
Adding arbitrary fields to signed objects is an incompatible extension.
Strict parsers may reject the document.

### 8.2 Common profile fields

| Field | Constraint |
|---|---|
| `schema` | 1 or 2. The current configured client accepts both |
| `profile_id`, `device_id` | UUIDs of the profile and recipient. They MUST match enrollment |
| `version` | Monotonic profile content version, integer 1..2^63−1 |
| `issued_at` | UTC timestamp |
| `min_client_version` | Three numeric components, each fitting in uint32 |
| `strategy` | `auto`, `stable`, `manual` |
| `exit_policy` | Exactly `{region, server_managed_failover:true}`. region matches `[a-z0-9][a-z0-9-]{1, 31}` |
| `failover` | Policy from the table below |
| `candidates` | 2–40 candidates with unique candidate_id values |
| `signature` | Signature of the entire object without this field |

`failover` has exactly six fields:

| Field | Value |
|---|---|
| `failure_threshold` | integer 1..10 |
| `connect_grace_sec` | integer 5..120 |
| `candidate_cooldown_sec` | integer 10..3600 |
| `minimum_dwell_sec` | integer 0..3600 |
| `max_switches_per_15m` | integer 1..30 |
| `preempt_to_primary` | boolean |

Each candidate contains the following fields:

| Field | Constraint |
|---|---|
| `candidate_id` | UUID |
| `entry_code` | `[a-z0-9][a-z0-9_-]{1, 31}`. Logical entry identifier |
| `fault_domain` | `[a-z0-9][a-z0-9._/-]{0, 63}`. Fault domain |
| `protocol` | `[a-z0-9][a-z0-9_-]{1, 63}`. Installed adapter code |
| `priority` | integer 0..1000. Lower numbers are preferred in the initial sort. Last-good policy MAY change the order |
| `transport` | `udp`, `udp-quic`, `tcp`, `tcp-tls` |
| `probe_policy` | `tunnel-native+https204` or `tunnel-native+https204+connectivity-only` |
| `config_envelope` | HPKE envelope from section 9 |
| `display_name`, `city` | Optional display-only strings of 1–64 code points, without C0/DEL |
| `country_code` | Optional operator-supplied entry country as a lowercase ISO 3166-1 alpha-2 code |
| `ping_host` | Optional public ping target for this entry as a bare DNS name or IP literal |

Operators may include `country_code` and `ping_host` when the client reports
version 0.6.3 or newer. These fields do not affect tunnel selection or routing.

The signature is verified **before** unsupported protocols are excluded.
The device ID and recipient of every envelope, including those for
unsupported candidates, MUST be correct. After filtering, candidates from at
least **two** distinct fault domains are required. One usable candidate does
not satisfy this contract.

Stored schemas:
[profile-manifest.schema.json](../contracts/profile-manifest.schema.json),
[profile-manifest-v2.schema.json](../contracts/profile-manifest-v2.schema.json).
**Known client JSON Schema lag:** the first file's probe_policy enum contains
only `tunnel-native+https204`, while the current C++ parsers and server schema
also accept `tunnel-native+https204+connectivity-only`.
Schema2 references the same candidate definition. To validate both values,
use `contracts/profile-manifest.schema.json` and the actual parser. The
vendored client schema alone is insufficient. Reference renewal uses
connectivity-only for new profiles. The old variant may trigger profile
reissuance.
Additional semantic checks:
`client:src/profile/ManifestParser.cpp:720`,
`client:src/profile/ManifestTrust.cpp:92`.

### 8.3 Schema1 timing

Schema1 adds the required `expires_at`. The following limits apply:

```text
0 < expires_at - issued_at <= 48 hours
issued_at <= now + 300 seconds
now < expires_at
```

Schema1 has no other time, epoch, or boot fields.

### 8.4 Schema2 timing

Schema2 **omits `expires_at`** and adds these fields in its place:
`refresh_after`, `not_before`, `not_after`, `offline_usable_until`,
`continue_existing_until`, `epoch`, `boot_session_id`,
`boot_elapsed_milliseconds`. The time fields use the same UTC format.

```text
issued_at <= not_before <= refresh_after < offline_usable_until
offline_usable_until <= continue_existing_until <= not_after
offline_usable_until - issued_at <= 48 hours
continue_existing_until - offline_usable_until <= 24 hours
epoch in 1..2^63-1
```

Also, issued_at≤now+300s. The reference issuer requires positive Unix seconds
and not_after≤4102444800 (2100-01-01T00:00:00Z).
`refresh_after` is the time to refresh the profile. Reaching it does not by
itself invalidate the current profile. A new connection requires
`now >= not_before` and `now < offline_usable_until`. `continue_existing_until`
limits an already established tunnel, and `not_after` is the absolute
credential epoch deadline. Local policy MAY end the session earlier.

`boot_session_id` is an opaque proof from the agent as 64 lowercase hex
characters. `boot_elapsed_milliseconds` is a uint64 from the same sample.
The operator copies both from the HTTP headers into the signed profile and
the HPKE AAD. The operator neither invents a proof nor substitutes a raw boot
ID. The agent binds the signed `issued_at` to elapsed monotonic time. A late
first installation of the profile does not restart the TTL.
The reference issuer caps deadlines at the subscription's validity limit.

### 8.5 Versions and trust rotation

For each profile ID, the client stores the highest accepted version, its
epoch, and the SHA256 of the canonical **unsigned** content. A lower version
is rejected.
An equal version is accepted only with the same epoch and hash. New content
with the same number is a conflict. A higher version with a lower epoch is a
rollback. For schema1, epoch=0, so reverting to it after accepting a positive
epoch is prohibited.

To rotate the signer, first distribute trust for the next public key, then
sign documents with it, and later remove the old key from new builds. A new
signature does not by itself authorize an unknown key. Do not change content
under the same version. Re-signing the same content with an already trusted
key does not change its unsigned hash.

<a id="envelope"></a>
## 9. Configuration encryption and CBOR

### 9.1 HPKE envelope

```json
{
  "version":1,
  "recipient_key_id":"x25519-<56 lowercase hex>",
  "ciphertext":"<standard padded Base64 of enc || ct>"
}
```

The envelope uses [HPKE, RFC 9180](https://www.rfc-editor.org/rfc/rfc9180) Base
mode with KEM `DHKEM(X25519,HKDF-SHA256)` (`0x0020`), KDF HKDF-SHA256 (`0x0001`),
and AEAD AES-128-GCM (`0x0001`). `info` is ASCII
`Devour credential envelope v1` with no NUL. Each envelope uses a new ephemeral
X25519 key pair and one encryption operation with sequence=0. An all-zero
shared secret is rejected.

Binary wire format is `enc` (32-byte ephemeral public key) + ciphertext +
16-byte GCM tag. The complete envelope is at most 196608 bytes, with a
plaintext of 1–196560 bytes. JSON ciphertext uses standard Base64 with
padding. Do not confuse it with unpadded base64url for public keys, DPoP, and
JWK.

### 9.2 Exact AAD

All integers are big-endian. `lp16(s)` is a uint16 **ASCII byte length**
followed by the string bytes. Concatenate without additional separators:

```text
ASCII("Devour.CredentialEnvelope.AAD.v1")
u32(local_agent_protocol_version)
u32(envelope_version = 1)
lp16(profile_id)
lp16(device_id)
u64(manifest_version)
u32(failover.connect_grace_sec)

# Only protocol v6:
u8(schema2_validity_present ? 1 : 0)
# Only when the flag is 1:
u64(issued_at as Unix seconds)
u64(refresh_after as Unix seconds)
u64(not_before as Unix seconds)
u64(offline_usable_until as Unix seconds)
u64(continue_existing_until as Unix seconds)
u64(not_after as Unix seconds)
u64(epoch)
lp16(boot_session_id)
u64(boot_elapsed_milliseconds)

lp16(candidate_id)
lp16(entry_code)
lp16(fault_domain)
lp16(protocol)
u32(priority)
u8(transport)
u8(probe_policy)
lp16(exit_policy.region)
lp16(recipient_key_id)
```

Transport enums: udp=0, udp-quic=1, tcp=2, tcp-tls=3.
Probe enums: ordinary check=0, connectivity-only=1.
v5 omits the **entire** validity block, including the flag.

The current agent uses protocol **6**. For this agent, even a schema1 profile
MUST have v6 AAD with flag 0. Schema2 uses v6 with flag 1. The retained server
default of schema1/protocol5 is for older callers and is invalid as the default
for the current agent. Finalize candidate/profile metadata first, then encrypt
each plaintext with this AAD and sign the completed manifest. Changing the
AAD after encryption will break GCM verification.

### 9.3 Typed plaintext configurations

Protocol mappings recognized by the current agent:

| candidate.protocol | Catalog code | CBOR codec | manifest transport |
|---|---|---|---|
| `wg_adaptive` | `wireguard` | WireGuard | `udp` |
| `amneziawg` | `amneziawg` | AmneziaWG | `udp` |
| `xray_client` | `xray` | VLESS Reality | `tcp-tls` |
| `vmess` | `vmess` | Xray entry v2 / VMess AEAD | `tcp` or `tcp-tls` |
| `trojan` | `trojan` | Xray entry v2 / Trojan | `tcp-tls` |
| `shadowsocks` | `shadowsocks` | Xray entry v3 / Shadowsocks AEAD and SS2022 | `tcp` or `udp`, both selecting the same dual-transport entry |
| `vless_tls` | `vless_tls` | Xray entry v3 / VLESS with verified TLS | `tcp-tls` |
| `hysteria2`, `hy2_adaptive`, `hy2_adaptive_lan`, `hy2_xray`, `hy2_xray_lan` | `hysteria2` | Hysteria2 | `udp-quic` |
| `openvpn` | `openvpn` | OpenVPN | `udp` or `tcp-tls` |

This is a codec registry and does not guarantee that all engines are present
in every build.
The roadmap 12 extension adds VMess/Trojan to the desktop client and leaves
server-side issuance unchanged. Its exact format and constraints are
described in [Xray entry v2](../contracts/xray-entry-v2.md). Issue these
candidates only to clients and agents with the corresponding capabilities.
Older applications require the previous protocol set. Mobile handoffs do
not yet advertise this extension.
The second pass adds Shadowsocks with native UDP under the same network
protection, VLESS TLS, and offline parsing of VLESS/Shadowsocks/Hysteria2
links for the next third-party key import item. The v3 format, SIP002 limits,
UDP protection, and explicit generic-auth Hysteria2 are described in
[Xray entry v3](../contracts/xray-entry-v3.md).
The existing CBOR v1/v2 formats are unchanged. This contract does not enable
server-side issuance or the import UI.
The manifest MUST NOT use the catalog names wireguard/xray or the internal
server storage codes hy2_client/openvpn_client. The reference provider maps
the latter to hy2_xray/openvpn before signing.

Plaintext is deterministic CBOR with definite-length arrays, shortest
integer/length encodings, byte strings, ASCII text, null, and boolean. The
array formats below are positional. `bstr` is a byte string rather than a
Base64 string. Do not encrypt `.conf`, `.ovpn`, a VLESS URI, or engine JSON in
place of these arrays.

Common shapes:

```text
endpoint hostname = [hostname_text, port]
endpoint literal  = [family(4|6), packed_address_bstr(4|16 bytes), port]
prefix            = [family, packed_address_bstr, prefix_length]
address           = [family, packed_address_bstr]
```

Port 1–65535. A hostname is canonical lowercase ASCII, 3–253 characters,
with a dot and at least one letter. Labels have 1–63 characters without a
leading or trailing hyphen, and the hostname has no trailing dot. DNS names
are allowed here because the IPv4 restriction applies to the printable
bootstrap key and does not apply to VPN configuration endpoints.

**WireGuard**:

```text
[version,
 [private_key_bstr32, listen_port, [interface_prefix...], [dns_address...], mtu],
 [peer_public_bstr32, preshared_bstr32_or_null, endpoint,
  [allowed_prefix...], persistent_keepalive_seconds]]
```

Version=2 for a hostname endpoint and 1 for an IP literal. Keys are nonzero,
listen port and keepalive are 0–65535, and MTU is 576–9000. Interface prefixes
number 1–8, DNS entries 1–4, and allowed prefixes 1–32. There are no duplicates,
and allowed prefixes have zero host bits.
Encoded configuration is ≤16384 bytes.

For a **runnable** WireGuard/AmneziaWG profile, the staging policy additionally
requires MTU 1280–9000 and both allowed default routes, `0.0.0.0/0` and
`::/0`. The lower bound of 576 applies only to the low-level codec. Adaptive
routing for Russian destinations occurs at the entry. The local tunnel
remains a full tunnel (`client:src/agent/ProtocolConfiguration.cpp:26`).

**AmneziaWG**:

```text
[version, bstr(encoded WireGuard array),
 [Jc,Jmin,Jmax,S1,S2,S3,S4,H1,H2,H3,H4]]
```

Version=1 if S3=S4=0, otherwise 2. Jc 0–128, Jmin/Jmax 0–1280 and Jmin≤Jmax,
S1 0–1132, S2 0–1188, S3 0–1216, S4 0–1280. H1..H4 are distinct nonzero uint32
values.

**Hysteria2**:

```text
[1, endpoint, user_text, password_bstr, SNI_text,
 tls_mode, certificate_sha256_bstr32_or_null, mtu, exclude_lan_bool]
```

TLS mode=1 uses system verification with pin=null. mode=2 uses a nonzero
32-byte certificate hash. There is no “skip TLS verification” mode. User
matches `[A-Za-z0-9_.@-]{1,128}`, password is 1–256 printable ASCII bytes,
and MTU is 1280–9000.
`exclude_lan` MUST be true exactly for candidate.protocol values with the
suffix `_lan`, and false for the other Hy2 codes.

**VLESS Reality**:

```text
[1, endpoint, UUID_bstr16, Reality_public_bstr32, SNI_text,
 short_id_bstr4_to8, fingerprint_enum, flow_enum, mtu]
```

Fingerprint: chrome=1, firefox=2, safari=3, edge=4, android=5, randomized=6.
Flow: xtls-rprx-vision=1, xtls-rprx-vision-udp443=2. MTU 1280–9000.
This specifies TCP+Reality and does not allow arbitrary Xray configurations.

**OpenVPN**, current issuer:

```text
[2, endpoint, transport_enum,
 CA_bstr, certificate_bstr, private_key_bstr,
 username_text_or_null, password_bstr_or_null, exact_server_CN_text, mtu,
 tls_auth_bstr_or_null, tls_crypt_bstr_or_null, direction_or_null]
```

Transport UDP=1/TCP=2. Username and password occur as a pair. tls-auth and
tls-crypt are mutually exclusive. With tls-auth, direction=1. Without it,
direction=null.
MTU 1280–9000, encoded size ≤128 KiB. The CA chain, server EKU, and expected
CN are verified. The client reads legacy plaintext v1, while the current
issuer emits v2.
Manifest transport udp MUST match plaintext enum1, and tcp-tls MUST match
enum2. CA/certificate/private-key bstr fields contain **ASCII PEM bytes**
rather than DER, using CERTIFICATE blocks and unencrypted PRIVATE KEY/RSA
PRIVATE KEY/EC PRIVATE KEY blocks. Each PEM field is 64–32768 bytes.
tls-auth/tls-crypt use ASCII OpenVPN Static key V1 blocks of 64–8192 bytes
with exactly 512 hex digits of data rather than 256 raw bytes. Username
matches `[A-Za-z0-9_.@-]{1,128}`, password is 1–256 printable ASCII bytes, and
server CN matches `[A-Za-z0-9_.-]{1,253}` and need not be a DNS hostname.

Exact encoders/decoders and rejection criteria:,,,,,
`client:src/agent/TypedProtocolConfigurations.cpp:568`.

<a id="renewal"></a>
## 10. Profile retrieval, renewal, and recovery

### 10.1 `GET /v1/profile`

Authorization and DPoP identify the device. No device ID is required in the
query or body. `200` returns the signed manifest directly, with `ETag` and
Content-Type `application/vnd.devour.profile+json`. `If-None-Match` allows a
`304` response with no body. The server MUST return the current ETag. Rereading
the profile or receiving `304` does not extend its signed validity.

The client advertises its current version and boot context. The server renews
the schema2 profile at the soft deadline, checking the current subscription and
candidate entitlements. If background renewal is deferred and the cached
profile is still usable, the server MAY return it with
`X-RB-Profile-Renewal: deferred`. If no usable result exists, return
`503 profile_renewal_unavailable` with Retry-After (usually 30 seconds).

For forced recovery, the client sends `If-None-Match`,
`X-Devour-Profile-Refresh: required`,
`X-Devour-Profile-Min-Version: <positive uint64>`, and the current boot context
together. The server MUST NOT turn a refresh requirement into an endless
`304` for the old profile. The new signed result undergoes the same
anti-rollback checks.

`partial-renewal-v1` is an opt-in server capability. An incomplete set of
prepared candidates MUST NOT be treated as valid without agreement on the
version and invariants of the specific client. Do not substitute an
unverifiable profile for an issuance failure.

### 10.2 `POST /v1/profile/reconcile`

```json
{
  "profile_id":"22222222-2222-4222-8222-222222222222",
  "reason":"cache_recovery",
  "last_accepted_version":42
}
```

Allowed reason values are `missing_candidate`, `credential_rotation`,
`cache_recovery`, and `manual_repair`. The effective version range is
1..2^64−1. Although the request model allows 0, the service rejects it. The
profile MUST belong to the current device, and version MUST match the current
server version.

The response is `202 application/json`:

```json
{"operation_id":"33333333-3333-4333-8333-333333333333","state":"accepted"}
```

This acknowledges acceptance of the job and does not confirm repair. The
client then retrieves the profile. This contract has no separate public
`/operations/{id}` route.

### 10.3 `DELETE /v1/devices/{device_id}`

Revokes the current session's own device. There is no body. Authorization,
proof for the exact DELETE path, and Idempotency-Key are required.
Success is `200` with `{"operation_id":"<UUID>","state":"completed"}`.
The server revokes the device, access tokens, refresh family, and profile in
one transaction, and queues VPN peer removal. The completed state indicates
completion of this API transaction and does not confirm immediate peer
removal or termination of an already running offline tunnel.
Revoking another device on the account uses the separate POST endpoint below.

Entitlements MUST be rechecked on refresh, renewal, and session replay. DELETE
itself allows recovery of its cached successful ACK after device revocation.
An old cache MUST NOT restore a revoked session. An offline profile remains
usable only within the signed validity period and under local agent policy.

<a id="subscription"></a>
## 11. Exit selection and subscription

### 11.1 `GET /v1/exits`, `POST /v1/exits`

The response is unsigned `application/json` protected by TLS and the session:

```json
{
  "schema":4,
  "current":"de",
  "choose_entry":true,
  "choose_exit":true,
  "options":[
    {"code":"de","region":"de","label":"Germany","entries":["entry_a","entry_b"],"locked":false,"exact_protocols":["hysteria2"]}
  ]
}
```

This is a standalone exits example and is not a signed manifest.
`current` is the selected exit code or `""` if unknown. There are 1–16
options. code matches `[a-z0-9_]{2,16}`, region is two lowercase letters, and
label is 1–64 characters without control characters. Schema2 adds `entries`
(1–16 unique entry codes). Schema3 adds the required `locked`. Schema4 adds the
required `exact_protocols`. The version is selected by
`X-Devour-Client-Version`:
before 0.3.23/unknown version → schema1, from 0.3.23 → schema2, from 0.3.26 →
schema3, from 0.7.1 → schema4.
Schema 1 omits `entries`, `locked` and `entry_pings`. Schema 2 omits `locked`.
Schemas 1–3 omit `exact_protocols`.
Clients reporting 0.6.3 through 0.6.5 can receive a legacy direct `ping_host`.
From 0.6.6, an unlocked option can include `entry_pings` with the operator's
cached entry-to-exit ICMP round trips, for example
`[{"entry":"entry_a","rtt_ms":45}]`. Each sample must identify a distinct
member of that option's `entries` and carry an integer from 0 to 5000.
Devour ranks the measured, eligible entries by its own round-trip time to
each entry, subject to the configured entry selection or pool. It displays
the chosen entry's reported RTT to the exit. The `region` field provides the
country for exit flags.

`exact_protocols` lists 0–8 public protocol codes of this device. List a
protocol only when its traffic leaves through this exit or not at all: the
server MUST NOT send it through a replacement exit, not even during an outage.
Devour offers a required exit only where the list is not empty, and then
connects with these protocols alone. It also waits until the signed profile's
`exit_policy.region` matches the option's `region`, and requests a newer profile
right after a switch. Because the region is the only proof, options that share a
`region` cannot be required. The app does not use this field in its automatic
and preferred modes. An empty list means the exit cannot be required.

POST contains only `{"exit":"de"}`. The server checks entitlements. A manual
request MUST NOT bypass locked. The change applies to all of the device's
peers, regardless of the selected entry protocol. Selecting the same exit
again is safe. The current server does not use this request's Idempotency-Key.
`choose_entry=false`/`choose_exit=false` indicates plan restrictions.
The client treats any `404` as absence of this capability.

The client requests exits after enrollment bootstrap and as part of scheduled
catalog refresh for the active enrolled device. The regular catalog interval
defaults to 30 minutes. Catalog expiration, network events and retry backoff
can change the next request time. Reopening the window can refresh a catalog
whose last successful fetch was over five minutes ago, subject to the retry
schedule. A successful exit selection also returns a list in the POST response.
This contract defines the per-request response. The operator controls when the
available options change.

The [exits response schema](../contracts/exits.schema.json) covers versions
1–4. The schema4 example above is validated against it, and the parser
confirms client acceptance.

### 11.2 Common envelope for additional signed resources

The following sections use the ordinary `devour-json-v1` signature:

```text
kind, schema, audience, version,
source_revision, source_publication_version,
issued_at, expires_at,
<resource-specific top-level fields>, signature
```

For runtime resources devices/pairing/diagnostics/subscription/locations, the
source counters are 0 and version is positive and ≤2^53−1. Audience depends on
the resource. It is usually the device UUID, the pairing UUID for pairing, and
`devour` for global policy/status. The common validity limit for these runtime
envelopes is >0 and ≤86400 seconds.
Locations has a stricter limit of 60 seconds (section 14.1). Outer envelope
expiry is separate from the inner subscription, pairing, or ticket expiry.
Policy/notices have their own source counters, described below.

Successful signed GET responses use `200 application/json` and a strong ETag:
`"` + lowercase SHA256 of the **complete canonical signed document** + `"`.
`304` MUST have an empty body, a declared length of zero or no declared
length, and the exact ETag the client sent. The client recomputes the digest
for `200`.
Ordinary profile ETags have a separate, less strict HTTP parser. Do not copy
this allowance for new resources. `304` does not extend signed validity.

The signed response limits for the current generic client are 768 KiB for
notices, 256 KiB for devices, and 64 KiB for the other such resources. `404`
means the resource is unavailable and gives no permission to trust an unsigned
substitute. Without a fresh signed response, the client MUST account for cache
expiry.

### 11.3 `GET /v1/subscription`, legacy schema1

An absent `X-RB-Subscription-Schema` or the value `1` selects unsigned schema1.
The response is:

```json
{
  "schema":1,
  "plan":{"title":"Example plan","titles":{"ru":"Пример тарифа","en":"Example plan"}},
  "expires_at":"2027-01-01T00:00:00Z",
  "auto_renew":false,
  "traffic":{"used_bytes":1024,"limit_bytes":null,"device_used_bytes":512},
  "as_of":"2026-10-22T00:00:00Z"
}
```

Title is 1–64 characters without C0/DEL. titles contains 1–8 two-letter
locale keys.
Counters are 0..2^53−1, and limit=null means unlimited. A numeric limit MUST
be positive. The producer limits the response to 2048 bytes. The client
accepts up to 4096.
`404` hides the subscription panel. See the schema
[subscription.schema.json](../contracts/subscription.schema.json).

### 11.4 Signed schema2

The request contains `X-RB-Subscription-Schema: 2`. The response is a common
envelope with `kind:"devour-subscription"`, `schema:2`, audience=device UUID,
the `X-RB-Subscription-Version` header, and the sole payload `subscription`:

```text
subscription: {
  plan: {title_b64, titles_b64:{ru|en|zh|fr|de:base64_utf8,...}},
  expires_at, grace_until, entitlement_state, auto_renew,
  renew_url, device_limit,
  traffic:{used_bytes,limit_bytes,device_used_bytes}, as_of
}
```

All listed keys are required. `grace_until`, `renew_url`, and `device_limit`
MAY be null. Entitlement is `active|grace|suspended`. Device limit is 1–32 when
non-null. The titles map has 1–5 locales. Text is UTF-8 encoded as standard
Base64 rather than base64url.
Outer expiry determines document freshness, and inner expiry/grace determines
entitlement state. An active status label in the cache cannot replace
server-side entitlement.

For consistent client state, subscription.as_of MUST equal outer issued_at.
A non-null grace_until is strictly later than expires_at. For active,
as_of<expires_at. For grace, expires_at≤as_of<grace_until. Suspended may
indicate an administrative block before expiry. A valid signature alone does
not make inconsistent data fresh, and the client disables actions that
depend on that data (`client:src/client/ClientSubscription.cpp:107`).

**Current implementation limit:** renew_url accepts null or only
`https://t.me/<botname>?start=topup<suffix>`, where the query matches
`^start=topup[A-Za-z0-9_-]{0,59}$`. Arbitrary payment sites are not accepted.
The operator MAY leave it null. A general-purpose checkout requires a
separate coordinated change to the client and contract. A different JSON URL
does not suffice.

A different schema header yields `400 unsupported_subscription_schema`.
Disabled schema2 yields `404 subscription_schema_unavailable`. Temporary
provider unavailability yields `503 subscription_unavailable` with
Retry-After 60.

<a id="devices"></a>
## 12. Devices, pairing, and diagnostics

### 12.1 Listing and renaming devices

`GET /v1/devices` returns a common envelope with `kind:"devour-devices"`,
schema1, audience=actor device UUID, and payload
`devices:{as_of,device_limit,devices:[...]}`.
The header is `X-RB-Devices-Version`. Device limit is 1–32. The inventory has
at most 256 rows with unique UUIDs. Each row has all fields:

```text
id, kind, name_b64, platform, app_version, os_version,
last_api_seen_at, last_connected_at, traffic,
can_rename, can_revoke, state
```

Kind is `devour|subscription`, and state is `active|revoked|observed`.
Platform is `windows|android|ios|macos|linux|unknown`. Versions, observation
timestamps, and traffic MAY be null. A timestamp is no later than `as_of`.
Traffic is null or `{used,total}`, with used 0..2^53−1 and total null or
0..2^53−1. The reference response uses total=null for the overall plan limit.
A subscription row represents an observed device outside application control.
Its state=observed, it has no connection timestamp or traffic, and
can_revoke=false and can_rename=false.

`PATCH /v1/devices/{device_id}` accepts `{"name":"My laptop"}` (≤1024 bytes)
and returns the **entire signed inventory** rather than a single row. The name
is normalized to NFC. The effective limit is 1–32 code points and ≤128 UTF-8
bytes. The name may not be empty or whitespace-only or contain Unicode
category C or line/paragraph separators. The response gives name_b64 as
canonical standard Base64 of those UTF-8 bytes.

An invalid normalized name yields `400 invalid_device_name`. A request model
shape, type, or length violation yields `400 invalid_request`. A target that
belongs to another account, is inactive, or is unknown yields
`404 device_not_found`. A missing account capability yields
`404 resource_unavailable`.

### 12.2 Revoking another device

`POST /v1/devices/{device_id}/revoke` uses body `{}` (≤128 bytes), a session,
and Idempotency-Key. `202` returns a common signed envelope with
`kind:"devour-device-operation"` and payload
`operation:{operation_id,device_id,state:"accepted"}`.
This acknowledges acceptance of the operation and does not confirm completed
peer cleanup.
Using one's own device ID on this endpoint yields
`409 self_revoke_requires_delete`. Use DELETE from section 10 for self-revocation.

### 12.3 Pairing without an existing session

Pairing code issuance and owner approval occur outside the public Client API.
Operators MAY implement them through their own channel. The three public
routes use proof with the future device's key, without Authorization. A
missing capability returns `404 pairing_unavailable`.

`POST /v1/pairing/claim` accepts ≤4096 bytes:
`code`, `device_signing_jwk`, `device_encryption_public_key`, `encryption_key_id`,
`platform`, `app_version`. Code is exactly 40 `[A-Z0-9]` characters. Other
fields are as in enrollment.
Idempotency-Key is required. Claim proof nonce:

```text
lowercase_hex(SHA256(ASCII("pairing-claim-v1:") ||
  ASCII(sorted_compact_JSON(exact_claim_body))))
```

`200` returns a common envelope with kind=`devour-pairing`, schema1,
audience=pairing UUID, and payload
`pairing:{pairing_id,challenge_id,state,nonce,fingerprint,expires_at,as_of}`.
Fingerprint is the signing JWK thumbprint (43 base64url characters). State is
`claimed|approved|rejected|consumed|blocked`.

`GET /v1/pairing/{pairing_id}` uses a proof signed with the same device key
and the nonce from pairing. ETag/304 and `X-RB-Pairing-Version` are supported.
Polling MUST respect expiry, state, and delays without frequent unconditional
retries. The consumed value alone does not prove that a VPN profile was
successfully issued.

`POST /v1/pairing/{pairing_id}/complete` uses body `{}`, Idempotency-Key, a
device proof with the pairing nonce, and boot headers when needed. Complete
is available for approved/consumed. The response contains all enrollment
completion fields and the **required** `pairing_receipt`, a signed common
envelope with kind=`devour-pairing-completion`, audience=pairing UUID, and
payload:

```text
completion:{pairing_id,challenge_id,operation_id,device_id,profile_id,
            request_sha256,grant_sha256,manifest_sha256,fingerprint,as_of}
```

Hash values are lowercase SHA256 hex. `manifest_sha256` hashes the complete
canonical signed_manifest. `grant_sha256` is an opaque binding to the grant
selected by the server. Compute `request_sha256` as follows:

```text
SHA256(ASCII("pairing-completion-v1:") || ASCII(sorted_compact_JSON({
  idempotency_key, pairing_id, fingerprint, grant_sha256
}))).hexdigest()
```

The receipt binds the specific request and the selected manifest/recipient.
An arbitrary previously signed pairing record MUST NOT be attached. An
unknown, expired, or otherwise unavailable code usually yields
`410 pairing_unavailable`. A reservation conflict yields `409`. The current
claim limit is 6/300 seconds per fingerprint.

### 12.4 Aggregate status

`GET /v1/status` returns signed `devour-status`, schema1, audience=`devour`,
and common version/source/time/signature fields. The payload is at the
**top level**: `as_of`, `services`. The header is `X-RB-Status-Version`.

Services contains exactly ten ordered `{role,protocol,state}` items: role
entry, then exit, with protocols wireguard, amneziawg, vless, hysteria2,
openvpn in that order for each role.
State is `UP|DEGRADED|DOWN|UNKNOWN`. A stale health sample becomes UNKNOWN.
The response does not extend sample freshness. Node and user addresses are
absent.

### 12.5 Opt-in diagnostics

`POST /v1/diagnostics` (≤32768 bytes, JSON depth≤4) requires a session,
Idempotency-Key, and **`consent:true`**. Exact fields:

```text
schema:1, consent:true, platform, app_version, protocol,
checks:[{stage,result,error,duration_ms},...],
counters?:{tx_bytes?,rx_bytes?,switches?}
```

Platform is windows/android/ios/macos/linux/unknown. Protocol on this endpoint
is currently limited to wireguard/amneziawg/none. Checks ≤12, stage
dns/entry/exit/connectivity/api, result ok/failed/timeout/skipped, error
none/dns_failed/entry_unreachable/
exit_unreachable/timeout/api_unavailable/protocol_error,
and duration_ms 0–300000.
Byte counters are 0..2^53−1 and switches 0..1000000. Free text, IP addresses,
configurations, logs with credentials, and additional fields are outside the
contract.

`201` returns signed kind=`devour-diagnostics-ticket`, audience=device UUID,
and payload `diagnostics:{ticket,expires_at,as_of,request_sha256}`.
The ticket matches `RB-[A-Z0-9]{12,32}`, and ticket retention is ≤7 days. The
outer signed receipt has its own lifetime (currently 60 seconds in the
producer).
The request digest is lowercase SHA256 of canonical compact ASCII JSON:
`{kind:"devour-diagnostics-request",version:1,package:<body>,idempotency_key:<header>}`.

An invalid package at the HTTP model boundary yields `400 invalid_request`,
malformed JSON or duplicate keys yields `invalid_json`, and exceeding the
size limit yields `request_too_large`.
Defensive service validation MAY also return `400 invalid_diagnostics`.
The current quota is 3/device and 10/account per UTC day. Exceeding it yields
`429 diagnostics_daily_limit`.
The client does not retry this mutation automatically. An unavailable
capability yields `404`.

<a id="metadata"></a>
## 13. Settings, notices, and updates

### 13.1 `GET /v1/client-config`

Common envelope with kind=`devour-client-config`, schema1, audience=`devour`.
Source revision and publication version are positive and equal to each
other. Runtime version is also positive. The header is `X-RB-Config-Version`.
**Top-level** payload fields:

```text
min_version, recommended_version, blocked_versions,
flags, api_endpoints, support, update, ttl_s,
update_feed?
```

`ttl_s` is 60–86400. The document is valid for no longer than the TTL. Flags
is a map `{flag_name:{on:boolean,rollout_pct:0..100}}`. The device bucket is
computed from the SHA256 of the canonical device UUID modulo 100. This
controls UI capabilities and does not grant Premium access independently of
the server.

`api_endpoints`: `{url:<HTTPS origin>,prio:0..1000,pin:<SPKI pin>}`.
The pin is `sha256/` + standard Base64 of the SHA256 of DER SubjectPublicKeyInfo.
Origins are used only after the policy signature is verified.
`support` is exactly `{tg:<URL|null>,web:<URL|null>}`. Both URLs MUST be safe
HTTPS URLs. tg accepts only `t.me/<botname>` with a 5–32-character ASCII
username starting with a letter, followed by letters, digits, or underscores.
Arbitrary HTTPS URLs are invalid in tg.
`update` is null or the legacy `{version,urls,sha256,release_claim}`, where the
separate release authority signature cannot be replaced by the policy
signature.

The optional `update_feed` is absent, null, or
`{url,page_url,redirect_origins}`. HTTPS URLs are for public addresses, with
at most four unique redirect origins. This authorizes update discovery
sources and gives the API operator no authority to sign executables.
An absent policy yields `404 policy_unavailable`.

Exact additional contract:
`contracts/client-config.schema.json`;
checks,.

### 13.2 `GET /v1/notices`

Without a query, ru is selected. The sole allowed query is
`locale=ru|en|zh|fr|de`.
For hi/es, the UI MAY use the server fallback. These values are invalid in
the query. The DPoP `htu` excludes the query, and the selected locale is
signed in the document.

Common envelope with kind=`devour-notices`, schema1, audience=device UUID,
positive source counters according to the publisher, and fields `locale`,
`notices`. The header is `X-RB-Notices-Version`. Up to 64 records with unique
id values. Each row:

```text
id, revision, starts_at, ends_at, severity, text_b64, target, action
```

Severity info/warning/critical. starts_at<ends_at. Text is canonical
standard Base64 of plain UTF-8 text, ≤2000 code points/8000 UTF-8 bytes.
Target is exactly `{entries:[],exits:[],protocols:[],app_lt:null|semver}`.
Action is null or `{kind:"open_url",url:<safe HTTPS URL>}`.
Neither text nor action is a command to the application.
Absence yields `404 notices_unavailable`. Provider unavailability yields
503/retry60.

### 13.3 Separate update feed

The feed uses an anonymous HTTPS GET according to signed policy and is
outside the `/v1` routes.
It returns **`devour-update-release` schema2** and does not return GitHub API
JSON.
Limits are 64 KiB, 20 seconds, and at most three redirects to the original
origin or origins allowed by policy. Public-safe addresses are checked
after DNS resolution.

A release has these exact fields:

```text
kind,schema,audience,release_seq,version,channel,platform,arch,
issued_at,expires_at,artifact,urls,rollout,compatibility,notes,rollback,signature
```

Audience=`devour-windows-update`, platform=windows, arch=x64,
channel=stable/canary. Artifact:
`{type:"msi",filename,size,sha256,product_code,upgrade_code,product_version}`.
size≤200 MiB, version=product_version, and UpgradeCode MUST match the build.
Validity≤30 days, and urls contains 1–8 unique HTTPS download URLs.
Rollout is `{namespace,pct}`. Compatibility specifies min_installed_version
and compatible versions for ipc/protection_store/session_journal/awg_engine/
allowed_sids_store, along with three prohibitions on unsafe cleanup, release,
and pause.
Current values are ipc=6, protection_store=2, session_journal=1,
allowed_sids_store=1, and awg_engine=4 or 5. strict_pause_required,
strict_protection_release_required, and unsafe_cleanup_required are all false.
Rollback is `{allowed,target_version,reason}`. notes contains exactly ru/en.

Exact schema:
[update-release-manifest-v2.schema.json](../contracts/update-release-manifest-v2.schema.json).
An **independent** trusted update signing key is required. The release
sequence and unsigned hash are protected against rollback and substitution
under the same number. Current discovery shows an update offer and a page
link. Policy verification does not authorize automatic installation.
Item 08 has a limitation. The check depends on fresh policy, and the update
card is not yet persisted across runs. The implemented parser also requires
ASCII notes values. Writing Cyrillic through JSON `\u` does not bypass the
check on the decoded string. Russian release notes in this format require a
separate fix.

<a id="extensions"></a>
## 14. Additional transport and ruleset resources

These features are optional for basic connectivity. Their formats are
substantially broader than the baseline API. Implementation requires the
corresponding strict schemas from the server repository listed here. Do not
advertise a capability unless its semantics are implemented. Return the
defined 404 if an extension is absent. Do not return a partially populated
success document.

### 14.1 Locations

`GET /v1/locations` requires `X-RB-Locations-Capabilities: locations-v1`.
If missing or disabled, the response is `404 locations_unavailable`. Signed
kind=`devour-locations`, schema1, audience=device UUID, source counters=0, plus
top-level `as_of,ui_policy_revision,current,choose_entry,choose_exit,
recommended,locations`.

Locations validity is strictly `0 < expires_at-issued_at <= 60 seconds`,
as_of=issued_at, choose_entry=choose_exit.

Current is an ID or null. recommended contains up to three available IDs,
and locations contains 1–16.
Each row:
`{location_id,country_iso2,city_key,label_en,locked,lock_reason,upgrade_url,
health_hint,load_hint,latency_hint}`.
Lock reason is null/premium_required/managed_by_plan/temporarily_unavailable.
health/load are currently `UNKNOWN`, latency=null. POST exits remains the
selection endpoint.

**Extension limit:** the current contract has a closed list of seven
geographic IDs (`ams,dk,mia,pol,ru,ru_msc,ru_nsk`) and corresponding labels,
and upgrade_url allows only a Telegram bot URL without a query. It provides
neither a list of fleet hosts nor an arbitrary geographic catalog. An operator
with different destinations MAY use baseline exits. Extending locations
requires a new compatible contract. References:
`contracts/locations.schema.json`,,.

### 14.2 Transport policy/control

`GET /v1/transport-policy`, `GET /v1/transport-control` use a session, ETag,
and `X-RB-Transport-Capabilities`. Recognized comma-separated tokens are
`transport-policy-v1`, `protected-probes-v1`, and `transport-profiles-v1`.
The first listed token is required, whitespace around tokens is allowed, and
duplicate or unknown tokens are prohibited.
Signed kinds `devour-transport-policy`/`devour-transport-control`, schema1,
audience=device UUID, version headers `X-RB-Transport-Policy-Version` and
`X-RB-Transport-Control-Version`.

The baseline policy payload is mode/control_version/kill_switches. The
extended form adds
profile_ref/classes/profiles/bindings/winner_memory/delivery_check.
Bindings refer to already authorized manifest candidates and do not issue
new VPN keys or routes. A missing capability or ineligible client yields 404
transport_unavailable. Malformed input yields 400 invalid_transport_capabilities.
A stopped or unhealthy state yields 503 transport_stopped. The reference
server further limits publication to the canary group.

Normative extension schemas:
`contracts/transport-policy.schema.json`,
`contracts/transport-control.schema.json`.
Semantics:,.

### 14.3 Rulesets and assets

For `GET /v1/rulesets/{name}`, name is limited to `ru-direct`,
`blocked-only`, or `stop`.
Non-stop requests require `X-RB-Ruleset-Capabilities` with tokens
`ruleset-ports-v1,ruleset-learned-ip-v1` and, in daily mode, also
`ruleset-daily-learned-v1`. Unlike transport tokens, these MUST NOT include
spaces, duplicates, or unknown values.

Signed metadata uses schema1, audience=`devour`, and `X-RB-Ruleset-Version`.
The kind depends on the ordinary/daily/control variant. It specifies the
digest and the parameters of the verifiable content. Missing capability or
eligibility yields 404 ruleset_unavailable. An unavailable provider yields
503 with Retry-After 60.

`GET /ruleset-assets/{digest}` requires session/DPoP. The digest is exactly
64 lowercase hex characters, and the SHA256 of the **actual bytes** is
verified. Range requests are prohibited (400).
A strong ETag equals the quoted digest. A 304 has no body. This is the only
documented exception to no-store:
`Cache-Control: private,max-age=31536000,immutable`,
`Vary: Authorization,DPoP`. The resource URL does not authorize bypassing
authentication.

Extension contracts and implementation:,,. Detailed policy/asset schemas:
`contracts/ruleset.schema.json`,
`contracts/ruleset-daily.schema.json`,
`contracts/ruleset-stop.schema.json`,
`contracts/ruleset-release.schema.json`,
`contracts/ruleset-port-shard.schema.json`,
`contracts/ruleset-learned-ip-shard.schema.json`.
The baseline API does not require serving them.

<a id="errors"></a>
## 15. Errors, versions, and compatibility checks

### 15.1 Problem JSON

The API uses the `application/problem+json` media type, defined in
[Problem Details, RFC 9457](https://www.rfc-editor.org/rfc/rfc9457),
with a strict application profile for its fields:

```json
{
  "type":"https://api.operator.example/problems/request_in_progress",
  "title":"Request is already in progress",
  "status":409,
  "code":"request_in_progress",
  "request_id":"11111111-1111-4111-8111-111111111111",
  "retry_after_sec":1
}
```

The first five fields are required. Status matches the HTTP status, and
request_id matches the request/response header. Type belongs to the operator.
The client does not require the reference service's domain. Title is not used
as an enum.
The optional `retry_after_sec` is 0..86400 and is accompanied by
`Retry-After`. For `401 clock_skew`, an integer `server_time` (Unix seconds) is
allowed.
Do not add arbitrary detail/trace/stack/credential fields. Older clients
strictly check which fields the object contains. Error responses MUST NOT
contain secrets.

| HTTP / code | Meaning and response |
|---|---|
| 400, request/header/JSON errors | Correct the request. Do not retry indefinitely |
| 401 `invalid_access_token` | Refresh the session with a valid refresh credential |
| 401 `invalid_refresh_credential`, `refresh_reuse_detected` | Do not retry the old credential as a new operation. Proper recovery or reactivation is required |
| 401 `invalid_dpop_proof`, `dpop_replay` | Invalid proof or repeated jti. Correct the proof and retain the logical operation |
| 401 `clock_skew` | Verify the bound server_time. Generate a new proof with corrected time |
| 404 capability/resource unavailable | Hide only the optional feature. Do not lower trust |
| 404 `profile_not_found`, `device_not_found` | Failure of a specific resource rather than global unavailability of all features |
| 409 `idempotency_conflict` | One key was used for different requests |
| 409 `request_in_progress` | Wait, then retry the same operation |
| 409 `stale_operation` | An older operation's result has been superseded. Do not accept old credentials |
| 409 `profile_mismatch` | Resynchronize the profile/version |
| 409 `access_key_bound`, `device_limit_reached` | Entitlement/slot limit. Retries do not bypass it |
| 410 `challenge_unavailable` | Challenge expired, revoked, or unavailable |
| 426 `client_upgrade_required` | A compatible client is required |
| 429 | Rate limit/quota. Honor Retry-After |
| 503 `recovery_required`, `profile_renewal_unavailable` | Temporary recovery/renewal. Retry after the delay |
| 500/other 5xx | Server unavailability, bounded backoff |

On provisioning failures, the `X-RB-Provisioning-Reason` header specifies
the cause without a breaking extension to the old problem body:
`subscription_inactive`, `plan_quota_exhausted`, `no_routes`,
`provisioning_pending`, `provisioning_unavailable`, `profile_identity_changed`,
`profile_policy_unavailable`, `session_restore_pending`.
The first three SHOULD NOT trigger an endless background provisioning loop,
even with a compatible 503. The client can treat plain/HTML 429/5xx as a
temporary proxy failure, but semantic denials MUST be sent in request-bound
problem JSON.

### 15.2 Independent versions

| Value | What it versions |
|---|---|
| `/v1` | HTTP API namespace |
| Access key marker 2 | Printable bootstrap encoding |
| Manifest schema 1/2 | JSON fields and timing model |
| Manifest version | Content changes for one profile ID |
| Manifest epoch | Credential epoch, independent of content version |
| Local agent protocol 5/6 | Includes the HPKE AAD format |
| config_envelope version 1 | Ciphertext envelope format |
| CBOR version | Format of the protocol-specific plaintext |
| Subscription schema 1/2, exits schema 1/2/3 | Format of a specific HTTP resource |
| Resource version/source counters | Rollback protection and publication of a specific resource |
| Release schema2/release_seq | Application update format/order |

Schema support MUST NOT be inferred from the `/v1` string alone. Retain old
request/response shapes for 0.3.x/0.4.x clients and switch additional fields
by explicit capability/version. Reference gates are AmneziaWG from 0.3.40,
partial-renewal from 0.3.46, Xray from 0.3.50, Hysteria2 from 0.3.51, OpenVPN
from 0.3.52, and independent candidates from 0.3.53. Server feature flags MAY
further disable publication. Reference:.

### 15.3 Third-party implementation checks

Before connecting users, the operator verifies the following in an isolated
environment:

1. Access-key v2 passes the common test vectors and corruption/padding
   checks.
2. Trust keys and TLS settings are provisioned independently in the build.
   Untrusted public-configuration does not change them.
3. Challenge→complete→profile succeeds with the actual client parser and two
   fault domains. Recipient, device, and boot proof are bound correctly.
4. Signatures, canonical bytes, HPKE AAD, and CBOR match the cross-language
   vectors. Changing any bound field breaks verification.
5. Fresh DPoP is accepted. Replay, another party's keys/tokens, an incorrect
   origin/method, duplicate JSON, a stale clock, and extra fields are rejected.
6. Refresh rotates. A lost response is recovered through the original
   operation. A used credential with a new operation does not restore the
   family.
7. ETag/304 does not extend TTL. Renewal yields a new version. Expiry,
   rollback, equivocation, and a lower epoch are rejected.
8. Inactive subscriptions, Premium restrictions, and revocation are enforced
   on the server and cannot be bypassed with manual requests. An accepted job
   is never presented as completed work.
9. Optional 404s hide features correctly. New fields/schemas are sent to
   older clients only after negotiation.

Repository checkpoints:,,,,
`client:tests/unit/ManifestTrustTests.cpp:1`,
`client:tests/unit/EnrollmentLifecycleTests.cpp:1`.
Running these tests verifies the code and contracts and does not certify an
external backend, package delivery, provisioning, or operation of a real
VPN tunnel.

<a id="sources"></a>
## 16. Source and standards map

The `client:` prefix denotes this repository. The number after the path is
the line in the 2026-10-22 snapshot. Lines may shift with later edits.

| Area | Main references |
|---|---|
| Sessions, enrollment, renewal | `client:src/client/EnrollmentLifecycle.cpp:1181` |
| Actual client HTTP requests | `client:src/client/QtNetworkClientApi.cpp:2600` |
| Runtime/trust/lifecycle | `client:app/ConfiguredClientLifecycleRuntime.cpp:370`, `client:app/ClientLifecycleController.cpp:1` |
| Access keys/DPoP | `client:src/client/AccessKey.cpp:519` |
| Profile signature/AAD | `client:src/profile/ManifestParser.cpp:537`, `client:src/agent/CredentialEnvelope.cpp:742` |
| Subscription | `client:app/SignedSubscriptionRuntime.cpp:1` |
| Policy/notices | `client:app/SignedClientMetadataRuntime.cpp:184` |
| Update feed | `client:app/ClientUpdateDiscoveryController.cpp:338`, `client:src/client/UpdateReleaseManifest.cpp:100` |

The official standards explain the primitives. The application constraints
above still apply. See [DPoP RFC 9449](https://www.rfc-editor.org/rfc/rfc9449),
[HPKE RFC 9180](https://www.rfc-editor.org/rfc/rfc9180), and
[Problem Details RFC 9457](https://www.rfc-editor.org/rfc/rfc9457).
Cryptographic parameters, custom canonicalization, and the exact AAD/CBOR
layouts come from the corresponding code and verifiable test vectors.

