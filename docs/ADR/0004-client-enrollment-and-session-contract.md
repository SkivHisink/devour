# ADR 0004: Client enrollment and sender-constrained session contract

Status: accepted for client contract, bounded Qt transport, and bounded server
core implementation  
Date: 2026-07-27

## Context

At the time of this decision, the Devour bot and web panel did not expose a
versioned device API.
Devour needs an auditable boundary for one-time enrollment, device-bound
authentication, signed profile delivery, refresh rotation, reconcile, and
revocation without reusing HTML/admin routes or returning control-plane
credentials.

The desktop client is a public client: a static client secret embedded in the
binary would not authenticate an installation. The locally generated device
key must instead provide proof of possession, while access and refresh
credentials remain short-lived or rotating and are never sent to QML or logs.

## Decision

### Versioned API

`contracts/client-api.openapi.json` is the OpenAPI 3.1 source of truth for
`/v1`. It defines:

- enrollment challenge and completion;
- session refresh;
- raw signed profile retrieval with ETag;
- idempotent profile reconcile;
- device revocation;
- signed public client/protocol catalog.

Every operation has `X-Request-ID`. Every mutation also has an
`Idempotency-Key`. Stable `application/problem+json` errors must not reflect
enrollment codes, access/refresh credentials, DPoP proofs, or manifest
envelopes.

A retry of the same logical mutation reuses its `Idempotency-Key`, but uses a
fresh `X-Request-ID` and, when protected, a freshly generated DPoP proof. The
server must revalidate every proof, scope the key to the operation, authenticated
caller or enrollment key tuple, and canonical request, retain the original
outcome for at least 86,400 seconds, and return `409 Conflict` when the same key
is reused for a different logical request.

### Device identity

Each installation generates two independent key pairs:

- Ed25519 for request proof of possession;
- X25519 for server-to-device credential-envelope encryption.

Only public keys and a derived encryption key ID leave the device during
enrollment. Private keys and the current refresh credential are persisted only
through the platform secure-credential boundary.

### Enrollment

The one-time enrollment code is sent only to
`POST /v1/enrollment/challenge`, together with the device public keys, platform,
and app version. A successful response returns a short-lived challenge ID and
server nonce bound to those submitted values.

`POST /v1/enrollment/complete` requires a DPoP proof signed by the submitted
Ed25519 key. The proof binds the HTTP method, target URI, unique `jti`, issued
time, and server nonce. The server consumes the challenge once and returns:

- device and profile IDs;
- the confirmed encryption key ID;
- a short-lived DPoP access token;
- a rotating refresh credential and family ID;
- the signed schema-1 bootstrap manifest.

The client must reject an identifier/key mismatch, persist device credentials
through secure storage, and pass the bootstrap manifest through
`TrustedManifestCache`. It must not mark enrollment usable when either secure
storage or manifest acceptance fails.

Before the first completion request, the Windows client persists the generated
identity, challenge ID/nonce, completion `Idempotency-Key`, and bounded retry
deadline in a current-user DPAPI record. It does not persist the enrollment code,
an access or refresh credential, or a ready-to-replay DPoP JWT. Each retry signs
a fresh proof with a new request ID, `jti`, and current `iat`, while preserving
the logical idempotency key. The pending record is cleared only after both
credential persistence and bootstrap-manifest installation succeed.

An idempotent replay can return the original response after its access token has
expired. The client must not expose that token: it completes local recovery as
offline and uses the returned refresh credential to obtain a new sender-
constrained session.

### Sender-constrained sessions

Protected calls use the `Authorization: DPoP` scheme and an RFC 9449-shaped
`DPoP` proof. The server validates:

- asymmetric `EdDSA`; `none` is forbidden;
- the registered public key and signature;
- `jti`, `htm`, `htu`, and a bounded `iat` window;
- server nonce when challenged;
- `ath` for an access-token-bound proof;
- uniqueness of proof `jti` for its acceptance window.

HTTPS remains mandatory. DPoP does not replace TLS and does not claim to sign
arbitrary request bodies.

### Refresh rotation and revoke

Every successful refresh rotates the refresh credential while retaining a
server-side family. Reuse of an invalidated member revokes the active family and
requires fresh enrollment. The credential is sender-constrained to the device
signing key.

Device revocation invalidates access sessions and the refresh family, marks all
profile candidates unavailable, and initiates protocol-specific cleanup. A
successful local revoke then explicitly clears the device credential record,
cache, and authorized rollback state; none of these resets is triggered merely
by a changed `device_id`.

### Profile response

`GET /v1/profile` returns the signed schema-1 manifest as
`application/vnd.devour.profile+json`. ETag is only a transport cache validator.
Both a fresh response and a `304` path must enter `TrustedManifestCache` before
credentials can reach the VPN orchestration layer.

### Implemented client-side boundary

The controlled client-core slice implements:

- independent OpenSSL Ed25519 and X25519 key generation;
- EdDSA DPoP-shaped proof creation with method, exact HTTPS target, `jti`,
  `iat`, optional nonce, and access-token hash;
- a typed synchronous `IClientApi` boundary;
- a Qt Network `IClientApi` adapter with HTTPS-only production configuration,
  manual redirect rejection, no ambient cookie/auth reuse, TLS peer
  verification, total deadline, bounded request/response/header sizes, strict
  response shape/content-type/request-ID/ETag validation, and loopback HTTP
  enabled only by an explicit test flag;
- Windows current-user DPAPI persistence of private keys and the rotating
  refresh credential, with no access token in the normal credential store;
- Windows current-user DPAPI persistence of pending enrollment-completion state
  before the first completion request, with atomic replacement, a cross-process
  lock, bounded retry, and no enrollment-code/token/proof persistence;
- a separate bounded current-user DPAPI control-operation journal for
  refresh/reconcile/revoke; it may transiently retain the exact request
  credential or applied refresh outcome only while one ambiguous operation is
  pending and is not an ordinary access-token cache;
- enrollment, offline load, refresh rotation, profile fetch/revalidation,
  reconcile, and revoke state transitions;
- strict response bounds, ETag validation, and fail-closed recovery after
  ambiguous completion, refresh, or revoke outcomes;
- restart-safe enrollment-completion replay that retains the idempotency key but
  generates a fresh DPoP proof on every attempt, including safe offline handling
  of an expired replayed access token;
- restart-safe refresh/reconcile/revoke replay with one exact UUIDv4
  idempotency key, fresh request/proof identity, durable `prepared`/`applied`
  phases, binding validation, local-only applied recovery, and fail-closed
  operation barriers;
- exact-bound authorized-reset seams for expired pending enrollment and client
  control operations; external authorization and audit integration remain
  outside this local core;
- integration of accepted manifests with `ProfileLifecycle`,
  `TrustedManifestCache`, and authorized cache/version-state clearing;
- a desktop bootstrap composition that creates and executes the lifecycle in a
  dedicated Qt worker thread and publishes only enum-derived status/error codes
  plus a `profileReady` boolean through `ApplicationController`;
- a fail-closed build gate: the Windows composition is disabled unless CMake is
  explicitly given an origin-only HTTPS Client API URL, a manifest-signing key
  ID, and a pinned raw Ed25519 public key.

The default local mock artifact keeps this build gate disabled and explicitly
reports `unconfigured`. An enabled test build proves factory/composition
construction but uses a public RFC test key, not production trust material.
The lifecycle worker does not return tokens, enrollment material, manifests, or
credential envelopes to QML. The default composition declares no supported VPN
protocols, so an accepted profile cannot silently feed the `FakeVpnAgent`.
An explicitly IPC-configured composition may return only safe
profile/device/version/candidate/policy metadata after successful stage; the
ApplicationController then constructs the pinned local-agent bridge and never
falls back to the prototype path.

### Implemented bounded server-side boundary

The sibling `Devour/client_api` server-core slice now implements:

- strict FastAPI routes for all seven OpenAPI operations;
- exact configured-origin Ed25519 DPoP verification for signature, method,
  target, time, UUID `jti`, enrollment nonce, access-token hash, registered key,
  and durable replay uniqueness;
- numbered single-host SQLite migrations for challenge/device/profile/session,
  idempotency, rate, operation, and ordered outbox state;
- keyed digests instead of raw enrollment/access/refresh credentials;
- AES-256-GCM encryption of retained idempotent outcomes containing credentials;
- a durable challenge-completion reservation and stable operation ID for
  crash/concurrency-safe idempotent provisioning;
- refresh-family rotation/compromise, profile `200/304`, durable revoke, and
  reconcile/revoke outbox state;
- full Draft 2020-12 validation and exact device/profile/recipient binding of a
  provisioner-produced signed manifest;
- fail-closed runtime composition: absent real provisioner, signed catalog, and
  outbox adapters, readiness remains false and no fake credentials are emitted.

The server tests are in-process ASGI/HTTPX tests. They prove the server core,
not a deployed server, ingress TLS, Qt interoperability, real provisioning, or
production signing.

## Security basis

- RFC 9449 defines proof `jti`, HTTP method/URI binding, issued time, access-token
  hash, nonce behavior, and replay validation.
- RFC 9700 requires sender-constrained refresh tokens or refresh-token rotation
  for public clients; this design uses both device binding and rotation.
- OpenAPI 3.1 describes the contract but does not itself enforce runtime
  authentication, replay storage, rate limits, or redaction.

References:

- [RFC 9449: OAuth 2.0 Demonstrating Proof of Possession](https://www.rfc-editor.org/rfc/rfc9449.html)
- [RFC 9700: Best Current Practice for OAuth 2.0 Security](https://www.rfc-editor.org/rfc/rfc9700.html)
- [OpenAPI Specification 3.1.0](https://spec.openapis.org/oas/v3.1.0.html)

## Boundaries and consequences

- This ADR, OpenAPI document, and bounded server core do not create a production
  server. `Devour/client_api` still needs real bot/protocol provisioner,
  manifest/catalog signing, outbox handlers, production database/HA choice,
  ingress, key rotation, deployment, and legacy-flow regression evidence.
- A deterministic fake API may implement this contract for client tests, but it
  must never be presented as the production API.
- The Qt adapter sends the client contract and constructs DPoP targets from the
  configured origin plus fixed paths, but exact effective-target agreement with
  the future server verifier still requires staging interoperability evidence.
- Loopback HTTP tests exercise wire encoding, all operations, `200/304`,
  response/error mapping, bounds, timeout, redirects, duplicate keys/headers,
  request-ID correlation, ETag validation, and cookie containment. They do not
  prove a real TLS handshake, certificate/hostname validation, proxy behavior,
  production server compatibility, or server-side cryptographic proof
  validation.
- Windows client-core persists the pending enrollment-completion identity,
  challenge, nonce, exact idempotency key, and deadline before the first
  completion request. The desktop worker can resume that lifecycle, but the
  verified default artifact remains explicitly lifecycle-disabled.
- The bounded server core separately proves fresh-proof validation and encrypted
  original completion-outcome retention for the 86,400-second client retry
  window. End-to-end recovery still depends on deploying it with real providers
  and demonstrating the Qt client against that exact TLS/ingress/database
  composition.
- If no completion outcome was committed before the one-time challenge expired,
  the client retains fail-closed pending state. An exact-bound local authorized
  reset seam exists, but production still needs an authenticated authority,
  operator/UI flow, audit record, and replay policy.
- Refresh, reconcile, and revoke mutation retry state is persisted across
  process restart in the separate control-operation journal specified by
  `contracts/client-control-operation-journal-v1.md`. The journal can
  transiently retain an access token only for the single ambiguous operation;
  the normal device credential store still does not persist one.
- The local reset seam validates exact bindings and a lifecycle operation UUID,
  but does not prove that the caller is authorized. Production authorization,
  audit, staging/server interoperability, and operational recovery remain open.
- The deterministic fake API checks request boundaries and replay behavior but
  does not act as a cryptographic server verifier. Device-proof signature and
  claim verification are covered separately by the device-identity tests.
- The manifest version store serializes compare-and-advance, but version-state
  advance and manifest-cache replacement do not yet share one cross-process
  transaction. Races fail closed but can cause recoverable unavailability.
- Windows DPAPI protects confidentiality and integrity for the current user; it
  is not a hardware monotonic rollback anchor and does not prevent the same user
  from deleting or restoring protected files.
- The client must use exact request-target normalization compatible with RFC
  9449 before staging/server interoperability is accepted.
- Application-level buffers holding known request/response secrets are wiped,
  but Qt and the operating-system network stack may retain internal copies that
  this process cannot explicitly zero.
- An accepted manifest is not yet handed from the lifecycle worker to failover,
  credential decryption, or a privileged VPN agent. No real connection,
  offline VPN use, or failover claim follows from the desktop status wiring.
- Keychain/libsecret credential stores and non-Windows acceptance do not exist.
- Server signing-key distribution/rotation remains separate from device DPoP
  keys and must preserve the manifest trust-ring overlap rule from ADR 0002.
- Production and end-to-end enrollment remain NO-GO until the real server and
  deployment gates pass.
