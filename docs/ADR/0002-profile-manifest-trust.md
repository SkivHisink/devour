# ADR 0002: Profile manifest trust contract

Status: accepted for schema version 1  
Date: 2026-07-25

## Context

The client must continue using a cached manifest when the Client API is down,
but must reject local tampering, rollback, expired policy, ambiguous JSON, and
an untrusted signing key. The master plan requires signature, expiry, and
rollback rejection before Stage 1 can be considered complete.

## Decision

### Signature

- `signature.alg` is `ed25519`; `signature.canonicalization` is
  `devour-json-v1`.
- `signature.value` is exactly 64 bytes encoded as canonical padded base64.
- Signing keys are raw 32-byte Ed25519 public keys provisioned by the
  application and selected by `signature.key_id`.
- Verification uses OpenSSL EVP one-shot Ed25519 verification. No digest name
  is supplied to the Ed25519 operation.

### Canonical bytes

The signature covers the parsed manifest after removing only the complete
top-level `signature` object. Version 1 permits only schema-defined values:

- JSON objects, arrays, booleans, unsigned integers, and strings;
- no floating-point or null values;
- token-like strings and timestamps restricted to ASCII;
- unique object keys.

The unsigned object is serialized as compact UTF-8 JSON with object keys sorted
lexicographically at every depth and no insignificant whitespace. This is a
schema-specific canonicalization profile, not a claim of general RFC 8785
support.

### Time

- `issued_at` and `expires_at` use exact UTC `YYYY-MM-DDTHH:MM:SSZ`.
- `expires_at` must be later than `issued_at`.
- A bounded forward clock skew may be accepted for `issued_at`.
- Expired manifests are not accepted by this trust service.
- Maximum manifest lifetime is client-bounded even when the document is validly
  signed.

### Audience and compatibility

- The signed `device_id` must match the enrolled local device.
- Every candidate has a typed credential envelope whose signed
  `recipient_key_id` must match the local device encryption key ID.
- `min_client_version` is checked against the running client version.
- Every protocol code must resolve to a locally installed/allowed adapter.
- At least two candidates must declare distinct `fault_domain` values before
  the manifest is treated as a failover-capable profile.

### Rollback and equivocation

After signature and time validation, the client computes SHA-256 over canonical
unsigned bytes and calls one atomic version-store operation:

- higher version: store version and digest;
- same version, same digest: idempotent success;
- lower version: rollback rejection;
- same version, different digest: conflict/equivocation rejection.

The state key is `profile_id`, not `(device_id, profile_id)`. Device audience is
validated before the store call, but changing enrollment identity must not
silently split or reset rollback history for the same profile. Any authorized
state reset must be a separate explicit lifecycle operation.

The production version store must be backed by secure OS state. This slice
defines and tests the atomic interface but does not pretend that an in-memory
test implementation is secure persistence.

## Dependencies

- OpenSSL is consumed only through `OpenSSL::Crypto`; the pinned vcpkg port
  declares Apache-2.0.
- nlohmann-json is consumed through `nlohmann_json::nlohmann_json`; the pinned
  vcpkg port declares MIT.
- Exact versions and registry state are pinned by `vcpkg.json`.
- Acceptance and Release builds require vcpkg manifest mode, the repository
  manifest root, reviewed target/host triplets, and dependency paths beneath the
  selected target installation. An explicit local option permits only Debug
  workstation builds with tests enabled, FetchContent nlohmann-json, and an
  older API-compatible OpenSSL. CMake labels that path non-acceptance; it may
  exercise the mock GUI but cannot expose or select Release or support a
  production claim.

## Consequences

- Server implementations must reproduce the schema-v1 canonicalization exactly.
- Key rotation requires the application key ring to contain old and new key IDs
  during the overlap window.
- A future change of signature or canonicalization creates a new schema version;
  it must not silently reinterpret schema 1.
- The cached file and Windows secure-state persistence implementation are
  specified by `docs/ADR/0003-manifest-cache-and-windows-version-state.md`.
  Client API/lifecycle integration, other operating systems, and the remaining
  local-attacker acceptance work stay separate.
