# ADR 0017: Mobile encrypted profile stage and recovery

- Status: Accepted for portable control plane plus Android and Apple staging
  composition; mobile tunnel activation and native acceptance gated
- Date: 2026-08-10

## Context

ADR 0016 defines the small `RBMH0001` boundary that a future Android or Apple
packet engine can accept only after one WireGuard candidate has been decrypted,
validated, and had its endpoint resolved. The Android lifecycle previously used
`UnavailableLocalAgentClient`, so enrollment could create client-owned X25519
credentials but could not stage the signed manifest's HPKE candidate envelopes.
Passing `LocalAgentVpnProfileBinding` directly to a VPN service would still be
invalid: that binding contains no tunnel secret or route configuration.

Mobile staging has a different trust boundary from Windows. The client-owned
X25519 private key already lives in the platform secure credential record; a
second privileged desktop-style process is neither available nor required.
Nevertheless, plaintext WireGuard configuration must not become a cache format,
an Android intent extra, a log field, or a textual `wg-quick` handoff. Restart
recovery must also reject corrupt, rolled-back, equivocated, or re-enrollment-
mismatched state.

## Decision

1. Add portable `RBMS0001` storage around the exact canonical protocol-v5
   `StageProfileRequest` payload. Its fixed 44-byte header is eight magic bytes,
   a little-endian payload length, and a 32-byte SHA-256 digest. Payloads are
   bounded to 512 KiB and records to 524332 bytes. The digest is a corruption/
   CAS binding, not standalone authentication; the platform store must protect
   the complete record. Android uses the existing Keystore AES-256-GCM and
   `AtomicFile` record boundary; Apple uses the data-protection Keychain. Both
   use account `mobile-stage-profile-v1` inside a distinct profile-stage service
   namespace.
2. Re-encode every candidate request through `encodeStageProfilePayload()` and
   `decodeStageProfilePayload()` before storage. Wrong local-agent versions,
   non-canonical CBOR, malformed metadata, mixed recipient IDs, invalid enum or
   count values, oversized envelopes, truncation, trailing data, digest/length
   disagreement, and unknown record magic fail closed. Temporary record/payload
   vectors are wiped; the durable payload still contains only signed metadata
   and HPKE ciphertext, never decrypted WireGuard bytes.
3. Implement bounded atomic add/CAS replacement. An exact record retry is
   idempotent. For one profile/device enrollment, a lower manifest version is
   rollback and a different payload at the same version is equivocation. A
   higher version replaces only the exact observed binding. A newly authorized
   enrollment may replace a different profile/device record after its own
   credential and HPKE validation. A structurally corrupt but atomically read
   record may likewise be CAS-repaired only by a newly authenticated request;
   recovery itself never accepts it.
4. Add `MobileInProcessAgentClient`. It requires the current secure credential
   record to match the request's profile ID and device ID, requires
   `DeviceEncryptionKeyOwner::Client`, reconstructs an ephemeral X25519
   recipient only from that record, and requires every candidate recipient key
   ID to match. It opens every RFC 9180 envelope and applies the existing
   `validateProtocolConfiguration()` policy before committing the original
   ciphertext request. Recovery repeats record, credential, HPKE, and protocol
   validation. Plaintext and parsed key material remain RAII-owned secret
   objects and are destroyed after validation.
5. Advertise only protocol-v5 staging for `wg_adaptive`, with a conservative
   480-KiB request limit that leaves room below the exact persisted CBOR bound.
   The client does not publish an agent encryption identity because enrollment
   uses the client-owned identity. `sessionCommandsAvailable` and
   `healthCommandAvailable` remain false, and all inherited session/health
   methods remain unavailable.
6. Compose the client on Android and Apple with a second typed view of the same
   platform device-credential namespace plus a distinct profile-stage
   namespace. The shared lifecycle may now report a staged profile, but
   `ConfiguredClientLifecycleRuntime` cannot emit a connection profile without
   both session and health capabilities. The native packet-engine flag remains
   false on Android and `makeLocalAgentVpnAgentFactory()` remains empty on both
   platforms.
7. ADR 0018 subsequently adds selected-candidate reopen and Android endpoint
   preparation. Those operations are activation-time only and do not change
   this client's advertised session/health capabilities or durable ciphertext-
   only storage contract.

## Consequences

- Android and Apple enrollment/signed-manifest staging no longer depend on a
  fake or unavailable local agent. Restart recovery has an explicit portable
  contract, and plaintext configuration is not a durable representation.
- ADR 0018 now implements selected-candidate reopen, owned-underlay endpoint
  preparation, and `RBMH0001` encoding. A future single-owner packet engine must
  consume that handoff and its one-use route capability, then observe tunnel
  health/cleanup without logging secrets.
- Apple now composes the portable store/client through
  `AppleKeychainMobileStageProfileBackend`. A warning-clean host compile and the
  static composition contract cover this repository wiring only; no native
  Security.framework link, live Keychain, entitlement, simulator/device, or
  Network Extension evidence is claimed.
- Production remains `NO-GO`: no Android/iOS packet engine is linked, no mobile
  TUN is established, no packet/leak/kill-switch acceptance has run, and target
  compilation, signing, entitlements, provisioning, notices, and store review
  remain gated or not executed.

## Repository verification

- `mobile-stage-profile` covers control-plane-only capabilities; HPKE stage and
  restart recovery; absence of plaintext WireGuard bytes in the stored record;
  exact idempotency; bounded add/replace CAS conflict recovery; equivocation and
  rollback rejection; credential, recipient-key, ciphertext, protocol, and
  WireGuard-policy rejection; corrupt-record recovery failure and authenticated
  CAS repair; and obsolete enrollment-key rejection.
- `android-keystore-host-contract` compiles the typed Android adapter and proves
  that its non-Android path returns an unprotect failure before JNI.
- `production-runtime-contract` pins the record bounds, canonical codec,
  SHA-256/CAS operations, client-owned key requirement, HPKE/policy calls,
  control-plane-only capabilities, Android Keystore and Apple Keychain
  adapters/compositions, and continued empty VPN factories.
