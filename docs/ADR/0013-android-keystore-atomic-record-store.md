# ADR 0013: Android Keystore-wrapped atomic record store

- Status: Accepted for repository implementation; native acceptance gated
- Date: 2026-08-10

## Context

The portable client lifecycle already defines bounded, versioned records for
device credentials, pending enrollment, catalog refresh, manifest/catalog
versions, crash-safe client-control operations, and failover state. Android
previously selected the unavailable composition, so those records had no
platform storage implementation.

Android Keystore stores cryptographic keys rather than arbitrary application
records. The record therefore needs an app-private ciphertext file, crash-safe
replacement, serialization across threads and processes, explicit compare-and-
swap bindings, a stable JNI error contract, and a recovery policy for missing
or invalidated keys. The implementation must not assume that StrongBox or
hardware backing exists on every supported device.

## Decision

Use one `AndroidKeystoreRecordStore` boundary for all six typed adapters:

1. Java creates or loads an AES-256 key from the `AndroidKeyStore` provider.
   The key authorizes encrypt/decrypt with GCM and no padding, requires
   randomized encryption, is not user-authentication-gated, and is never
   exported to C++.
2. The app stores one `RBAK0001` AES-GCM ciphertext envelope per hashed
   service/account identity under
   `Context.getNoBackupFilesDir()/devour-secure-state-v1`. The package name,
   service, and account are authenticated as AAD. Raw identities and CAS
   bindings are not file metadata.
3. The decrypted `RBAP0001` payload contains the bounded CAS binding and opaque
   portable record together. Conditional replace/delete uses
   `MessageDigest.isEqual`; create, replace, read, and delete are performed
   while holding both a static JVM monitor and a bounded per-record
   `FileChannel.tryLock()` process lock.
4. `AtomicFile.openRead()` is read through a bounded stream.
   `startWrite()` is completed only by `finishWrite()`; every unsuccessful
   write calls `failWrite()`. Code does not inspect or mutate the base path
   behind `AtomicFile`.
5. Java returns an exact `RBAR0001` envelope with one of seven stable statuses:
   success, not found, access denied, decode failure, invalid record, conflict,
   or storage failure. C++ rejects unknown statuses, error payloads, trailing
   bytes, truncation, and payloads above the configured record limit.
6. Existing ciphertext without its Keystore key fails closed; the key is not
   silently regenerated. Removing a record does not delete its key, allowing a
   later fresh record in the same installation. App-private no-backup files and
   app-scoped keys define the intended uninstall/reinstall boundary, which must
   still be verified on supported devices and OS versions.
7. Android lifecycle composition injects credentials, pending enrollment,
   client-control recovery, separate profile/catalog version stores, and
   catalog-refresh state. At this ADR's acceptance point it used
   `UnavailableLocalAgentClient` and returned empty VPN/failover factories.
   ADR 0015 later composes failover persistence and ADR 0017 replaces only the
   unavailable staging client with a ciphertext-only in-process client; the VPN
   factory remains empty. Keystore readiness still cannot imply a foreground
   `VpnService` or production VPN readiness.

## Consequences

- Portable codecs and atomic state machines remain the authority for schemas,
  monotonic version decisions, stale-writer rejection, and reset semantics.
- The filesystem holds ciphertext plus non-secret hashed identity/lock files;
  keys remain non-exportable, but hardware backing is neither required nor
  claimed.
- A non-Android host-contract compiles all typed adapters and returns
  `AccessDenied` before JNI. It is useful regression evidence, not Android
  Keystore evidence.
- Android target compilation, Java toolchain validation, API 28/36 behavior,
  locked/rebooted device behavior, uninstall/reinstall, concurrent processes,
  corruption, power loss, APK/AAB packaging, and physical-device acceptance
  remain open gates.

## Repository verification

- `android-keystore-jni-protocol` covers exact success/error envelopes and
  rejects bad magic, unknown status, error payloads, trailing/truncated data,
  and oversized payloads.
- `android-keystore-host-contract` covers configuration/input validation,
  complete typed-adapter linkage, and fail-closed behavior for every low-level
  operation on a non-Android host.
- `production-runtime-contract` locks the Android composition, Qt package source
  wiring, JNI boundary, Keystore/AES-GCM policy, no-backup/AtomicFile/process-
  lock requirements, all six typed adapters, and the empty VPN/failover
  factories.
