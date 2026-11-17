# ADR 0022: Build-provisioned current and next signing pins

Status: decision accepted; static current/next trust implemented and locally verified; live rollover gated.  
Date: 2026-09-16

## Context

The shared manifest and public-catalog trust services already select Ed25519
public keys from a map by `signature.key_id`. The configured application
previously provisioned only one entry, making a planned signing-key rollover
depend on an abrupt client/server cutover. This decision adds a bounded
overlap ring without making a profile, imported file or API response a source
of new trust roots.

## Configuration and validation

[`ClientSigningTrust.cmake`](../../cmake/ClientSigningTrust.cmake) owns these
public build settings:

| Role | Key ID | Raw Ed25519 public key |
| --- | --- | --- |
| Current, required for configured lifecycle | `DEVOUR_MANIFEST_SIGNING_KEY_ID` | `DEVOUR_MANIFEST_SIGNING_PUBLIC_KEY_HEX` |
| Next, optional overlap pin | `DEVOUR_MANIFEST_NEXT_SIGNING_KEY_ID` | `DEVOUR_MANIFEST_NEXT_SIGNING_PUBLIC_KEY_HEX` |

Each ID is a 1-64 character lowercase ASCII token matching
`[a-z0-9][a-z0-9._-]*`. Each key is exactly 64 hexadecimal characters encoding
32 public bytes. Either both next settings are empty or both must be valid.
The current and next IDs must differ, and their decoded public bytes must
differ even when their hexadecimal letter case differs. A next-only
configuration is invalid; promotion means placing that pin in the current
settings. Existing valid current-only settings remain compatible.

Validation also runs for supplied values in lifecycle-disabled builds,
because these settings are substituted into a generated C++ header. Only a
disabled lifecycle with all four settings empty omits the ring. Malformed
configuration fails at configure time; it is not silently reduced to the
valid subset. Raw-key validation retains the existing 32-byte encoding
contract; this change does not add a new Ed25519 point-validation policy.
Actual document acceptance still requires successful Ed25519 verification.

The generated `ClientBootstrapConfiguration.h` publishes the two pairs as
constants. The shared
[`trustedSigningKeysFromConfiguration`](../../src/profile/SigningTrustConfiguration.cpp)
helper repeats the shape, pair and distinctness checks before constructing
`TrustedSigningKeys`. Configured runtime passes the resulting ring to both
manifest and public-catalog trust services. Unknown key IDs and invalid
signatures fail before protected version state is advanced.

"Next" is an operational label, not a dormant permission: both pins are
trusted immediately in an overlap artifact. Neither pin is preferred by the
verifier; the document selects one, and only its matching public key verifies
the signature. A document cannot append a key, replace a pin, or disable
verification. Schema-2 version, epoch, audience, validity, boot proof and
privileged staging checks are unchanged by a signing-key rollover.

## Planned operational rotation

1. Provision the new signing private key through the independently approved
   signer-custody process. Obtain and independently verify only its public
   key and a distinct key ID for the application build. Do not put signer
   private keys in this repository, CMake cache, application package or logs.
2. Release an authenticated overlap client artifact with the existing pin as
   current and the new pin as next. Keep the issuer signing with the existing
   key while deploying and verifying that artifact across the supported
   client population. Unupgraded current-only clients cannot accept the new
   signer. A client-version floor is a compatibility gate, not proof that a
   particular binary contains the intended pins.
3. Verify actual manifest and catalog signatures from each signer against the
   shipped overlap artifact, including rejection of unknown IDs, mismatched
   key bytes and malformed documents. Preserve the existing schema/protocol
   rollout boundary; adding a next pin does not make v5 ciphertext compatible
   with protocol 6.
4. Switch both the profile and catalog issuer to the new signing ID/key using
   its controlled deployment procedure. New profiles must continue to advance
   version and nondecreasing schema-2 epoch as required by the existing
   publication contract. Do not reset anti-rollback state to facilitate the
   rotation. Monitor real refresh/enrollment/import and catalog acceptance.
5. After the old-signature retention window, supported-client deployment and
   operational rollback requirements are satisfied, release an authenticated
   artifact with the new pin as current and the old pin omitted. The next slot
   may then be empty or contain a separately approved future key. Old cached
   documents fail fresh signature acceptance in that artifact; protected
   version history is preserved.

The overlap duration is an operational decision based on deployed clients,
signed profile/catalog lifetimes and incident response, not an unbounded
offline exception. If rollback to the old signer is needed during overlap,
it must still issue valid new versions and epochs. Removing a pin changes the
next artifact's trust policy; it does not mutate already installed artifacts.

## Revocation and remaining boundaries

This is a static two-key ring, not online key revocation. A new artifact that
omits the old pin rejects new trust acceptance under that ID, but an older
artifact continues trusting its embedded pin. Pin removal also does not
retroactively invalidate an already staged agent profile or rotate/revoke VPN
credentials; their existing validity and explicit lifecycle controls still
apply. A compromise therefore requires the separately controlled incident,
issuer/device/profile revocation and authenticated application update paths;
ordinary planned overlap is not a substitute for that response.

There is no network-delivered trust-root replacement, signed root metadata
chain, threshold-root authorization or emergency revocation protocol in this
change. HSM/KMS-backed signer custody, operator approval/audit, live signer
rollover, protected distribution of pin-removal artifacts and native/live
deployment acceptance remain external or separately unimplemented gates.
Public configuration and local tests do not close them.

## Verification scope

The CMake test matrix in
[`ClientSigningTrustTests.cmake`](../../tests/cmake/ClientSigningTrustTests.cmake)
checks valid current-only/overlap input and malformed, incomplete, duplicate
and lifecycle-disabled injection cases without a compiler or signer material.
[`SigningTrustConfigurationTests.cpp`](../../tests/unit/SigningTrustConfigurationTests.cpp)
covers runtime parsing and actual current/next manifest and catalog signature
verification, rejection before version-state writes, and removal of the old
pin. Integration/build results belong in the active plan's evidence ledger;
this ADR does not claim a live signer rollover was executed.
