# Devour credential envelope v1

Status: normative for envelope version `1`  
Date: 2026-09-16

## Purpose and scope

This contract defines the bytes carried by
`candidates[*].config_envelope.ciphertext` in a schema-1 or schema-2 profile
manifest and by `encrypted_configuration_bstr` in local-agent protocol v6.

The envelope encrypts one non-empty protocol configuration to the X25519
identity identified by the signed `recipient_key_id`. It does not authenticate
the control-plane sender by itself. Sender authenticity and authorization come
from the already accepted Ed25519-signed manifest; the envelope provides
recipient confidentiality, AEAD integrity and binding to that manifest's
candidate metadata.

## Cryptographic suite

Envelope version `1` is exactly RFC 9180 HPKE Base mode with:

| Parameter | Value |
|---|---|
| Mode | `0x00` — Base |
| KEM | `0x0020` — DHKEM(X25519, HKDF-SHA256) |
| KDF | `0x0001` — HKDF-SHA256 |
| AEAD | `0x0001` — AES-128-GCM |
| Sequence number | `0` |
| `info` | UTF-8/ASCII `Devour credential envelope v1` |

AES-128-GCM is intentional: it is the RFC 9180 Appendix A.1 X25519 test-vector
suite and provides the same 128-bit classical security target as X25519. No
algorithm negotiation occurs inside version `1`.

Implementations must reject an X25519 derivation whose shared secret is all
zero. They must authenticate the complete AAD before exposing plaintext.

Normative primitive definition and vector:

- [RFC 9180: Hybrid Public Key Encryption](https://www.rfc-editor.org/rfc/rfc9180.html)
- [RFC 7748: Elliptic Curves for Security](https://www.rfc-editor.org/rfc/rfc7748.html)

## Recipient identity

The manifest field is exactly:

```text
recipient_key_id =
  "x25519-" + lowercase_hex(SHA-256(raw_public_key))[0:56]
```

The resulting identifier is 63 ASCII characters. The raw X25519 public key is
32 bytes. The agent must:

1. validate that its stored private key derives its stored public key;
2. validate the canonical key ID from that public key;
3. compare the signed/staged `recipient_key_id` with the stored key ID before
   HPKE decapsulation;
4. fail closed on any mismatch, malformed envelope, low-order/all-zero result,
   AEAD failure or cryptographic-provider failure.

The private key never appears in a manifest or local IPC message.

## Wire encoding

RFC 9180 does not prescribe an application wire format. Version `1` uses:

```text
envelope = enc || ct
```

where:

- `enc` is the 32-byte serialized ephemeral X25519 public key;
- `ct` is the RFC 9180 single-shot AES-128-GCM output;
- the 16-byte GCM authentication tag is the final 16 bytes of `ct`;
- no nonce, suite ID, recipient key or plaintext length is encoded separately;
  those values are fixed or derivable for version `1`.

For a plaintext of `N` bytes, the envelope is exactly `N + 48` bytes. `N` must
be at least 1. The decoded envelope must not exceed 196,608 bytes, so plaintext
must not exceed 196,560 bytes.

The manifest JSON represents these bytes with canonical padded base64 under the
existing schema. Local IPC transports the decoded bytes as a CBOR byte string.

## Authenticated application data

AAD is deterministic binary data. Integer fields are unsigned big-endian.
Strings are their exact UTF-8 bytes prefixed by an unsigned 16-bit big-endian
byte length. No Unicode normalization, case folding or terminator is applied.
All strings must already satisfy the manifest/local-agent contract.

```text
aad =
  ascii("Devour.CredentialEnvelope.AAD.v1") ||
  u32(local_agent_protocol_version) ||
  u32(envelope_version) ||
  lp16(profile_id) ||
  lp16(device_id) ||
  u64(manifest_version) ||
  u32(connect_grace_seconds) ||
  u8(validity_present) ||
  validity_fields_if_present ||
  lp16(candidate_id) ||
  lp16(entry_code) ||
  lp16(fault_domain) ||
  lp16(protocol) ||
  u32(priority) ||
  u8(transport) ||
  u8(probe_policy) ||
  lp16(expected_exit_region) ||
  lp16(recipient_key_id)
```

For the current contract, `local_agent_protocol_version` is `6` and
`envelope_version` is `1`.

Schema 1 encodes `validity_present = 0` and no validity fields. Schema 2
encodes `validity_present = 1`, followed by these signed fields in exactly
this order (all integers are unsigned big-endian 64-bit values):

```text
u64(issued_at_unix_seconds) ||
u64(refresh_after_unix_seconds) ||
u64(not_before_unix_seconds) ||
u64(offline_usable_until_unix_seconds) ||
u64(continue_existing_until_unix_seconds) ||
u64(not_after_unix_seconds) ||
u64(epoch) ||
lp16(boot_session_id) ||
u64(boot_elapsed_milliseconds)
```

All values are taken from the final signed manifest. The validity fields
must satisfy the exact ordering, positive integer, year-2100 upper bound,
48-hour offline maximum and 24-hour continuation maximum in
[local-agent protocol v6](local-agent-cbor-v6.md). An invalid validity shape
is rejected as invalid context before encryption or decryption.

`boot_session_id` is exactly 64 lowercase hexadecimal ASCII characters. Its
encoding is the big-endian 16-bit byte length `0x0040`, followed by those 64
ASCII bytes, not 32 decoded hexadecimal bytes. The value is an opaque
HMAC-SHA256 issuance proof produced by the privileged agent over its raw OS
boot identity and the paired elapsed value, with its protected identity key
and the domain defined in [local-agent protocol v6](local-agent-cbor-v6.md).
The raw OS boot identity and private key never leave the agent. The issuer
echoes and signs the proof without knowing the HMAC key. Replacing the proof
or elapsed value changes the AAD; a signed pair is also independently
verified by the privileged lease against the current boot. The field is
required for schema 2, including otherwise valid cached manifests whose
version was never staged before the reboot.

The final elapsed value is the unsigned millisecond sample accompanying the
issuance proof in privileged capabilities. It is freshly sampled before each issuance
request and signed with the server's `issued_at`; the consumer derives a
minimum current time by adding the elapsed delta to that signed issuance
time. Replaying a previously issued higher-version cache within the same boot
therefore cannot restart its lifetime. A signed future elapsed sample is
rejected as untrusted clock evidence. Substituting a future elapsed value
beside an earlier valid proof remains invalid after waiting for that value:
the HMAC binds the exact elapsed sample, not just the boot identity.
Transport values are the local-agent protocol values:

| Value | Transport |
|---:|---|
| 0 | UDP |
| 1 | UDP/QUIC |
| 2 | TCP |
| 3 | TCP/TLS |

Probe policy values are:

| Value | Policy |
|---:|---|
| 0 | `tunnel-native+https204` |

`expected_exit_region` is the signed
`exit_policy.region`, encoded exactly as its canonical lowercase ASCII bytes.
`connect_grace_seconds` is the signed
`failover.connect_grace_sec` and must be in the inclusive 5–120 range.

Consequently, moving ciphertext between profiles, devices, manifest versions
or candidates, changing routing metadata, changing the protocol/transport,
probe policy or expected exit region, or substituting a recipient causes AEAD
authentication to fail.

Protocol v5 ciphertext is not valid v6 ciphertext even when all other metadata
looks identical. Adding, removing, or changing validity, any of its nine
fields, or connect grace changes AAD. Upgrade requires reissuing and
restaging the envelope under the v6 AAD;
relabelling is rejected.

## Sender requirements

For each candidate, the control-plane provisioner must:

1. use the exact public key and key ID accepted during enrollment;
2. generate a fresh HPKE ephemeral key pair for every envelope;
3. build AAD from the final values that will be signed into the manifest;
4. produce `enc || ct`, base64-encode it and set envelope version `1`;
5. sign the complete manifest only after all envelope bytes and metadata are
   final;
6. never retain or log plaintext protocol credentials, ephemeral private keys
   or derived HPKE secrets beyond the bounded provisioning transaction.

An idempotent enrollment/reconcile replay returns the originally committed
signed manifest and envelope bytes. It must not silently create a differently
encrypted payload under the same logical idempotency outcome.

## Recipient requirements and plaintext lifetime

The privileged agent must:

1. revalidate recipient identity and all size bounds;
2. derive the exact AAD above;
3. open every candidate envelope before accepting the stage transaction;
4. reject the whole transaction if any candidate fails;
5. retain successful plaintext only in move-only, explicitly wiped buffers for
   the shortest adapter preparation/apply scope;
6. never send plaintext to the GUI, QML, logs, diagnostics, the journal or an
   unprivileged process;
7. persist only the original encrypted stage payload and its digest when
   restart recovery requires durable state.

The current network-inert service path implements steps 1–4 and destroys all
decrypted buffers before it returns the stage response. A production adapter
will consume those buffers inside the same privileged transaction; it must not
weaken this lifetime rule.

## Failure surface

Internal code may distinguish invalid context, recipient mismatch, malformed
ciphertext, key agreement failure, authentication failure and provider failure
for tests and stable redacted diagnostics. Local IPC maps all envelope-open
failures to the single typed `rejected` result. Error messages must not include
key IDs, ciphertext, plaintext, profile/candidate values or provider error
queues.

## Interoperability evidence

`tests/unit/CredentialEnvelopeTests.cpp` pins:

- the RFC 9180 Appendix A.1 Base-mode decryption vector;
- fixed schema-1 and schema-2 application envelopes independently produced
  by `tests/contract/credential_envelope_reference.py` with Python
  `cryptography` for local-agent protocol v6;
- exact application AAD bytes for both vectors;
- the checked-in `devour-manifest-v6-vector.json` emitted by the separate
  Devour production issuer module: exact canonical manifest/AAD bytes and
  decryption of both actual signed candidate envelopes, with protocol
  downgrade, validity stripping and epoch-substitution rejection;
- randomized application round trip;
- metadata, every signed validity field, validity addition/removal,
  connect-grace, expected-region and supported-policy substitution,
  recipient
  mismatch, tag tamper, wrong key,
  low-order/all-zero input and size bounds.

The independent producer first reproduces the published v5 envelope before
printing the v6 vectors. It uses public deterministic test keys only; its
fixed ephemeral key is unsuitable for production issuance.

The cross-repository fixture is emitted with
`py -3.9 -m client_api.tests.manifest_v6_vector` in the Devour repository.
That emitter invokes `client_api.manifest_crypto` signing, canonicalization
and HPKE production functions, using documented synthetic keys. The C++
`ManifestTrustTests` separately verifies the actual producer Ed25519 signature,
epoch persistence, idempotent replay, capability/time gates and altered
deadline/epoch/ciphertext rejection without re-signing the fixture in C++.

`tests/unit/WindowsNamedPipeAgentTests.cpp` additionally proves that the
cross-process agent accepts correctly encrypted staging and returns `rejected`
for tampered or wrong-recipient envelopes.
