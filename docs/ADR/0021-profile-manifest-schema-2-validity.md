# ADR 0021: Boot-bound profile validity and production handover

Status: decision accepted; implementation integrated; current acceptance gates tracked in plan 08.
This ADR records the implemented contract and scoped repository evidence, not
production acceptance.  
Date: 2026-09-16  
Release boundary: coordinated, disconnected client/agent 0.3.0 upgrade.

## Context

Schema 1 has one `expires_at` boundary. It cannot independently express soft
refresh, activation, the last permitted new offline connection, and bounded
continuation for an established tunnel. Its original meaning must remain intact.

Wall time alone cannot establish elapsed offline lifetime. Restart, suspend,
reboot and a moved wall clock must not create a fresh lease. A higher manifest
version alone does not prove fresh issuance: a cached, previously unseen
higher version could otherwise be installed under a rolled-back wall clock.
Even a boot nonce alone cannot close that case within the same boot. Schema 2
therefore binds server issuance time to an agent-authenticated proof of the
local boot identity and an elapsed-time sample taken before the authenticated
issuance request. The local boot identity itself is not sent to the issuer.

The earlier parser-only restriction is superseded. Configured composition now
accepts schemas `{1, 2}` and stages schema 2 through protocol 6. This is an
implementation decision; native and operational acceptance remains separate.

## Signed manifest, wire and HPKE contract

Schema 2 is an exact separate JSON shape in
[`profile-manifest-v2.schema.json`](../../contracts/profile-manifest-v2.schema.json).
It omits `expires_at` and requires `refresh_after`, `not_before`,
`not_after`, `offline_usable_until`, `continue_existing_until`, positive
integer `epoch`, `boot_session_id`, and `boot_elapsed_milliseconds`.

Despite its wire name, `boot_session_id` is an opaque authenticated proof, not
the raw boot identity. It is exactly 64 lowercase hexadecimal characters
encoding HMAC-SHA256 under the agent's protected HPKE identity private key.
The authenticated input is the domain `Devour.ProfileValidity.Issuance.v1`,
the 64-character local boot identity and the paired elapsed sample as a
big-endian u64. `boot_elapsed_milliseconds` is that sample, obtained together
with its proof from the privileged agent before HTTP issuance. The issuer
signs the supplied pair unchanged; it does not receive the HMAC key or raw
boot identity. The client cannot replace either field with a wall-clock
estimate or mint a proof for an unobserved future elapsed value.

The shared
[`ProfileValidityProof`](../../src/agent/ProfileValidityProof.cpp) implementation
wraps the native clock, samples both values together and permits proof
recomputation only at or before the latest valid elapsed observation. A new
capability sample at a different elapsed value has a different proof within
the same boot. The proof's meaning changes no field name, wire length or AAD
layout.

Unknown, missing, duplicate, mixed-schema, floating-point and null fields
remain rejected. Schema 2 requires `devour-json-v2`; schema 1 retains its
original shape, `expires_at` and `devour-json-v1`.

The signed order is:

```text
issued_at <= not_before <= refresh_after
          < offline_usable_until
          <= continue_existing_until <= not_after
```

Before `not_before`, a new session is rejected. At or after
`offline_usable_until`, stage/connect/reconnect is rejected. An established
tunnel may continue only until `min(continue_existing_until, not_after)`.
Soft refresh extends neither boundary. The configured maximum remains 48
hours from `issued_at` to `offline_usable_until`, with at most 24 additional
hours of continuation grace. The proposed 90-day policy is not approved.

[`LocalAgentContract.h`](../../src/agent/LocalAgentContract.h) defines protocol
6. The stage payload has seven elements, with validity last. Schema-1 validity
is null. The final schema-2 validity contract is an exact nine-element array:
issued, refresh, not-before, offline-until, continue-existing-until, not-after,
epoch, boot proof, boot elapsed milliseconds. Capabilities are an exact
eight-element array; the final two fields carry the paired boot proof and
elapsed sample, or the unavailable representation. Wrong lengths, incomplete
pairs and malformed values fail closed in
[`LocalAgentWire.cpp`](../../src/agent/LocalAgentWire.cpp).

All those fields are also HPKE associated data. After protocol/envelope
metadata, profile/device/version and connect grace, AAD contains a
validity-present byte, seven big-endian u64 validity integers, the boot proof as
`lp16` ASCII (big-endian u16 byte length followed by its 64 bytes), and the
big-endian u64 boot elapsed sample. Candidate metadata follows. Signature and
encrypted credential bind the same proof, elapsed sample and deadlines;
changing signed metadata cannot make ciphertext issued under another AAD
decrypt. The implementation is
[`CredentialEnvelope.cpp`](../../src/agent/CredentialEnvelope.cpp).

## Effective time, replay and reboot

[`ProfileValidityLease`](../../src/agent/ProfileValidityLease.cpp) combines
wall time, suspend-inclusive elapsed time and protected history. In addition
to current wall time and the already-observed time floor, effective time must
be at least:

```text
signed issued_at
+ floor((current_boot_elapsed_ms - signed boot_elapsed_milliseconds) / 1000)
```

The agent recomputes the HMAC using its current local boot identity, protected
identity key and the **signed** elapsed value, then compares it with the
signed proof in constant time. The current elapsed value must not precede the
signed sample. Neither the agent nor the client compares the signed proof
with the proof from a separately captured, later capability sample. The raw
boot identity is retained only in the local clock/anchor state, where it also
detects a changed boot during continuation and restoration.

This floor is derived from server-signed issuance time and the original
authenticated pre-request sample. It does not start when a manifest is first
staged or when a process restarts. Thus a previously unseen cached higher
version cannot gain a new offline lifetime,
including within the same boot after wall-clock rollback. Network latency
between sampling and issuance conservatively consumes time.

Local anchors and checkpoints additionally retain the maximum of observed
wall time, anchor-derived elapsed time and prior effective time. Exact replay
preserves its anchor. Backwards wall/elapsed samples, missing clock sources
and changed boot identities produce `ClockUntrusted`. Expiry and clock
failure are durable terminal observations for the rejected version. Forward
wall-clock jumps are checkpointed so process restart cannot forget their
floor. A fresh signature is not permission to erase protected rollback
evidence or ignore invalid time.

Restoration is deliberately conservative when the saved effective floor is
ahead of the raw local wall clock. The protected checkpoint currently stores
that effective floor as its wall-time anchor. Even within the same boot, a
restart with raw wall time below that anchor returns `ClockUntrusted`; it
does not discard the floor to gain availability. An uninterrupted lease can
still use its authenticated elapsed clock. Recovery requires clock-health
correction and fresh, higher-version fenced issuance. Seamless offline
restoration while the local clock remains behind the effective floor is not
promised. `ProfileValidityProofTests` covers this explicit product constraint.

The local platform clock and boot-identity sources, before authenticated proof
construction, are:

- Windows `GetTickCount64` with a protected boot/session anchor. LocalSystem
  uses a random volatile machine registry marker created atomically, because
  the service account has no suitable interactive logon timestamp.
- Linux `CLOCK_BOOTTIME` paired with the kernel boot UUID.
- Apple `mach_continuous_time` paired with `kern.bootsessionuuid`.
- Android `elapsedRealtime` paired with a protected unpredictable identity
  associated with OS boot count. A readable counter alone is not the nonce.

Failure to obtain or validate a platform sample does not fall back to
wall-clock-only authorization. Service/process restart within the same boot
can restore a protected elapsed anchor. Reboot changes boot identity: even an
unseen, correctly signed higher cached version from the previous boot is
rejected. Recovery requires authenticated issuance of a higher version signed
for a current-boot authenticated proof and paired pre-request elapsed sample,
with matching new HPKE envelopes. Schema-2 activation after a new OS boot
therefore requires online issuance.

## Durable version and validity state

The client manifest-version store atomically compares `(version, epoch,
digest)`. Schema 1 uses epoch zero and legacy `RBMV0001`; schema 2 uses
`RBMV0002`. A successful higher-version advance migrates legacy state.
Lower version/epoch, schema downgrade after a nonzero epoch, and same-version
changed epoch/digest are rejected. Authorized lifecycle reset is the explicit
boundary for discarding enrollment history.

Windows protected stage journals retain the staged request, validity anchor,
checkpoint and terminal failure. The SYSTEM-owned journal also retains a
bounded set of retired managed profile IDs (stored as digests), versions and
epochs. Switching the active profile, device enrollment or local key source
cannot discard a profile's floor. A retired profile needs a newer version to
return because its old validity anchor is no longer available. Linux's
root-owned sealed profile-validity
store retains version, epoch, stage digest, signed validity, clock state and
tombstone. Mobile stage and native service/provider records use
platform-protected atomic add/CAS storage to retain anchors and terminal
failure across process recreation. Normal disconnect, expiry cleanup and
explicit release of traffic protection do not erase this history. Native
platform acceptance of those implemented paths remains pending.

Mobile composition also creates or loads the agent HPKE identity in a
separate protected record **before enrollment**, so initial capabilities and
issuance already use the same authenticated proof mechanism. Enrollment
retries do not replace that identity. Once enrollment references an
agent-owned identity, a missing or invalid protected record fails schema-2
proof availability closed rather than generating a replacement key. See
[`MobileInProcessAgentClient::loadAgentIdentity`](../../src/agent/mobile/MobileInProcessAgentClient.cpp).

## Client refresh and real issuer

[`ConfiguredClientLifecycleRuntime.cpp`](../../app/ConfiguredClientLifecycleRuntime.cpp)
explicitly enables `{1, 2}`. Activation validates the signed proof's shape,
the complete proof/elapsed capability pair, and that the signed elapsed value
does not exceed the fresh privileged elapsed sample before handing encrypted
candidates to the agent. It passes the originally captured signed proof
unchanged, without comparing it with the different proof from a later
capability sample. The agent verifies the HMAC at the signed elapsed value
and enforces the signed lifetime.

Signed `refresh_after` feeds the existing persisted jitter, attempt guard
and bounded retry schedule. A failed guard write blocks profile network work.
Failed fetch or stage preserves the previous published binding and its
original deadlines. A successfully staged replacement can update the
connection controller; explicit revocation clears the prior binding.
Unchanged overdue soft deadlines do not create a minimum-interval fetch loop.

The client refreshes its authenticated session if needed and calls
`GET /v1/profile`. It supplies its compiled version and current privileged
boot context. The API version header is `X-Devour-Client-Version`; the boot
proof header retains the name `X-Devour-Profile-Boot-ID`, accompanied by the
paired `X-Devour-Profile-Boot-Elapsed-Ms` sample defined in the Client API
contract. Neither header contains the raw local boot identity. Enrollment
completion likewise binds issuance to the sampled boot context. A rejected expired or
untrusted-clock profile can request fenced recovery using
`X-Devour-Profile-Refresh: required`, `X-Devour-Profile-Min-Version` and the
current ETag. The response still passes signature, shape, version, epoch,
boot, elapsed-time and agent-stage checks. A 304 bypasses none of them.

The corresponding real issuer is `Devour/client_api`:
`manifest_policy.py` and `manifest_crypto.py` produce the bounded signed
schema and protocol-6 AAD; `bot_wireguard_provider.py` and
`bot_manifest_renewal.py` require readback proof of the active plan and
existing peers before same-credential renewal. Renewal creates a new signed
version and newly encrypted envelopes. Credential rotation remains unsupported.

`service.py::get_profile` and `_renew_profile_if_due` renew on the soft
deadline, compatible legacy upgrade, or valid fenced recovery.
`store.py::claim_profile_renewal` and `publish_profile` use a bounded
durable lease and compare-and-swap publication against the expected version.
Lost lease, concurrent publication, revocation, server-clock rollback,
boot-context mismatch, epoch downgrade or invalid version advance cannot
publish a replacement. The winning immutable profile entry gets a new ETag;
a stale request can receive an already-newer entry without redundant issuance.

Enrollment completion records its original issuance boot context durably.
Replaying the same idempotent receipt after reboot intentionally returns
the original credentials and signed old boot context. Authenticated profile
GET recovery obtains a fresh current-boot version; it does not rewrite the
original receipt or claim that a higher cached version alone proves freshness.

## Native protection and handover

Deadline checks execute below the UI before new engine activation and during
continuation in the privileged agent or native mobile service/provider.
Expiry, validation failure, disconnect and recovery stop tunnel activity
while retaining native leak protection. Only an explicit `ReleaseProtection`
may release it. Protection release does not erase validity tombstones or
anti-rollback history.

Linux handover authenticates exact owned nftables table/rule shapes and uses
observed kernel handles. Retirement and replacement are one nftables
transaction; failed readback leaves protection installed. Unrelated firewall
tables are not deleted. Cross-engine retirement is enabled only for the
serialized production backend with one active session. Default factory
behavior preserves other WireGuard legs. The shared native guard paths cover
WireGuard, AmneziaWG, Hysteria2, Xray/Reality and OpenVPN, keeping UDP/TCP
endpoint exceptions explicit. See
[`LinuxNftablesGuardHandover.cpp`](../../src/agent/linux/LinuxNftablesGuardHandover.cpp).

## Deployment and acceptance boundary

Protocol 6 changes wire shape, HPKE AAD and stage expectations. Old v5
ciphertext cannot become compatible through a version-number edit. The 0.3.0
rollout requires a disconnected, coordinated client/agent upgrade and newly
issued profiles. Mixed v5/v6 rolling operation is unsupported. The producer
retains schema-1/v5 defaults until operators explicitly select schema 2/v6
with minimum client version at least 0.3.0. Stored enrollment `app_version`
does not prove the installed client upgraded; the authenticated request
supplies the current version capability used by issuance policy.

The earlier runtime baseline passed Windows 123/123 and Linux x86_64 94/94
CTest, Android ARM64/x86_64 C++ builds, 34 Java host cases and strict Android
SDK compilation, and 189 issuer pytest cases. Subsequent work adds Windows
legacy retirement, offline import/export, current/next pins and desktop
tunnel-bound refresh; those earlier counts do not accept the changed binaries.
Current commands, counts and limitations belong in
[plan 08](../plans/08-bootstrap-and-control-plane.md).
This ADR does not carry forward parser-only results as evidence of the final
wire/boot contract or claim live production readiness. Outstanding acceptance
includes:

- Windows LocalSystem service execution, volatile boot-marker behavior across
  service restart, reboot and fast startup, and packet/DNS evidence for expiry,
  power transitions, cleanup and explicit protection release.
- Native Apple app/NetworkExtension builds, physical-device sleep/wake,
  provider termination/restart, entitlements and packet protection.
- Fresh Android APK/AAB packaging, physical-device VpnService/process death, reboot,
  elapsed-time alarm/monitor behavior, permission and always-on/lockdown
  interaction, and packet/DNS protection.
- Privileged Linux kernel/nftables packet verification of atomic cross-engine
  handover, retained guards, daemon death/restart and explicit release.
- Live authenticated TLS enrollment/profile delivery, real database migration
  and concurrent renewal, provider/SSH peer proof, operational signer custody,
  independent origins, deployment and rollback.

Source implementation, host-contract tests and fake clocks do not close these
external gates. The 48-hour offline and 24-hour continuation bounds remain
the implementation limits. Neither this work nor a successful repository test
run approves 90-day offline use or offline activation after a new OS boot.
