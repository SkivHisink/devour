# Windows stage-profile journal v1

Status: normative for the current Windows local-agent stage transaction  
Date: 2026-07-28

## Purpose and boundary

The journal closes the response-loss and process-crash windows around local
agent profile staging. It records the exact encrypted stage payload before the
agent applies it, records the typed outcome before replying, and records the
client acknowledgement after the authenticated pipe response is acknowledged.

The current profile-staging implementation defines "applied" as:

> every credential envelope was authenticated/decrypted successfully and the
> encrypted profile became the agent's current staged profile.

It does **not** mean that a WireGuard interface, routes, DNS or firewall policy
were changed. Staging and connection are intentionally separate user
operations: a profile may be refreshed while disconnected and contains
multiple failover candidates. `contracts/windows-wireguard-session-v1.md`
defines how a later session selection is bound to this durable record before
the adapter receives one candidate. The network journal separately owns
adapter/network mutation and cleanup. Both records are necessary transaction
infrastructure, not proof of a working VPN data plane.

## Storage and ownership

The service stores one current record as:

```text
<IdentityDirectory>\stage-profile.journal
```

The directory, record and `.stage-profile-journal.lock` have a protected DACL
granting full access only to the current service/process identity and
Administrators. Reparse-point roots/files are rejected. The installer remains
responsible for creating and protecting the configured parent and HKLM values
before service start.

The record contains only the exact encrypted stage payload and public manifest
metadata. Decrypted protocol configuration is forbidden. The record is not
DPAPI-encrypted because every credential configuration is already an HPKE
envelope and restart recovery requires no second secret. DACL integrity is the
local authorization boundary; the checksum detects corruption and torn or
incorrect data, not a malicious Administrator.

All mutations:

- acquire an exclusive cross-process byte-range lock;
- read and validate the existing record before deciding a transition;
- write a complete temporary file, flush it, atomically replace the record and
  apply the protected DACL;
- fail closed without replacing malformed or checksum-invalid evidence.

## Record encoding

Multi-byte integers are unsigned big-endian. Version `1` is:

```text
offset  size  field
0       8     ASCII "RBSJ0001"
8       1     phase
9       1     LocalAgentError result
10      2     reserved, both zero
12      32    SHA-256 canonical stage-payload digest
44      2     idempotency-key byte length
46      4     canonical CBOR stage-payload byte length
50      K     UTF-8/ASCII idempotency key
50+K    P     canonical CBOR stage payload
50+K+P  32    SHA-256 of every preceding byte
```

Bounds:

- `1 <= K <= 128`;
- `1 <= P <= 5 * 1024 * 1024`;
- the final file is bounded by the maximum local-agent request plus 4096 bytes.

The payload is exactly `encodeStageProfilePayload` from local-agent CBOR v5:

```text
[
  profile_id,
  device_id,
  manifest_version,
  expected_exit_region,
  connect_grace_seconds,
  candidates
]
```

The decoder rejects non-canonical CBOR, invalid UUIDs/tokens/transports,
candidate-count/size violations, mixed recipients, invalid envelope versions,
unsupported probe policies, invalid expected exit region, connect grace
outside 5–120 seconds, digest mismatch and an idempotency key other than:

```text
stage-profile:<profile_id>:<manifest_version>
```

Every candidate array also contains `probe_policy` between `transport` and
`envelope_version`. Probe policy, expected exit region, and connect grace are
authenticated by credential-envelope AAD, so the durable payload is
sufficient to reconstruct the exact v5 decryption, health-probe, and
privileged-watchdog context after restart.

The binary journal wrapper remains version `1`, but its embedded canonical
payload is protocol-v5 data. A record containing the five-field v4 payload
fails closed rather than being interpreted as v5. There is no automatic
on-disk migration: an upgrade from an installed v4 service requires an
explicitly disconnected, installer-controlled archive/removal of the old
stage/session journals and newly issued v5 envelopes. That upgrade/rollback
procedure has not passed production acceptance.

## Phases

| Value | Phase | Meaning |
|---:|---|---|
| 1 | `prepared` | Exact encrypted request is durable; no successful apply outcome is yet durable |
| 2 | `applied` | Apply outcome is durable; response may or may not have reached the client |
| 3 | `acknowledged` | Client returned the request-ID-bound response acknowledgement |

A prepared record uses `LocalAgentError::Rejected` only as an on-disk sentinel;
it is not a committed result.

Allowed transitions:

```text
absent -> prepared -> applied -> acknowledged
```

Repeating the same transition with the same idempotency key, payload digest and
result is idempotent. Skipping a phase, changing the digest under the same key,
or changing an applied result is rejected.

Only an acknowledged record may be replaced. For the same profile and device,
its successor manifest version must be strictly greater. A prepared or applied
record cannot be overwritten by another logical transaction; the caller must
recover/replay the ambiguous transaction first.

The bounded single-record design intentionally preserves the current
transaction rather than accumulating credential-bearing history.

## Request/response ordering

For a new stage request, the server performs:

1. strict local IPC decoding and idempotency-key verification;
2. protocol-capability checks;
3. canonical payload digest calculation;
4. recipient recheck and authenticated open of every envelope;
5. durable `prepared`;
6. apply;
7. durable `applied` with the typed result;
8. response write;
9. request-ID-bound CBOR response acknowledgement read;
10. durable `acknowledged`;
11. matching acknowledgement receipt write and flush.

If step 5 fails, apply does not begin. If step 7 fails, success is not returned.
If the process or pipe fails after step 7 but before step 10, the record remains
`applied`; the exact retry returns the durable result. If the final receipt is
lost after step 10, the exact retry returns the already acknowledged result.
The client reports success only after the matching step-11 receipt.

## Startup recovery

Before the service reports `SERVICE_RUNNING`, it:

1. opens the journal under the service identity;
2. rejects corruption, invalid transitions, digest/key/payload mismatch or an
   unavailable protocol;
3. rechecks the stored agent identity and authenticates/decrypts every stored
   envelope;
4. reapplies the current network-inert staged-profile state for `prepared`,
   then durably marks it `applied`;
5. restores the staged profile and idempotency result for `applied` or
   `acknowledged`;
6. waits for the exact retry/ack where acknowledgement was not durable.

No corruption or identity mismatch causes deletion, silent key rotation or a
fresh transaction.

Step 4 never implies a connection attempt. Before serving a later session
mutation, the service must independently inspect/reconcile real interface,
route, DNS and firewall state under the adapter-specific network-journal
contract. It must not infer a live session from an `applied` profile.

## Verification

`tests/unit/WindowsStageProfileJournalTests.cpp` verifies:

- persistence across store instances and every valid/invalid transition;
- conflict and monotonic successor rules;
- protected DACL and absence of known plaintext;
- checksum corruption with no silent replacement;
- concurrent prepare serialization to one winner;
- bounded path/root handling.

`tests/unit/WindowsNamedPipeAgentTests.cpp` seeds both `prepared` and `applied`
records, starts a new agent process with the same DPAPI identity and journal,
and verifies recovery, exact success replay and durable acknowledgement.
