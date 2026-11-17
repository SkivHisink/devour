# Windows WireGuard session-operation journal v1

Status: normative and implemented for the Windows session core  
Date: 2026-07-28

## Purpose

The stage-profile and network journals do not answer whether a
connect/disconnect command was accepted, applied, recovered or acknowledged.
This separate journal makes that user-operation boundary durable without
storing credential plaintext.

The record binds exactly:

```text
operation + operation_id + profile_id + device_id +
manifest_version + candidate_id + phase + result +
adapter_error + connection_state
```

`adapter_error` is an append-only byte enum. Values `0` through `11` retain
their original meanings; value `12` is
`endpoint_resolution_failure`. Adding the v2 endpoint resolver does not
reinterpret an existing journal byte.

Operation IDs are canonical lowercase UUIDv4 keys:

```text
connect-session:<uuid_v4>
disconnect-session:<uuid_v4>
```

## Storage and protection

- Root paths must be absolute and at most 240 characters.
- The record path is `wireguard-session-journal.v1`.
- Cross-process serialization uses
  `.wireguard-session-journal.lock`.
- The directory, lock and record use a protected DACL granting full access
  only to Administrators and the current service/process identity.
- Reparse-point directories, locks and records are rejected.
- The binary record begins with magic `RBSS0001`, is bounded by 4096 bytes and
  ends with a SHA-256 checksum.
- Replacement uses a same-directory temporary file, flush, atomic replace and
  directory/file DACL reapplication.
- Corrupt, invalid or conflicting evidence is preserved. It is never silently
  deleted or overwritten by a new operation.
- The record contains identifiers and public result metadata only. Encrypted
  stage payload, WireGuard private key, PSK and decrypted configuration are
  not duplicated into this journal.

## Phases

| Phase | Meaning |
|---|---|
| `prepared` | intent was durable before adapter mutation |
| `applied` | typed adapter outcome and current connection state are durable |
| `recovered` | startup cleanup reconciled an ambiguous operation |
| `acknowledged` | matching IPC response acknowledgement was durably accepted |

Allowed connection states are `disconnected`, `connected` and
`cleanup-required`.

## Transition rules

1. With no record, only a connect operation may enter `prepared` from
   `disconnected`.
2. Repeating the exact operation ID, operation and selection is idempotent.
3. A different operation conflicts while the current record is not
   `acknowledged`.
4. An acknowledged `disconnected` state may start a new connect.
5. An acknowledged `connected` or `cleanup-required` state may start only a
   disconnect for the same selection.
6. Adapter mutation starts only after `prepared` is read back exactly.
7. The typed outcome and state are checkpointed as `applied` before a response
   is returned.
8. A successful connect outcome is `connected`. Successful disconnect is
   `disconnected`. Cleanup failure is `cleanup-required`; the exact selection
   is retained.
9. If adapter activation succeeds but the exact-LUID health probe cannot be
   armed, adapter cleanup runs first and the connect outcome is durably
   `health_unavailable + disconnected`. `health_unavailable` is a valid
   applied journal result, not a journal-corruption sentinel.
10. A privileged connect watchdog or exact-bound underlay/power invalidator
    may atomically replace only an existing connect outcome whose phase is
    `applied` or `acknowledged`, result is `none`, and state is `connected`.
    The phase and exact selection are preserved. The only replacements are:
    - `health_unavailable + disconnected` after hard-failure cleanup;
    - `connect_deadline_exceeded + disconnected` after soft-health deadline
      cleanup;
    - `cleanup_failure + cleanup-required` with a non-none adapter error.
    Exact replay of the same terminal outcome is idempotent. A different
    second terminal outcome, a disconnect record, `prepared`/`recovered`
    phase, or contradictory state/error tuple is rejected.
11. If either privileged terminal writer fails after cleanup, in-memory
    session recovery becomes mandatory; the ambiguous durable record is
    preserved for startup reconciliation.
12. The IPC server advances `applied` or `recovered` to `acknowledged` only
   after the matching request-ID acknowledgement. It emits the final receipt
   only after that journal transition succeeds.

## Restart reconciliation

The service must run adapter/network recovery before loading the session
journal.

- A pending or applied connect is never silently restored online. After
  cleanup it becomes `recovered`, `disconnected`, with
  `recovery_failure`; exact retry returns that durable result.
- A pending or applied disconnect becomes `recovered`, `disconnected`, with a
  successful result; exact retry reports successful disconnection.
- An already acknowledged record keeps its original operation result and
  acknowledgement, but its observed current state becomes `disconnected`
  after startup cleanup.
- Corruption, storage failure or an invalid transition fails startup recovery
  closed and blocks all session mutation.

The caller must acknowledge a recovered result before starting the next
operation.

## Verification boundary

Local tests cover transition validity, exact replay, connect/disconnect
recovery, acknowledged restart, atomic watchdog terminal updates before and
after acknowledgement (the same transition used by environment invalidation),
contradictory/second terminal rejection, cleanup-required persistence,
corruption preservation, concurrent conflicting writes, path bounds, lost
response, failed outcome checkpoint cleanup, and the durable disconnected
outcome after probe/watchdog-arm failure.
These tests use current-identity filesystem state and a fake adapter. They do
not prove LocalSystem ACL inheritance, crash/power-loss durability or live
network cleanup.
