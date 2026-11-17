# Failover controller lease v1

Status: Windows current-user configured-runtime contract. This lease prevents
two desktop controller processes that share the same application-data root
from concurrently owning failover decisions. It does not prove installer,
LocalSystem, multi-session or live VPN acceptance.

## Scope

The lease is global to the configured desktop runtime root rather than to one
profile, device, manifest or network. One GUI process may therefore control at
most one configured agent graph at a time, and no second GUI process sharing
that root may activate any profile while the first lease is held.

The fixed record is:

```text
AppLocalDataLocation/client/failover/.failover-controller.lease
```

No PID, profile identifier, device identifier, network fingerprint, token,
credential or other runtime data is written to the record.

## Acquisition

1. The root must be an absolute, existing or creatable local directory and
   must not itself be a reparse point.
2. The fixed lease record is opened with read/write access, read/write sharing
   but no delete sharing, and `FILE_FLAG_OPEN_REPARSE_POINT`.
3. A directory, non-disk handle or reparse-point record is rejected.
4. The process requests a non-blocking exclusive `LockFileEx` lock over byte
   range `[0, 1)`. A byte range beyond the current zero-length record is valid.
5. Success maps to `Acquired`; `ERROR_LOCK_VIOLATION` or
   `ERROR_IO_PENDING` maps to `Contended`; every other fault maps to
   `Failure`.
6. A contended or failed configured runtime must not expose Start, construct a
   persistent controller or access network-scoped DPAPI state.
7. The owner retains the same handle and lock for the entire configured
   controller lifetime.

Acquisition is retryable. A process that started while another owner was
active may acquire the lease after the previous owner's handle is closed and
then recompute the current network scope before constructing its controller.

## Release and crash semantics

Normal destruction calls `UnlockFileEx` for the exact byte range and then
closes the handle. Windows releases the lock as the handle is closed, so a
process exit or crash cannot leave a stale logical owner record. The fixed
empty file is intentionally retained; existence alone never means ownership.

The lease is not deleted, replaced, PID-probed or stolen. There is no timeout
that allows a second controller to bypass a live owner.

## Runtime ordering

The configured GUI order is:

```text
trusted profile ready
-> configured agent and persistence runtime constructed
-> controller lease Acquired
-> network monitor healthy
-> usable canonical network scope
-> DPAPI state restored
-> Start exposed
```

Lease contention/failure is fail closed. Network or monitor recovery cannot
bypass lease ownership. If ownership is not acquired, no VPN agent connect,
DPAPI load/save or prototype fallback is allowed.

## Acceptance boundary

Local tests must prove:

- same-process overlapping handles contend;
- a second OS process contends while the first holds the lease;
- ownership becomes acquirable after normal owner exit;
- ownership becomes acquirable after forced owner-process termination;
- independent absolute roots do not contend;
- relative, file-as-root and reparse-point configurations fail closed;
- configured GUI Start remains disabled until an injected lease becomes
  acquired.

Production acceptance still requires the installer-created application-data
parent ACL/reparse policy, multi-session policy, signed installed binaries,
process crash/power-loss stress, updater/rollback behavior, LocalSystem IPC and
live VPN failover evidence.
