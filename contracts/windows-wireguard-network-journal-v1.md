# Windows WireGuard network journal v1

Status: implemented and accepted for local current-identity storage plus
fake-native restart reconciliation. It is not connected to the Windows Service
composition and has not passed LocalSystem, crash/power-loss or live-network
acceptance.

## Purpose and security boundary

The journal is the durable cleanup authority for one Windows WireGuard network
generation. It records enough public state to undo a partially applied
interface, route, DNS and leak-guard transaction after process restart.

The record contains:

- the expected interface LUID;
- the normalized public network plan;
- the pre-mutation IPv4/IPv6 MTU and ordinary/profile DNS snapshot;
- cleanup intent for the leak guard, addresses, MTU, routes and DNS;
- whether the network transaction reached `committed`.

It must never contain a WireGuard private key, preshared key, peer public key,
credential envelope, access token or DPoP proof. The journal is therefore not a
credential store.

## Storage format and ownership

One file per tunnel leg, `wireguard-network-leg.v1.<interface LUID as sixteen
lowercase hexadecimal digits>`, below one absolute, bounded root directory. The
per-leg layout is what makes two legs expressible at once: a shared file would
have to be rewritten whole to add the second, and a torn rewrite would lose the
leg still carrying traffic.

The file name states which interface the record describes, and the record must
agree. A file whose name and record disagree is rejected rather than adopted:
attaching one interface's cleanup obligations to another is worse than having
none.

At most four legs may exist; a fifth `save` returns `Conflict`. The bound is a
property of the policy being described — the leak guard cannot protect more
tunnels than it can describe — not of the caller adding one.

The single-file layout this replaced, `wireguard-network-journal.v1`, is
reported as invalid rather than ignored. Its records are the same format, but
nothing in the per-leg layout knows which of its obligations are still owed, and
a silently skipped intent is a route, a DNS setting or a filter nobody will
undo. There is no migration: no installed deployment exists to migrate.

The same answer covers any file that claims to be one of ours but cannot be read
as one — a leg name in a different case, for instance. The Windows namespace is
usually case-insensitive while NTFS preserves what was written, so a restored or
renamed file can arrive in a form the strict parser refuses, and "cannot read
it" is a different answer from "there are no legs". Files that do not claim to
be ours are not this journal's business: the root directory is shared with other
journals and stores.

Each record is a bounded binary value with:

- eight-byte version magic `RBWN0001`;
- big-endian integer fields and fixed-width IP address fields;
- bounded counts inherited from the strict WireGuard configuration contract;
- a SHA-256 checksum over all preceding bytes;
- a total size limit of 16 KiB.

The checksum detects corruption and torn or malformed content; it is not a
signature or a defense against an administrator who can rewrite the protected
directory.

The concrete Windows store:

1. rejects relative, empty and oversized root paths;
2. rejects reparse-point directories, lock files and journal files;
3. applies a protected DACL granting full control only to Administrators and
   the current process identity;
4. serializes load/save/clear through one exclusive lock file shared by every
   leg;
5. replaces a record with a flushed atomic file write to that leg's file only;
6. opens the exact leg file and clears it through the opened handle;
7. treats an empty directory as clean — which is not the same answer as an
   unreadable one — but preserves and rejects corrupt evidence.

Installer acceptance must select the final per-machine root and prove its
parent ownership and ACLs. Current-identity unit acceptance is not proof of
effective LocalSystem storage security.

## Generation and state invariants

One generation is identified by the exact tuple:

`interface LUID + normalized plan + pre-mutation snapshot`.

Generations are per leg. Two legs are the steady state of a handover, so a
second LUID is not a conflict with the first — it is a different record in a
different file, and neither may erase the other.

- The first checkpoint is written after the read-only snapshot and before the
  first OS mutation.
- Cleanup intent is written before every corresponding forward OS mutation.
  A failed or ambiguous native call therefore leaves conservative cleanup work.
- A save may advance only the same generation. A different LUID, plan or
  snapshot returns `Conflict`.
- A committed record is valid only when the complete address, MTU, route and
  DNS intent is present.
- Cleanup executes the native operation before persisting its completion. If
  the checkpoint fails, the earlier intent remains and the idempotent native
  cleanup is retried.
- The leak guard remains tracked until route/DNS rollback, adapter down/close,
  address/MTU release and final journal clear have succeeded.
- A clear failure retains the durable record. Guard removal and clear are
  idempotently retried.
- Invalid, corrupt, unreadable or conflicting durable state fails closed and
  cannot be replaced or cleared through the ordinary journal API.

## Restart reconciliation

When valid records exist at construction, the network policy exposes their
pending LUIDs and rejects `prepare`, `commit` and `observe` — for every leg, not
only the recovered one. Until a carried-over leg is reconciled the installed
policy is unknown, and the order is deny first, allow last.

A leg whose own cleanup failed in this process blocks only itself. Its
obligations belong to that interface and say nothing about the others.

Recovery must:

1. restore DNS and remove tracked routes while the leak guard remains;
2. drive down and close every adapter in the slot name space — the whole space,
   not only the slots this process was configured for, or a run configured for
   fewer instances would revoke permits from an interface it never brought
   down;
3. treat an absent adapter as already closed;
4. restore MTU, remove tracked addresses and remove that leg's leak-guard
   exemption last;
5. clear that leg's file only after its cleanup is complete.

Permits are withdrawn only after the interface is actually down. An interface
that could not be brought down keeps its exemption and its journal record: an
interface still up whose exemption — and, with the last leg, whose block — is
gone is the leak this ordering exists to prevent.

Removing the last leg does not remove the block. Disabling the guard is a
separate, explicitly authorised operation, and zero legs with the kill switch
still installed is a normal and safer state.

Adapter-open failure, adapter-down failure, native cleanup failure, journal
checkpoint failure or journal-clear failure retains the guard and durable
evidence for a later retry.

An instance whose cleanup did not finish stays addressable by the handle its
owner already holds, so the retry can complete the release rather than be told
the instance is already gone. It is no longer live — it is absent from the
instance list, reports no health, and its leg counts as owned by nobody, so no
new instance may be built while it exists — but its slot is not free until the
release it owes has gone through. A journaled leg that no live instance owns
blocks the creation of new instances until it has been reconciled.

## Production gates

This contract closes only the code, local-storage and fake-native orchestration
boundary. Production capability remains disabled until all of the following
are accepted:

- the journal is placed in an installer-created, administrator-protected
  per-machine location and its effective ACL is read back under LocalSystem;
- service startup invokes reconciliation before advertising or accepting a
  WireGuard capability;
- the stage-profile journal and network journal have one defined crash-safe
  activation/acknowledgement generation;
- crash, forced termination, power loss and reboot are injected before and
  after every native mutation and cleanup checkpoint;
- live WireGuardNT, IP Helper, DNS and WFP behavior is proven for adapter
  present, absent, renamed, replaced and LUID-mismatch cases;
- BFE restart, network change, endpoint re-resolution and sleep/resume
  reconciliation is implemented and accepted;
- LocalSystem black-box tests prove no IPv4, IPv6 or DNS leak throughout
  recovery;
- installer upgrade, uninstall, emergency cleanup and rollback procedures are
  specified and tested.

