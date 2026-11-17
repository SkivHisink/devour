# ADR 0003: Portable manifest cache and Windows version state

Status: accepted for the portable cache and Windows version-state boundary  
Date: 2026-07-27
Last updated: 2026-08-10

## Context

ADR 0002 requires every cached manifest to re-enter the complete schema-1 trust
boundary and requires atomic anti-rollback state keyed by `profile_id`. The
desktop prototype did not previously have a file cache or a production-shaped
Windows implementation of `IManifestVersionStore`.

The cache and the monotonic version state have different security properties:

- the cache contains the original signed document, including encrypted
  credential envelopes;
- the version store contains the highest accepted version and SHA-256 digest;
- replacing a cache entry must not itself make the document trusted;
- changing `device_id` must not silently create fresh history for the same
  profile;
- a lifecycle reset must be explicit and externally authorized.

## Decision

### File cache

`FileManifestCache` stores the original signed UTF-8 document under an absolute
application-owned root. A canonical UUID is converted to a SHA-256 storage key,
so raw profile IDs are not exposed in filenames and cannot become paths.

Writes use a unique temporary file in the destination directory, flush the
file, and replace the target:

- Windows uses `WriteFile`, `FlushFileBuffers`, and
  `MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)`;
- POSIX builds traverse the absolute parent path one component at a time from a
  root descriptor with `openat(O_DIRECTORY | O_NOFOLLOW)`. Ancestors cannot be
  writable by another principal except for a root-owned sticky boundary; the
  final directory must be effective-user-owned mode 0700;
- POSIX cache files must be effective-user-owned regular mode-0600 nodes with
  link count one. Reads and removal use `fstatat(AT_SYMLINK_NOFOLLOW)`, then
  descriptor metadata and inode revalidation. A safe existing file with only
  excess read permissions may be tightened; owner, type, hard-link, symlink, or
  group/other-write mismatches fail as `unsafe_path`;
- POSIX writes use an exclusive mode-0600 temporary file below the verified
  directory descriptor, flush and close it, revalidate any replacement target,
  call same-directory `renameat`, compare the installed inode with the temporary
  inode, and `fsync` the directory.

The document size is bounded on write and during streaming read, including file
growth after the initial metadata check. A failed unsafe-path, read, write,
flush, removal, or replacement operation is returned as a stable error code.
The API-origin index uses the same bounded/atomic file layer and strict complete
integer parsing. The cache primitive does not parse or trust manifest contents.

### Trusted readback

`TrustedManifestCache` is the credential-bearing consumption boundary:

1. `acceptAndStore(profile_id, document)` calls
   `ManifestTrustService::acceptForProfile` before replacing the cache.
2. `loadAndAccept(profile_id)` reads bounded bytes and calls the same
   profile-bound trust operation before returning a `ProfileManifest`.
3. A mismatch between the requested cache key and signed `profile_id` is
   rejected before the version store is called.
4. Parser, signature, audience, compatibility, time, rollback, or storage
   failures return no manifest, so credential envelopes cannot flow to a
   caller on failure.

Trust acceptance advances version state before cache replacement. If the
replacement then fails, the call returns no manifest and leaves the previous
cache entry intact. Retrying the same signed document is idempotent and can
repair the cache. Until that retry succeeds, an older cached entry can be
rejected as rollback; this is an intentional fail-closed availability tradeoff,
not a cross-file transaction claim.

### Windows anti-rollback state

`WindowsDpapiManifestVersionStore`:

- uses current-user DPAPI without `CRYPTPROTECT_LOCAL_MACHINE`;
- uses `CRYPTPROTECT_UI_FORBIDDEN` and profile-bound optional entropy;
- protects a versioned record containing `profile_id`, highest version, and
  canonical-payload digest;
- rejects oversized, malformed, moved, corrupted, or undecryptable records as
  `VersionDecision::Failure` and does not replace them;
- serializes compare-and-advance and reset operations across processes through
  an exclusive byte-range lock;
- flushes and atomically replaces the protected record;
- uses SHA-256 filenames rather than raw profile IDs.

The current-user choice means another machine or a different Windows logon is
not an implicit recovery path. It also avoids machine scope, under which any
local user could decrypt the record.

### Explicit reset

Reset is not part of `checkAndAdvance` and is never triggered by a new
`device_id`. `resetAuthorized` requires both the profile ID and a bounded,
non-empty lifecycle operation ID. Its caller must first verify authorization
through the future enrollment/revocation lifecycle.

This core slice defines the explicit storage seam; it does not claim that a
non-empty operation ID proves server authorization. The Client API integration
must own that proof and must coordinate any separate cache removal.

## Failure model and limitations

- DPAPI provides current-user confidentiality and integrity for the record, but
  a file owned by that same user can still be deleted or restored. The final
  local-attacker threat model must decide whether the privileged agent owns the
  directory/ACL, whether a server or hardware monotonic anchor is required, and
  how authorized recovery works.
- The manifest cache itself is signed, not confidential. Credential material
  remains an encrypted envelope and is not sent to QML, logs, or diagnostic
  strings by this boundary.
- The repository includes Apple Keychain and encrypted Linux Secret Service
  lifecycle stores, but their native OS integrations and this POSIX file path
  have not been compiled or exercised on native Apple/Linux hosts in the
  current evidence set.
- The available Windows pinned Release build and host/static contracts do not
  prove POSIX syscall behavior, application sandbox entitlements, or a native
  VPN implementation.

These limitations keep the application and production verdict at NO-GO.

## Verification

The focused suites cover:

- exact cache byte round-trip and replacement;
- invalid profile IDs and bounded read/write behavior;
- trusted/idempotent cache readback;
- wrong-profile, expired, corrupted, bad-signature, and rollback cache
  rejection;
- cache storage failure and idempotent repair;
- portable POSIX metadata policy for path components, ancestor/final directory
  permissions, owner/type/mode, hard links, and safe permission tightening;
- POSIX-only integration fixtures for unsafe file mode, symlink, hard link, and
  symlinked parent rejection, ready to execute on a native POSIX host;
- DPAPI persistence across store instances;
- advance, replay, rollback, conflict, corruption, explicit reset, unavailable
  storage, and concurrent compare-and-advance;
- stable diagnostics without credential or profile values.

The pinned Windows Release workflow on 2026-08-10 passed 53/53 CTest targets,
including `manifest-cache`, `posix-storage-policy`, and the static production
runtime contract. This remains host/static evidence for the POSIX branch; its
guarded syscall integration fixtures have not run on Windows.

## References

- Microsoft Learn:
  [CryptProtectData](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata)
- Microsoft Learn:
  [MoveFileExW](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-movefileexw)
- Microsoft Learn:
  [Locking and Unlocking Byte Ranges in Files](https://learn.microsoft.com/en-us/windows/win32/fileio/locking-and-unlocking-byte-ranges-in-files)
- Linux man-pages:
  [open and openat](https://man7.org/linux/man-pages/man2/open.2.html)
- Linux man-pages:
  [rename and renameat](https://www.man7.org/linux/man-pages/man2/renameat.2.html)
- POSIX:
  [fstatat](https://www.man7.org/linux/man-pages/man3/fstatat.3p.html)
- The Open Group:
  [fsync](https://pubs.opengroup.org/onlinepubs/009695399/functions/fsync.html)
