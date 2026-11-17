# Windows current-user store boundary v1

This is the exact 0.3.49 R10 contract. It supersedes broader claims in historical
R8/R9 inventory prose. It does not change stored bytes, ACLs, IPC or WFP policy.
It covers the nine authority store families below, not every GUI writer.

`WindowsPrivateReceipt.cpp:29` admits the actor and canonical native roots.
SYSTEM, failed token lookup, ProgramData/DevourAgent and the unsafe legacy
ProgramData/Devour never fall back to user IO. User admission requires the actual
current-user LocalAppData or local TEMP anchor, canonical existing parents,
no reparse points, type/readback and owner equal to current SID or Administrators
from the anchor onward. Held existing directory handles prohibit rename/delete.
It does **not** inspect the full user DACL, prove confidentiality, forbid foreign
read-only ACEs or authenticate plaintext. The real BA-owned AppData with foreign
inherited RX and hidden locks is accepted; no ACL repair is performed.

If a descendant does not yet exist, admission stops at the first missing element.
Recursive directory creation is not followed by a held proof for each new child.
This is existing-parent admission, not an adversarial current-user-only filesystem
transaction. A process already able to mutate the same user's parent may race a
new directory or substitute a leaf. Same-user compromise is not excluded here.
No claim is made that a leaf alias is refused by every read/lock/remove path.
Directory-junction refusal tests do not prove leaf-alias refusal.

For each family the choice in R10 is **narrow the promise**, preserving existing
user-state compatibility. Root guards prevent the R9 machine/user routing defect;
they are not a new universal lock/blob/private-DACL security implementation.

| Family and production admission | Root proof lifetime | Lock/blob leaf and newly created descendants | Content authority / reason for narrower promise |
|---|---|---|---|
| Pending pairing, `src/client/WindowsDpapiPendingPairingStore.cpp:108` | Lock object retains existing-root proof through transaction/unlock; proof precedes handle member, so retained through handle destruction. | OPEN_ALWAYS hidden lock has no OPEN_REPARSE_POINT/leaf proof; bounded blob read/delete do not inherit a separate leaf proof. New descendants not re-admitted. Atomic save independently re-admits. | Current-user DPAPI plus bounded pairing codec/scope. Does not promise anti-alias isolation against a same-user writer. |
| Pending enrollment, `src/client/WindowsDpapiPendingEnrollmentStore.cpp:107` | Root proof through transaction/unlock; not a promise about member destruction after unlock. | Ordinary hidden lock and bounded file read/remove; no universal leaf proof. New descendants not re-admitted. Save independently re-admits. | Current-user DPAPI, record/binding validation; no whole-transaction filesystem exclusivity claim. |
| Device credentials, `src/client/WindowsDpapiDeviceCredentialStore.cpp:72` | Root proof through transaction/unlock. | Ordinary lock and blob read; no independent lock/blob alias refusal promise. New descendants not re-admitted. Save independently re-admits. | Current-user DPAPI and credential codec. OS read grants to ciphertext do not become service identity authority. |
| Client control journal, `src/client/WindowsDpapiClientControlOperationJournal.cpp:108` | Root proof through transaction/unlock. | Ordinary lock and blob read/remove; new descendants not re-admitted; atomic save independently re-admits. | DPAPI and bounded control-operation codec. Same-user rollback/replay remains constrained by the consumer, not universal leaf isolation. |
| Manifest/catalog/policy floors (one implementation), `src/profile/WindowsDpapiManifestVersionStore.cpp:95` | Root proof through transaction/unlock. | Ordinary lock; blob reads have no held leaf proof; new descendants not re-admitted. Atomic save independently re-admits. | DPAPI scope/record validation and monotonic consumer comparison; no absolute anti-replay claim against a process controlling this user store. |
| Catalog schedule, `src/client/WindowsDpapiCatalogRefreshStateStore.cpp:88` | Root proof through transaction/unlock. | Ordinary lock and bounded blob read; new descendants not re-admitted; atomic save independently re-admits. | DPAPI schedule codec; tampering may alter refresh timing or cause storage refusal, not admit an unsigned catalog. |
| Failover state, `src/failover/WindowsDpapiFailoverStateStore.cpp:108` | Existing-root proof through transaction/unlock; root member can be released before lock handle destruction. | Lock/read are not universal leaf-alias guards. Exact regular-file deletion separately uses OPEN_REPARSE_POINT, type check and held deletion handle at `:368`. New descendants not re-admitted; atomic save independently re-admits. | User DPAPI, context-bound state/revision validation. No universal race-free user filesystem promise. |
| Failover controller lease, `src/failover/windows/WindowsFailoverControllerLease.cpp:148` | Existing-root proof retained by lease object through held lease/unlock. | Lease additionally opens OPEN_REPARSE_POINT and verifies regular disk-file type/reparse before locking. This is a real leaf check, not a full DACL privacy proof. New recursive descendants not all re-admitted under held handles. | Serializes controller ownership; does not authenticate the other user blobs or grant machine authority. |
| ClientAccounts, `app/ClientAccounts.cpp:23,103,143,193,246` | Admission around load/create/describe/setActive/save/remove. Remove retains canonical parents but releases the removable directory handle. | Existing list/selected slot explicitly admitted; atomic save holds existing parents but closes old destination leaf for replacement. Missing slot descendants not held after recursive creation. No recursive whole-tree transaction/descendant ACL proof or private plaintext guarantee. | Bounded labels/IDs/selection, not signed or DPAPI credentials. Tampered plaintext may change selection/labels or cause load failure; credentials/manifest consumers still validate their own authority. Existing void save IO-result limitation remains. |

The shared user atomic writer (`src/profile/StorageSupport.cpp:846`) independently
re-admits AtomicReplace, creates a fresh temp, flushes and replaces the directory
entry. It does not open the destination link for writing through it. Existing
canonical parents are held; validated old leaf is closed to permit replacement.
This does not turn unguarded `readFileBounded` (`:869`) or `removeFile` (`:880`) into
held-leaf operations. It does not promise protection for descendants first created
after admission. The machine writer is a separate strict protected-at-create path.

Ancillary GUI writers (outside the nine-family admission contract):

| Writer | Data/purpose | Not authority; worst bounded effect of a tampered copy |
|---|---|---|
| `app/SubscriptionNotificationLedger.cpp:130,149`, `main.cpp:219` | Notification suppression/cycle ledger, QLockFile/QSaveFile after absolute-path check. | Not entitlement or signature authority. Suppressed/duplicated local reminders, corrupt-ledger refusal. Does not change subscription. |
| `app/DiagnosticsPendingStore.cpp:147–161`, `ConfiguredClientLifecycleRuntime.cpp:569,501` | Protected diagnostics-upload and device-mutation pending request/resume metadata. Root check released before QLockFile/read/remove; save re-admits through atomic writer. | Not API authentication, signed policy or service identity. A decryptable valid same-user replay/substitution may resume/repeat an already authorized request; invalid records refuse. Server authentication/idempotency and diagnostics-consent contracts still apply. Not a race-free filesystem transaction. |
| `app/ClientMetadataController.cpp:396,406`, `main.cpp:207` | Notice-dismissal IDs via QSettings INI. | Cosmetic hide/reappear notices; not signed notice contents or security policy. |
| `app/CommandLine.cpp:41,50,64` | CLI transcript at selected user path, mkdir/truncate/append. | Local output confidentiality/integrity follows existing OS grants. Tampering can erase/forge local transcript or cause IO failure; it is never read as product authority. Configured path is not claimed protected by the nine guards. |
| `app/DesktopDiagnostics.cpp:23` | Diagnostics base directory via Qt mkdir. Native private diagnostic leaf has its own stricter proof. | Base-directory availability/path-conflict failure; not agent authority. Existing protected diagnostics leaf contract remains separate. |
| Qt QML/pipeline caches | Qt-owned compilation/render caches. | Corrupt/replayed caches can cause GUI malfunction or local cache regeneration; no signed configuration/privileged service authority. Cache formats/loader security follow Qt/OS, not the nine store guards; this contract does not guarantee arbitrary-cache-byte safety. |

Native ordinary-user/leaf-race acceptance is distinct from synthetic test coverage.
R9 production-route tests derive the exact Qt organization/application root and
prevent a lexical `Devour` misroute; they do not imply confidential user DACLs or
universal leaf alias/race refusal. The chosen narrower contract requires no new
leaf-alias rejection test because it makes no such new guarantee for ordinary
locks/blob reads. Existing lease/atomic leaf predicates retain their own tests.
