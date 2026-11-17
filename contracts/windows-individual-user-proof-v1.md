# Windows individual user proof v1 (0.3.48)

The C11 policy/actor contract includes local, domain and Entra individual users.
`RBUSER1`, pipe protocol6 and persistent WFP roles stay unchanged. Internal legacy
symbols named `localUser`/`NotLocalUser` keep their numeric/API shape; the predicate
now means an enabled/proved individual user, not a local-SAM-only account.

Local: canonical account-domain SID, exact local SAM normal account and
`UF_ACCOUNTDISABLE` clear. No service/well-known/alias/group SID family is admitted.
Domain/Entra: canonical SID + admin/SYSTEM-owned Windows ProfileList key with no
non-admin mutation rights + locally observed interactive/remote/cached interactive
LSA session whose PRIMARY user SID matches. Groups/SIDhistory do not substitute
for TokenUser. Computer/managed-service `$` identities and service/network-only
logon sessions do not establish this proof. No remote NetUser, DC lookup,
LookupAccountSid/global-catalog, Graph or localized account-name authority.

For a previously proved non-local user the protected machine registry key
`HKLM\SOFTWARE\Devour\VpnAgent` may contain `IndividualUserProofsV1` (`REG_SZ`):

```json
{"magic":"RBUACCT1","sids":["S-1-12-1-100-200-300-400"]}
```

Two exact fields, ASCII canonical sorted unique SIDs, at most256 entries/32767
characters. It records individual identity only, not membership or permission.
Admission still requires the current protected profile and the committed allowed
policy/actor checks. The writer is the elevated locked user-admin path or exact
protected provision/forward-recovery tuple; normal readers never write. No old
tree file, unprotected registry value or profile alone creates retained proof.
Removing an allowed SID does not erase retained cleanup/history/catalogue floors.

Offline remote enabled status is not an online revocation oracle. The current
Windows cached logon or this protected prior proof is the observable boundary;
local disabled status is checked every time. Directory revocation must be enforced
by Windows logon or an explicit privileged removal of that allowed scope.

Repair/upgrade retains 0/1/N committed membership exactly. Invalid/inactive retained
accounts are projected out per SID and audited without invalidating other users;
normal authority for zero active/allowed users stays disabled. Machine cleanup/
uninstall/recovery does not depend on an active user or this proof store.
The default is the initiating desktop user's identity captured BEFORE privileged
provisioning, never the SYSTEM/UAC credential identity. A normal MSI double-click
uses Windows Installer `UserSID` when `DEVOUR_TARGET_USER_SID` is absent; the fixed
`RB_TARGET_FROM_INITIATING_USER` INFO notice records this choice without a SID.
When installing for another desktop user, supply that property explicitly. The
native guard forwards the selected SID explicitly to the elevated wrapper and
provisioner. Without an explicit target, a service/SYSTEM/unknown initiating
identity is refused; explicitly targeted SYSTEM deployment remains supported.
An unelevated ZIP wrapper captures its initiating user before UAC and forwards it
explicitly. An already elevated ZIP wrapper requires `-TargetUserSid`; fresh direct
elevated/SYSTEM provisioning requires `-ClientSid` and never defaults to its caller.
On upgrade/repair the committed membership takes precedence, including zero allowed
users; a different installing administrator is never implicitly added. SID/history/
epoch are not reset. An administrator installing for another user must name that
user explicitly, not rely on the MSI initiating-user default.

Downgrade: old readers ignore this separate value. No new persistent WFP format is
introduced. A version with the historical local-only bug remains unable to admit
non-local users; use the approved controlled rollback/recovery procedure and an
agent version that supports the intended SID. Never reset epoch/history to make
an older reader accept a scope.
