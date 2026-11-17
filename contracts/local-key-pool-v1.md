# Local key pool v1

The Windows pool is independent of operator accounts, enrollment, exit API and
signed profile catalogs. It accepts only the existing supported subset of VLESS,
VMess AEAD, Trojan, SIP002 Shadowsocks and Hysteria2 share links. File/QR import
uses the same parser. Unknown options and raw engine JSON/configuration fail
closed. There is no text wg-quick importer; .conf is not accepted.

The owner explicitly groups keys by a canonical local server UUID. Each key has
a separate UUID. Entry and exit are that same server. Failover candidates never
include keys from another server or the operator's catalog. The selected key has
first priority. Catalog bounds are 1024 keys / 8 MiB; a connection stage is bounded
by MaximumAgentCandidates (40 keys from one group).

## Protected storage

SelfHostedKeyCatalogCodec writes schema 3 and reads schemas 1/2/3. The plaintext
codec is memory-only. WindowsDpapiSelfHostedKeyStore stores only DPAPI ciphertext
with current-user scope, fixed catalog UUID entropy, private path admission,
bounded reads and atomic replacement. Import/rename/delete publish metadata only
after protected persistence succeeds. Invalid existing storage disables mutation
and is never silently replaced with an empty catalog. Secret typed fields and
raw links are absent from the public QML list and fixed error codes.

DPAPI is protection for the Windows account, not against software already running
as that user. Retained SecretBytes/DPAPI buffers are wiped; Qt/parser temporary
strings are not promised to leave no copies in process memory. See Microsoft's
[CryptProtectData](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata)
and [CryptUnprotectData](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptunprotectdata)
contracts. No CRYPTPROTECT_LOCAL_MACHINE or UI prompt is used.

## Explicit local admission

StageLocalKeys is an optional local-agent extension. Its StageProfileRequest
carries localKeySource.serverId, with profileId equal to that server UUID,
expectedExitRegion `local`, a stable local device UUID and a fresh revision.
There is no operator validity lease or operator egress probe. Every candidate has
entryCode `local`, faultDomain equal to the server UUID and connectivity-only
health policy. Configurations are sealed to the authenticated agent encryption
identity; source and selection fields are bound in envelope associated data.
The local revision is incremented and saved in the encrypted catalog before each
admission attempt. It does not depend on the wall clock; failures consume a
reserved revision. Empty-pool deletion retains the counter. Old catalog schemas
start at revision zero and upgrade on the next successful protected write.

Normal StageProfile rejects local source; old agents refuse StageLocalKeys.
There is no fallback to managed staging. Privileged admission decrypts and runs
the existing typed validator, registry and fixed generator. No user-controlled
listeners, paths, executable names, routes or engine extension directives cross
this boundary. Existing protection, cleanup, journal and session ownership apply.
Source switches preserve the operator rollback/validity floor.

The GUI waits for operator-mutating worker work to drain before local staging.
While selected, the local source suppresses operator staging/exit mutations.
Returning explicitly clears old binding and re-stages the signed operator profile.
Switch/delete require a disconnected session with cleanup confirmed. An existing
unadopted session after GUI restart requires explicit Stop before a new source.

## QR scope

QR image import is offline, single flat Model 2 symbol, bounded image/payload.
It accepts numeric, alphanumeric and supported byte/ECI text, applies standard
format/error correction, and rejects ambiguous or unsupported symbols. It is not
a camera scanner. The decoded text is passed to the same strict share-link parser.

## Acceptance

Offline synthetic/mocked tests demonstrate application, IPC and generator
contracts. Real connectivity and packet-capture leak testing belong on an
isolated test device after review. Running VPN engines/service/agent or changing
the owner's PC network is outside this executor's authorization.
