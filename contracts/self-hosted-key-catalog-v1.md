# Offline self-hosted key catalog, version 1

This is the local core data contract for imported user-owned keys. It is separate
from operator access keys, enrollment, signed profiles and exit selection APIs.
The current slice has no GUI composition, encrypted filesystem store, privileged
agent admission or tunnel startup. No result here authorizes a connection.

`SelfHostedKeyCatalog` accepts the existing strict VMess AEAD (v2rayN JSON) and
Trojan TCP/WebSocket link formats. Unsupported schemes and options are rejected.
Raw share links are not retained. Each private record stores one validated typed
configuration plus its public metadata; no arbitrary engine JSON is accepted.

## Local identity and isolation

`serverId` and `keyId` are lowercase, hyphenated, non-nil UUIDs. Key IDs are unique
throughout the catalog. The caller explicitly associates keys with a server ID;
matching endpoints alone do not prove a common server. Several protocols and
keys may share one server ID.

The structural route predicate accepts operator/operator pairs and self-hosted
pairs having the same server ID. Both mixed directions, different self-hosted
servers, malformed identities and unknown source kinds are rejected. Operator
IDs are bounded to 128 ASCII characters from `[A-Za-z0-9._:-]`. This predicate
does not replace the operator's authorization or entitlement checks.

`prepareConnection(keyId, exit)` clones typed private bytes only when the exit is
the exact self-hosted server owning that key. It does not select an operator exit,
resolve a hostname, stage a profile, create engine JSON or start a tunnel.
The remote server's routing cannot be inferred from a share link; entry=exit is
the client's composition rule, not an assertion about remote administration.

`keys()` returns metadata copies: server ID, key ID, label, protocol and transport.
Labels use bounded valid UTF-8 without controls or bidi overrides. Missing labels
use the fixed protocol name, never the original link or endpoint. The owner of a
link can put arbitrary text in its label, so display metadata remains untrusted.

Failed imports leave the catalog unchanged. Deletion destroys its stored zeroing
buffer; already returned preparations are independent owned buffers and remain
valid until destroyed. This is not a session revocation mechanism. A later
connection layer must explicitly handle deletion of an active source.

## Binary representation

All integer fields are unsigned and big endian. Record byte lengths count UTF-8
bytes, not characters. The format contains **plaintext credentials**. Encode
returns move-only zeroing `SecretBytes`; a future platform-protected store must
encrypt/authenticate these bytes before any disk persistence. The codec performs
no file access and offers no integrity, authenticity or rollback protection.

| Field | Representation |
|---|---|
| Magic | 8 ASCII bytes `RBSHKEYS` |
| Schema | u16, exactly `1` |
| Key count | u16, 0..64 |
| Each key: server ID | u16 byte length, then string |
| Key ID | u16 byte length, then string |
| Display label | u16 byte length, then string, 1..256 bytes |
| Executable protocol | u16 byte length, then `vmess` or `trojan` |
| Transport | u8: `1` = TCP, `2` = TCP with TLS |
| Configuration | u32 byte length, then existing typed configuration CBOR |

Total encoded size is at most 1 MiB. Each configuration is nonempty and bounded
by the existing typed protocol limit (128 KiB). Every configuration is rechecked
against its declared protocol and transport on import and decode. TLS and other
policy requirements remain those of the existing typed validator.

Encoding sorts by key ID and is deterministic. Decoding accepts any record order
and constructs a fresh catalog. Unknown schemas, malformed lengths, invalid UTF-8
or IDs, duplicate key IDs, invalid protocol/transport/configuration combinations,
oversized input and trailing data produce a fixed error code and no catalog.
Decode never partially replaces a caller's catalog. Successful decode does not
mean that the input is trusted or authorized for an agent.

No server API, database or signed profile schema changes are required. In a later
source-aware connection implementation local keys must stay out of operator
catalogs and APIs, preserve the saved operator exit, and limit local failover to
keys belonging to the selected local server.
