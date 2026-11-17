# Xray entry configuration v2 (desktop extension)

This client extension adds VMess AEAD and Trojan to the existing Xray engine.
It does not redefine `xray_client`: that code still means VLESS + Reality with
the existing nine-element CBOR v1 configuration. No database migration, server
issuer change or deployed-client capability change is implied by this document.

## Profile and capabilities

| Candidate protocol | Public catalog code | Engine | Manifest transport |
|---|---|---|---|
| `xray_client` | `xray` | Existing Xray runtime | `tcp-tls` |
| `vmess` | `vmess` | Existing Xray runtime | `tcp` without outer TLS, `tcp-tls` with TLS |
| `trojan` | `trojan` | Existing Xray runtime | `tcp-tls` only |

Each candidate describes an **entry**. The enclosing profile's single
`exit_policy` remains authoritative for every candidate. No configuration or
share link can supply an exit, routing rule, listener, management API or premium
entitlement. Russian destination routing remains an entry-server policy.

The outer profile schema and encrypted credential envelope are unchanged.
Protocol and transport are covered by the existing signed manifest and envelope
AAD. The agent also checks that both match the decrypted configuration. A v1
VLESS payload cannot be used under a `vmess` or `trojan` candidate, or vice versa.

The operator must issue these candidates only for a compatible application and
agent, with `vmess`/`trojan` capability support and an appropriate release version
floor. Do not send v2 to legacy clients or silently repurpose `xray_client`.
Old clients can filter unknown protocols, but still require their existing
minimum number and diversity of usable candidates. This work does not update
server provisioning or define the release version that introduces the feature.

Desktop Xray registrations advertise the additional codes. Android/Apple mobile
composition excludes them until their native handoff codecs are extended.
Linux uses the shared renderer, but was not built or tested in this Windows run.

## Plaintext CBOR

All arrays are definite length; lengths/integers use shortest encodings. No maps,
unknown fields or trailing bytes. Maximum plaintext length remains 128 KiB.

```text
[2, protocol, endpoint, uuid_bstr, password_bstr, server_name,
 network, tls_bool, cipher, ws_host, ws_path, mtu]

endpoint = [canonical_dns_name, port]
        or [4, ipv4_bstr4, port]
        or [6, ipv6_bstr16, port]
```

| Position | Meaning | VMess | Trojan |
|---|---|---|---|
| 0 | Version | 2 | 2 |
| 1 | Protocol | 2 | 3 |
| 2 | Endpoint | Existing typed endpoint rules, port 1–65535 | Same |
| 3 | UUID | 16 bytes, existing UUID version/variant validation | Empty byte string |
| 4 | Password | Empty byte string | 1–1024 ASCII bytes, 0x20–0x7e |
| 5 | TLS server name | Canonical DNS name for TLS; empty without TLS | Canonical DNS name |
| 6 | Stream network | 1=TCP, 2=WebSocket | Same |
| 7 | Outer TLS | Boolean true or false | Must be true |
| 8 | Cipher | 1=auto, 2=aes-128-gcm, 3=chacha20-poly1305 | Must be 0 |
| 9 | WebSocket host | Empty or canonical DNS name | Same |
| 10 | WebSocket path | 1–2048 printable ASCII bytes, starts `/`, no `?` or `#` | Same |
| 11 | MTU | 1280–9000 | Same |

TCP requires empty WebSocket host/path. Every `%` in a WS path requires two hex
digits. For DNS endpoints using WS without TLS, an explicit WS host is required
so resolving the endpoint cannot replace the HTTP Host with a numeric address.
The share-link parser supplies the original DNS endpoint when Host is omitted.
With TLS, an omitted WS host uses the TLS server name, matching Xray behavior.
Canonical DNS follows the existing
endpoint validator: lowercase ASCII, 3–253 bytes, at least one dot and one letter,
bounded labels, no trailing dot. Numeric TLS identity, arbitrary Host authority,
Unicode credentials, query-bearing WS paths and early-data controls are outside
this version's accepted subset. IPv4/IPv6 endpoint acceptance is unchanged.

The C++ representation keeps the historical `XrayRealityConfiguration` name.
New fields select the protocol and stream network; legacy Reality fields must
remain at their empty/default values for new protocols. Trojan passwords are
held in move-only `SecretBytes`. The encoder returns empty bytes on invalid or
legacy input. The decoder preserves support for old v1 bytes.

LAN-capable managed profiles may append one boolean `exclude_lan` at position 12,
making 13 fields. Omission means false and preserves the old 12-field encoding;
the encoder appends only true. Legacy VLESS-Reality v1 similarly accepts a tenth
boolean after its original nine fields. Other extra fields and non-boolean values
remain invalid. See [LAN profile policy](lan-profile-v1.md) for capability gating,
native route and DNS semantics.

## Runtime output

The privileged runtime resolves endpoint DNS, selects the physical underlay,
then renders one numeric upstream endpoint. VMess uses `vnext/users` with UUID
and an explicit encrypted cipher. Trojan uses `servers` with a password.
TLS always verifies certificates and uses the configured server name.
WebSocket uses `wsSettings.host` and `wsSettings.path`.

The existing TUN identity, routing tags, disabled Mux, explicit outbound interface,
and Windows private authenticated reserve-probe listener remain controlled by the
agent. Legacy tag names containing `reality` are internal stable identities;
they do not select the wire protocol. No engine JSON is accepted from an import.

## Offline share-link library

`client/XrayShareLink.h` exposes a pure parser, not a connection authorization
API. Success returns an entry configuration and a display label. Callers must
keep the input private and must not log it. Error codes contain no input data.
The current UI still accepts only the existing Devour keys/signed profiles.
Arbitrary provider-link persistence, consent, local profile identity, lifecycle
and privileged staging are separate follow-up work.

Supported formats:

- `vmess://BASE64(JSON)`: common v2rayN format; fields `v`, `ps`, `add`, `port`,
  `id`, `aid`, `scy`, `net`, `type`, `host`, `path`, `tls`, `sni`. Nonzero `aid`
  and camouflage `type` other than empty/none are rejected. Cipher defaults to
  auto. Only TCP/WS and empty/TLS outer security are accepted.
- `trojan://PERCENT_ENCODED_PASSWORD@HOST:PORT?...#LABEL`: TCP/WS and verified TLS.
  Omitted security defaults to TLS. Password colons survive percent decoding.
  The host can be a canonical DNS name or bracketed IPv6/numeric IPv4.
- For TLS, omitted SNI uses the DNS endpoint; an IP endpoint requires an explicit
  canonical DNS SNI. Imported configurations default to MTU 1500.

Inputs are bounded to 16 KiB; labels to 256 UTF-8 bytes. Duplicate/unknown fields
and options, invalid encodings, invalid UTF-8, control characters, insecure TLS,
fingerprint/ALPN/pin options (including empty ones) and unsupported transport directives fail closed.
The exact accepted field defaults and negative cases are executable in
`tests/unit/XrayShareLinkTests.cpp`.

Not supported by this slice: Shadowsocks/SIP002/SS2022, URI-style VMess,
VLESS share links, legacy alter IDs, unencrypted VMess payload ciphers,
gRPC/XHTTP/KCP, WS early data, TLS fingerprint/ALPN/pin customization, local GUI
connection import. Shadowsocks additionally needs native UDP containment review.

## References and verification boundary

- [VMess outbound](https://xtls.github.io/en/config/outbounds/vmess.html)
- [Trojan outbound](https://xtls.github.io/en/config/outbounds/trojan.html)
- [v2rayN VMess share-link format](https://github.com/2dust/v2rayN/wiki/Description-of-VMess-share-link)
- [Xray AEAD share-link proposal](https://github.com/XTLS/Xray-core/discussions/716)

The implementation was checked against the bundled Xray 26.3.27 configuration
parsers. Offline tests validate typed bytes, signature/capability boundaries,
JSON rendering and fake runtime dispatch. They do not establish live provider
interoperability, real TLS trust behavior, tunnel health or production acceptance.
