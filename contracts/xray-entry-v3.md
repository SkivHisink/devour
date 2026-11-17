# Typed Xray entries v3 and share import

This extends [xray-entry-v2.md](xray-entry-v2.md). Existing Reality v1 and
VMess/Trojan v2 wire representations keep their meaning and validation bounds.
The signed manifest, envelope and local-agent framing do not change. Operators
must gate new candidates and formats on compatible clients/agent capabilities.
This client-side contract does not enable server provisioning or GUI key import.

## Entry capabilities

| Executable / public code | Xray entry | Candidate transport |
|---|---|---|
| `shadowsocks` | Native Shadowsocks TCP and UDP | `tcp` or `udp`; both select the same dual-transport entry |
| `vless_tls` | VLESS with verified TLS | `tcp-tls` |
| `xray_client` | VLESS with Reality | `tcp-tls`, unchanged code |

The protocol chooses only the entry. It cannot change the managed device's exit,
premium eligibility, or adaptive routing policy. Third-party keys represent their
own entry and exit and must never be combined with operator service candidates.
Desktop labels are translated in all seven catalogs. Mobile capability composition
excludes these new unsupported entry formats pending native implementation.
Shadowsocks TCP/UDP runtime support is implemented for Windows. Linux's current
Xray guard protects only TCP, so Linux explicitly omits Shadowsocks from its
capabilities, rejects its staged profiles and rejects direct runtime starts
before endpoint resolution or native side effects. Enabling Linux requires
equivalent protected UDP support.

## CBOR envelope

Exactly seventeen elements, canonical definite-length CBOR, no trailing bytes:

```text
[3, protocol, endpoint, uuid, password, serverName, network, tls, cipher,
 wsHost, wsPath, mtu, excludeLan, flow, realityKey, shortId, fingerprint]
```

`endpoint` uses the existing numeric `[family, addressBytes, port]` or DNS
`[canonicalHostname, port]` form. MTU is 1280..9000. `excludeLan` and `tls` are
CBOR booleans, not integers. `protocol` is 1=Reality, 4=Shadowsocks, 5=VLESS TLS;
VMess/Trojan remain v2. `network` is 1=TCP, 2=WebSocket.

| Field | Shadowsocks | VLESS TLS | Reality |
|---|---|---|---|
| UUID | empty byte string | valid UUID, 16 bytes | valid UUID, 16 bytes |
| Password | 1..1024 bytes | empty byte string | empty byte string |
| SNI | empty | canonical DNS hostname | canonical DNS hostname |
| Network/TLS | TCP / false | TCP or WS / true | TCP / true |
| Cipher | SS method 1..6 | 0 | 0 |
| WS Host/path | empty | existing v2 bounds; empty on TCP | empty |
| Flow | 1 (canonical dormant default) | 0=None, 1=Vision, 2=VisionUdp443; WS requires 0 | 0, 1 or 2 |
| Reality key | empty byte string | empty byte string | nonzero 32 bytes |
| Short ID | empty byte string | empty byte string | 0..8 bytes |
| Fingerprint | 1 (canonical dormant default) | 1 | existing known enum 1..6 |

The historical Reality v1 format still requires a 4..8-byte short ID and flow
1 or 2. The v3 representation supports the empty flow and shorter/empty short
IDs used by valid share links. Unknown and dormant protocol fields fail closed.

## Shadowsocks methods and passwords

| Cipher | Xray method | Password |
|---|---|---|
| 1 | `aes-128-gcm` | bounded printable UTF-8 |
| 2 | `aes-256-gcm` | bounded printable UTF-8 |
| 3 | `chacha20-ietf-poly1305` | bounded printable UTF-8 |
| 4 | `2022-blake3-aes-128-gcm` | canonical padded standard Base64, 16 decoded bytes per PSK |
| 5 | `2022-blake3-aes-256-gcm` | canonical padded standard Base64, 32 decoded bytes per PSK |
| 6 | `2022-blake3-chacha20-poly1305` | canonical padded standard Base64, exactly one 32-byte PSK |

AES 2022 permits a colon-separated identity chain within the same 1024-byte
bound, matching the pinned core. No legacy stream/none ciphers, plugins, UoT,
arbitrary stream settings or alternate destination/routing fields are accepted.
The fixed outbound sets `uot:false` and uses the native UDP support already
present in the pinned Xray engine. No engine dependency or source pin changes.

## Windows UDP containment

Shadowsocks leases one resolved endpoint host route. Its lease suppresses the
generic endpoint allowance; it does not grant UDP to arbitrary processes. Before
launching Xray, the agent verifies that the route lease and underlay resolver
agree on the physical interface, locks and hashes the pinned executable, and
installs dynamic, observed WFP permits bound to that application ID, remote
address, remote port, transport (TCP/UDP) and physical interface. UDP response
reauthorization receives matching peer/interface constraints.

The ordinary guard continues to block other physical traffic. Dynamic permits
are re-observed during lifecycle/health checks; cleanup stops the owned child
before retiring its permits and route lease. Existing active/reserve identities,
authenticated local probe, recovery journal, LAN policy and rollback retain
their roles. A failed cleanup remains debt and prevents unsafe reuse.

Offline tests inspect policy plans and native filter projections and use injected
runtime mocks. They do not install real filters or prove packet-level behavior.
Real TCP/UDP interoperability, IPv4/IPv6 packet capture and crash recovery require
an isolated test device after review; this machine's VPN may not be executed.

## Offline share parsers

`parseXrayShareLink` accepts the existing VMess/Trojan subset and adds:

- `ss://`: SIP002 plain percent-encoded or Base64URL userinfo, DNS/IPv4/bracketed
  IPv6, explicit port and optional label. SS2022 userinfo must be plain per SIP002.
  All query parameters are rejected, including empty/encoded plugin names.
- `vless://`: UUID with explicit `security=reality` or `security=tls`, supported
  TCP/WS and flow fields, SNI; Reality additionally binds public key, short ID
  and a known fingerprint. Vision requires TCP. Unsupported transport, insecure
  TLS, ALPN, TLS fingerprint/pinning, spiderX and arbitrary options are rejected.

`parseHysteria2ShareLink`, in the same library, accepts `hysteria2://` and `hy2://`,
default port 443, opaque or representable user/password auth, SNI, system trust,
or self-signed TLS only with `insecure=1` plus a full nonzero SHA256 pin.
Obfuscation, ECH, port hopping and unknown fields are rejected explicitly.

All parsing is offline, bounded and strict about encodings, UTF-8, duplicate
parameters and unknown options. Errors are fixed public codes. Parsing neither
authorizes a connection nor stages credentials; input/secrets must never be logged.

## Hysteria2 generic authentication

`Hysteria2Configuration::rawAuth` defaults to false. The original nine-field CBOR
v1 and renderer preserve `user:password`. For generic auth, the encoder emits
`[2, endpoint, "", fullAuthBytes, serverName, tlsMode, pinOrNull, mtu, excludeLan, true]`.
Only this exact ten-field form is accepted for v2. Full auth is 1..256 printable
ASCII bytes; no synthetic user or colon is added by the renderer. A v2 envelope
with false, nonempty user, malformed TLS pin, empty password or trailing fields
is rejected. All trust/endpoint bounds remain the same as managed v1.

## Primary references

- [SIP002](https://shadowsocks.org/doc/sip002.html)
- [Xray Shadowsocks](https://xtls.github.io/en/config/outbounds/shadowsocks.html)
- [VLESS sharing proposal](https://github.com/XTLS/Xray-core/discussions/716)
- [Xray VLESS / Vision](https://xtls.github.io/en/config/outbounds/vless.html)
- [Hysteria URI scheme](https://v2.hysteria.network/docs/developers/URI-Scheme/)
- Pinned vendored `third_party/xray-core/infra/conf/shadowsocks.go` and
  `vendor/github.com/sagernet/sing-shadowsocks/shadowaead_2022/protocol.go`.
