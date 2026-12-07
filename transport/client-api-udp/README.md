# Client API UDP helper

One `--stdio-json-v1` process consumes one bounded JSON object from stdin through
EOF and produces one JSON response on stdout. A valid fixed-error response exits
zero. The parent must launch the pinned helper with its documented sanitized
environment and private pipes; no URL, credentials, trust material or route is a
command-line argument. No diagnostic text, raw errors or credential logging
are emitted by the helper.

## Trust modes

Request schema **1** is unchanged and CA-only. Its exact ten fields are `schema`,
`method`, `url`, `headers`, `body_base64`, `ca_pem`, `timeout_ms`,
`max_response_body_bytes`, `max_response_header_bytes`, and `route`.
`ca_pem` must contain a nonempty bounded CA certificate bundle. Only those roots
are trusted; no operating-system roots are added and leaf certificates are not
accepted as CA certificates.

Request schema **2** has those same fields plus both `trust_mode` and
`leaf_sha256`. Both new fields are required strings, including an empty pin for
CA mode. `trust_mode` is exactly:

- `ca`: a nonempty valid `ca_pem`, an empty `leaf_sha256`, and the same CA
  verification as schema 1.
- `leaf_sha256`: an empty `ca_pem` and exactly 64 lowercase hexadecimal characters
  identifying SHA-256 of the **complete DER leaf certificate**, not its PEM text
  or public-key/SPKI bytes. The pin must be acquired and configured through an
  independently authenticated administrative channel. This is not TOFU.

Unknown, missing, mixed, malformed or duplicated trust fields fail before a
socket is opened. A failed CA or pin check never switches modes. Response schema
remains **1** for request schemas 1 and 2. Request schema **3** preserves the exact
schema 2 field set for CA/leaf trust and requests response schema **2**, which adds
numeric UDP diagnostics. Schema 3 also supports `trust_mode: "spki_sha256"`: its
twelfth required field is `spki_sha256` **instead of** `leaf_sha256`, with an empty
`ca_pem`. The SPKI pin is exactly `sha256/` plus canonical standard padded base64
of 32 SHA-256 bytes, computed over the leaf's DER SubjectPublicKeyInfo. Extra,
mixed, missing, null or noncanonical pin fields are rejected. The source of this
pin must be independently authenticated, such as a verified signed policy.
Existing HTTP/3-only, canonical public IPv4 origin, method/path, route and
size/deadline restrictions apply to all request schemas.

Exact-leaf mode uses the independently authenticated DER pin as the peer identity;
it does not match the dialled address against IP SAN, DNS SAN or CN. This allows
an entry relay to present the same pinned API certificate. CA mode keeps ordinary
hostname verification. Exact-leaf mode checks certificate validity, X.509 v3,
non-CA/basicConstraints, unhandled-critical-extension, strong-public-key and
mandatory `serverAuth` EKU checks. Supported leaf keys are ECDSA P-256/P-384/P-521,
RSA at least 2048 bits, and Ed25519. If KeyUsage exists, `digitalSignature` must
be present and `keyCertSign`/`cRLSign` must be absent. **An absent KeyUsage does
not constrain the key; it is not a present incompatible KeyUsage.** This follows
the conditional KeyUsage requirement in [RFC 8446 section 4.4.2.2](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.4.2.2)
and [RFC 5280 section 4.2.1.3](https://www.rfc-editor.org/rfc/rfc5280.html#section-4.2.1.3).

Both explicit pin modes use Go's custom `VerifyConnection` verifier instead of CA
path verification, but does not bypass the TLS 1.3 `CertificateVerify` signature
or `Finished` checks. A full QUIC `Dial` (not `DialEarly`) must finish before
application data can be sent. TLS session caching, resumption and 0-RTT are not
used. The mode-specific post-handshake check requires the exact pin verification
and completed authenticated handshake; it never fabricates `VerifiedChains`.
See [Go tls.Config](https://pkg.go.dev/crypto/tls@go1.26.11#Config) and
[RFC 8446 section 4.4.3](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.4.3).

Exact-leaf trust does **not** claim issuer-chain or revocation verification.
Certificate renewal/reissue changes the DER pin even when the public key stays
the same, and fails closed until an independently authenticated configuration
update is installed. Expired/not-yet-valid certificates are not waived. No
private server key or CA private key is needed or read.

SPKI mode uses the same certificate-validity, key-strength, EKU, KU and protocol
checks as exact-leaf mode and deliberately does not match the relay address to
certificate names. Renewal with the same public key is accepted; a changed key,
expired/not-yet-valid leaf or invalid TLS proof fails closed. The SHA-256 digest
comparison is constant-time. CA verification never changes to a pin mode after
failure, and SPKI mode never negotiates an older helper request schema.

The wave 1 API allowlist adds GET `client-config`, `notices`, `status` and `devices`
under `/v1/`, POST `/v1/diagnostics`, PATCH `/v1/devices/{canonical UUID}`, and POST
`/v1/devices/{canonical UUID}/revoke`. Only GET `/v1/notices` accepts a query, exactly
one plain `locale=ru`, `locale=en`, `locale=zh`, `locale=fr` or `locale=de`; all other
queries remain rejected. `X-RB-Subscription-Schema` is allowed only with value `2`.
Pairing routes are not enabled by this contract.

## Socket and diagnostics contract

Windows uses a connected IPv4 UDP socket. A tunnel request retains its selected
source address, LUID and IP_UNICAST_IF, validates their readback, then connects to
the exact peer. A private PacketConn adapter checks context, peer and source
identity before every datagram write and exposes no raw socket or OOB interface.
Route loss fails closed; selecting a tunnel never authorizes an unbound fallback.

Response schema 2 reports write attempts, successful sends, write errors, raw
reads, accepted reads, rejected peers, socket mode and failure stage. First-event
times use elapsed milliseconds plus one; zero means no event. Schema 1 omits
these fields completely. The parent reserves 500 ms of its original deadline for
the final IPC response and retries a legacy schema only after the exact old-helper
invalid-request response in CA/leaf modes. SPKI never retries a legacy schema.
Schema negotiation does not extend the deadline.

## Offline native build

Use `scripts/build-client-api-udp-native.ps1` with a new output directory under
`out/`. It verifies the pinned Go archive and executable, builds from `vendor/`
with `-mod=vendor`, disabled proxy/sumdb and local toolchain selection, and compares
two independent clean-cache builds byte for byte. Materials include source,
module/license inventory and hashes. Vendor refresh is a separate, explicitly
authorized bootstrap operation; ordinary builds do not download dependencies.
The release driver re-pins the helper and privileged agent before building the
client. Socket/field acceptance remains separate from reproducible compilation.

## Verification boundary

Unit/integration tests generate synthetic certificates and keys in memory and
use ephemeral loopback servers; no real service or credential fixture is used.
Loopback construction is test-only and cannot be enabled in the request schema.
Windows route tests inject fake APIs. The source+interface socket binding and
per-datagram revalidation do not make interface removal atomic with a send;
the application's privileged WFP protection remains mandatory.
