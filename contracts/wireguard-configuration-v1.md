# Devour WireGuard configuration v1

Status: implemented and retained as a legacy literal-address compatibility
format. New issuer work targets `wireguard-configuration-v2.md`, which carries
an authenticated hostname and resolves it before each explicit activation. No
current production deployment advertises or exercises this path.

## Purpose and boundary

This contract defines the plaintext inside a credential envelope whose manifest
candidate protocol is an allowlisted WireGuard protocol. The Client API
provisioner encrypts these exact bytes with
`contracts/credential-envelope-v1.md`. Only the privileged local agent may open
the envelope and parse this object.

The GUI, local-agent IPC and durable stage journal carry only the encrypted
envelope. The privileged IPC never accepts a standard WireGuard INI file.
The separate own-server GUI import accepts only a bounded data-only subset,
then seals this typed object; it never runs wg-quick, scripts or shell hooks.
Its native control/lease policy is specified in
[self-hosted local networks](self-hosted-local-networks-v1.md).

## Encoding

The object is one definite-length CBOR array. Maps, text strings, floats,
negative integers, tags and indefinite-length values are forbidden. Unsigned
integers and byte-string lengths use their shortest canonical CBOR
representation. Trailing bytes are forbidden.

```text
[
  1,
  [
    interface_private_key_bstr_32,
    listen_port_uint,
    [
      [address_family, interface_address_bstr, prefix_length],
      ...
    ],
    [
      [address_family, dns_address_bstr],
      ...
    ],
    mtu_uint
  ],
  [
    peer_public_key_bstr_32,
    peer_preshared_key_bstr_32_or_null,
    [address_family, endpoint_address_bstr, endpoint_port_uint],
    [
      [address_family, allowed_network_bstr, prefix_length],
      ...
    ],
    persistent_keepalive_seconds_uint
  ]
]
```

`address_family` is `4` or `6`. An IPv4 address is exactly four bytes and an
IPv6 address is exactly sixteen bytes. There is exactly one peer because each
profile candidate receives an independent credential and endpoint.

## Bounds and validation

- total encoded size: 1-16384 bytes;
- private, public and optional preshared key: exactly 32 nonzero bytes;
- listen port: 0-65535 (`0` asks the backend to choose);
- interface addresses: 1-8 unique unicast addresses;
- DNS servers: 1-4 unique unicast addresses;
- MTU: 576-9000;
- endpoint: one literal unicast IPv4 or IPv6 address and port 1-65535;
  scope-less link-local and IPv4-mapped IPv6 endpoints are rejected;
- allowed networks: 1-80 unique canonical networks with every host bit zero;
- prefix length: 0-32 for IPv4 or 0-128 for IPv6;
- persistent keepalive: 0-65535 seconds.

Unspecified, loopback and multicast interface/DNS/endpoint addresses are
rejected. Multicast and loopback allowed networks are rejected. Default routes
are encoded canonically as `0.0.0.0/0` and `::/0`.

Policy is evaluated above the parser. For example, a full-tunnel candidate must
require both default routes, MTU of at least 1280 for IPv6, and a verified
kill-switch policy before it can be advertised as usable. Successful parsing
alone is not authorization to change the network.

Managed LAN profiles additionally admit the exact fixed route complement and
configured tunnel-DNS host exceptions in [LAN profile policy](lan-profile-v1.md).
The enclosing signed credential carries this choice without a new WG CBOR field.
The wider bound does not authorize arbitrary split routes for managed profiles.
The optional fourth field and exact member `/32` exceptions are specified in
[entry-local member routes](local-network-routes-v1.md), with separate capability
negotiation. Credentials without members retain the three-field layout above.
Own native WG uses a separate fifth field and never relaxes the operator
configuration policy or the server's capability negotiation.

The Xray WireGuard backend also admits the optional authenticated reserved
bytes documented in [v2](wireguard-configuration-v2.md#xray-wireguard-reserved-bytes).

Version 1 cannot re-resolve an endpoint and must not be issued for a profile
that depends on DNS rotation. Its literal endpoint remains supported so an
already-issued credential does not silently change meaning.

## Secret lifetime

The input is a move-only `SecretBytes` buffer produced by RFC 9180 authenticated
decryption. Private and preshared keys remain in move-only cleansing buffers.
Public addresses and the peer public key may be held in ordinary bounded
containers. No config field is written to the journal, logs, diagnostics or IPC
response in plaintext.

The current local parser does not provide locked-memory/anti-swap guarantees.
Production acceptance must separately verify memory locking, crash-dump policy,
adapter-time cleanup and service-host behavior.

## Platform backend decision

On Windows, the selected low-level boundary is WireGuardNT because it accepts an
in-memory typed configuration. The official WireGuard embedding guidance
recommends `embeddable-dll-service` for most consumers, but its exported tunnel
entry point takes a plaintext configuration-file path and is designed to run as
a dedicated tunnel service. Devour already has a long-lived privileged manager
service and forbids an unbounded plaintext `.conf` lifecycle.

This choice transfers responsibility for interface addresses, routes, DNS,
firewall/kill switch, endpoint exemptions, observation and cleanup to Devour.
The service must continue advertising no WireGuard capability until those
responsibilities, the pinned official DLL package/license, installer protection
and real-network tests are complete.
