# Devour WireGuard configuration v2

Status: implemented as a strict canonical CBOR parser, a matching Python issuer,
and an injectable Windows pre-activation resolver. The system resolver compiles
against `DnsQueryEx` and IP Helper, but it has not been exercised against a live
production DNS/network/WireGuard environment.

## Purpose and authenticated boundary

Version 2 replaces the provisioning-time literal endpoint address from
`wireguard-configuration-v1.md` with a canonical DNS hostname. The hostname is
inside the plaintext encrypted and integrity-protected by
`credential-envelope-v1.md`; the envelope AAD separately binds the profile,
device, manifest and candidate metadata. Changing the hostname, port, peer key
or any other configuration field therefore invalidates the credential
envelope.

DNS answers are not treated as authenticated configuration. A selected answer
can direct handshake packets to another address, but it cannot authenticate a
different WireGuard peer because the signed/encrypted configuration still pins
the peer public key. A hostile or broken resolver can deny service; it must not
turn a different peer into a valid tunnel.

## Encoding

The optional managed LAN policy uses the same wire shape and the exact allowed
network set defined in [LAN profile policy](lan-profile-v1.md). It raises the
inherited allowed-network bound to 80 and requires explicit client capability;
older applications continue receiving their existing full-tunnel configuration.
The separately negotiated optional fourth field is specified in
[entry-local member routes](local-network-routes-v1.md); the original shape below
is retained when there are no authenticated member addresses.

The object is one definite-length canonical CBOR array:

```text
[
  2,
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
    [endpoint_hostname_tstr, endpoint_port_uint],
    [
      [address_family, allowed_network_bstr, prefix_length],
      ...
    ],
    persistent_keepalive_seconds_uint
  ]
]
```

Every rule from v1 remains in force except for the endpoint representation.
Maps, floats, tags, negative integers, indefinite-length values and trailing
bytes are forbidden. Integers and string lengths use their shortest CBOR
encoding.

`endpoint_hostname_tstr` is 3-253 ASCII bytes and:

- contains at least one dot and at least one lowercase ASCII letter;
- contains only `a-z`, `0-9`, `-` and `.`;
- has labels of 1-63 bytes;
- has no empty label, leading/trailing dot or leading/trailing label hyphen;
- is not an IP literal and is already lowercase without a terminal root dot.

The endpoint port is 1-65535. The parser deliberately leaves the address
unresolved and retains the hostname only until one activation attempt.

## Xray WireGuard reserved bytes

For a Windows `wg_adaptive` candidate that uses Xray application routing, an
issuer may append a sixth item to the peer array in either endpoint format.
The item is a canonical CBOR byte string of exactly three bytes, including
any zero bytes, and is covered by credential authentication. Omit the item
for a standard WireGuard peer. The outer array and its local-network fields
keep their existing encodings.

Advertise and issue this extension only for clients that report application
routing support for `wg_adaptive` and will use that engine. WireGuardNT,
AmneziaWG, other native readers and saved-key admission reject this peer shape.
Xray copies the three bytes into the reserved part of its outgoing packet
headers.

## Windows activation and selection

Every explicit adapter activation performs this sequence before creating or
opening a WireGuard adapter and before any WFP, interface, route or DNS write:

1. parse and policy-check the authenticated v2 configuration;
2. reliably look up the exact installer-pinned Devour adapter GUID; an
   unexpected lookup failure aborts activation, while `not found` means there
   is no owned LUID to exclude;
3. issue bounded A and AAAA `DnsQueryEx` requests with interface index `0` and
   `BYPASS_CACHE`, `NO_HOSTS_FILE`, `WIRE_ONLY`, `NO_MULTICAST` and
   `TREAT_AS_FQDN`; both queries must complete within 2 seconds;
4. accept at most 16 unique unicast answers, excluding IPv4/IPv6 link-local and
   IPv4-mapped IPv6 values;
5. call `GetBestRoute2` and `GetIpInterfaceEntry` for each address, reject the
   exact owned WireGuard LUID, and select one result by effective
   route-plus-interface metric, then address family and address bytes;
6. copy only that address into the in-memory endpoint and erase the hostname;
7. pack WireGuardNT configuration, create/configure the adapter, and persist the
   exact same address in the guarded WFP/network transaction.

No hostname or answer set is written to the network journal. Packing and network
policy both reject an unresolved endpoint. Missing resolver composition,
incomplete DNS, an overlong/duplicate answer set, no usable route, an ambiguous
owned-interface lookup, or a resolver exception returns
`endpoint_resolution_failure` before a mutable backend is reached.

An explicit disconnect followed by another connect performs a new uncached
resolution and may select a different address. A network-change or
suspend/resume event invalidates and cleans the current session as defined by
`windows-wireguard-session-v1.md`; automatic reconnect and in-place
peer/WFP-exemption replacement are not part of this contract.

## Interoperability vector

`wireguard-configuration-v2-test-vector.json` contains synthetic keys and the
159-byte canonical CBOR result. Both the C++ parser fixture and the sibling
Python issuer assert the exact lowercase hexadecimal value.

## Acceptance boundary

The deterministic evidence proves parser/issuer byte agreement, strict hostname
validation, bounded route-aware selection, owned-adapter exclusion, fresh
resolution per activation and pre-mutation failure ordering.

It does not prove DNSSEC, resolver-provider trust, live LocalSystem DNS
behaviour, DNS64/NAT64, dual-stack reachability, roaming, captive portal
behaviour, WFP classification under route churn, handshake success, automatic
reconnect, or absence of IPv4/IPv6/DNS leaks. Those remain live acceptance
gates.
