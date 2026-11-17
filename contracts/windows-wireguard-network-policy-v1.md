# Windows WireGuard network-policy transaction v1

Status: the transaction coordinator, durable network journal, restart adapter
reconciliation, concrete IP Helper/per-interface-DNS boundary and persistent
WFP leak-guard boundary are implemented. Tests inject fake native APIs; the
system-forwarding implementations are compiled but are not instantiated by the
service or invoked in acceptance. No production implementation currently
invokes WireGuardNT, Windows Filtering Platform, DNS configuration, routing,
interface or firewall mutation.

## Purpose and boundary

This contract defines the ordering and cleanup invariants between the
in-process WireGuardNT adapter, its durable network journal and Windows
networking calls. It does not define an IPC input and is not a capability
advertisement.

The coordinator derives a public `WindowsWireGuardNetworkPlan` from an already
validated WireGuard configuration. The plan contains only:

- interface addresses;
- DNS server addresses;
- MTU;
- the peer endpoint address and port;
- allowed networks/routes.

It never contains the interface private key, peer preshared key, peer public key
or credential envelope. Future OS adapters must accept this public plan or its
individual fields, not the full credential plaintext.

## Transaction order

`prepare(interface_luid, plan)`:

1. capture the pre-existing MTU, ordinary DNS and profile DNS state without
   mutation;
2. persist the initial generation before the first OS mutation;
3. persist leak-guard intent, then atomically install a fail-closed leak guard
   and the one endpoint exemption;
4. persist each address/MTU intent before applying that mutation;
5. return success only when every prepared component is durably tracked.

`commit(interface_luid, plan)` is allowed only after successful prepare:

1. persist each route intent, then add every route, including IPv4 and IPv6
   default routes;
2. persist DNS intent, then set the per-interface DNS policy;
3. durably mark the transaction committed.

`observe(interface_luid, plan)` is allowed only after commit and must prove the
guard, endpoint exemption, interface addresses, MTU, routes and DNS match the
expected plan.

`rollback(interface_luid)`:

1. restore the captured DNS state;
2. remove created routes in reverse order;
3. retain the leak guard and prepared interface policy.

The adapter must then drive WireGuardNT down and close the adapter before
calling `release(interface_luid)`:

1. retry rollback if necessary;
2. restore IPv6 then IPv4 MTU;
3. remove created interface addresses in reverse order;
4. withdraw this interface's leak-guard permits last, retaining the global block;
5. clear the journal only after complete cleanup.

## Failure and idempotency invariants

- Every forward OS mutation is added to the durable cleanup ledger before the
  native call. A failed or ambiguous call therefore retains conservative
  cleanup intent.
- A multi-family DNS mutation is marked for restore before the native call.
  Therefore a partial IPv4/IPv6 update is restored even when the native call
  returns failure.
- `prepare` and `commit` are idempotent for the exact same LUID and network
  plan. A different LUID or plan is rejected while a transaction exists.
- `rollback` and `release` are idempotent. Failed cleanup remains tracked and
  the guard is retained for a later retry.
- Native cleanup runs before its completion checkpoint. If that checkpoint
  fails, the earlier durable intent remains and cleanup is retried
  idempotently.
- A valid recovered generation blocks all forward mutation until rollback,
  adapter down/close and release clear it. Corrupt or unreadable journal state
  blocks both forward mutation and ordinary cleanup.
- A cleanup failure is never converted into success.
- Global protection is released only by a separate explicit user operation,
  after both in-memory and freshly read durable obligations are empty. Tunnel
  release, refresh, expiry and recovery never authorize that operation.
- Observation failure does not erase tracked state; the adapter follows the
  normal guarded cleanup path.

The normative binary format, storage ownership, generation conflict and
restart rules are defined in
`contracts/windows-wireguard-network-journal-v1.md`.

## Production gates

Production capability must remain disabled until all of the following pass
acceptance:

- the implemented persistent Windows Filtering Platform guard, exact endpoint
  exemption and ACLs are verified under LocalSystem and reconciled from a
  durable expected generation after restart;
- LocalSystem acceptance of the concrete IP Helper interface-address, MTU,
  route and per-interface DNS snapshot/apply/restore operations;
- installer-owned LocalSystem storage and effective ACL acceptance for the
  implemented durable journal;
- service-start integration and one crash-safe activation generation spanning
  the stage-profile and network journals;
- service-crash, power-loss, machine-restart, BFE-restart, network-change and
  sleep/resume recovery;
- LocalSystem tests proving no IPv4, IPv6 or DNS leak;
- exact rollback-anchor and emergency recovery procedures.

The concrete IP Helper boundary forwards to
`CreateUnicastIpAddressEntry`/`DeleteUnicastIpAddressEntry`,
`GetIpInterfaceEntry`/`SetIpInterfaceEntry`,
`CreateIpForwardEntry2`/`DeleteIpForwardEntry2`, and
`GetInterfaceDnsSettings`/`SetInterfaceDnsSettings`. It snapshots both ordinary
and profile DNS lists, applies IPv4 and IPv6 separately, tracks a DNS mutation
before the first family write, and observes every expected artifact. An API call
returning success is not leak acceptance; real ownership/conflict, DHCP/static
DNS restore, concurrent-change and LocalSystem semantics remain open.

### WFP implementation boundary and remaining acceptance gate

The exact v1 object identities, filter matrix, ownership tags, transaction,
observation, reauthorization behavior and unresolved gates are normative in
`contracts/windows-wfp-leak-guard-v1.md`.

The implemented system boundary:

1. uses stable provider, sublayer and filter GUIDs, persistent flags, explicit
   `DevourVpnAgent` service ownership and a protected SYSTEM/Administrators
   creation descriptor;
2. replaces the complete endpoint/LUID generation in one read/write WFP
   transaction and aborts on any pre-commit failure;
3. fixes the IPv4/IPv6 ALE authorization layers, tunnel LUID, exact
   endpoint/UDP protocol/port, loopback, bounded DHCP and final-block rules,
   with soft permits above terminating blocks;
4. reads every stable object and compares ownership, flags, layer, conditions,
   actions, weights and the unused endpoint-family key;
5. refuses to delete an object whose marker, role, provider, sublayer or
   requested LUID does not prove ownership.

This closes the code-and-fake-native boundary only. The durable expected
network generation is implemented, but production remains blocked on service
composition, effective ACL readback, BFE/service/reboot/network-change/sleep
reconciliation, IPv4-mapped endpoint behavior, Windows Firewall/IPsec/EDR
interoperability, DHCP/NDP behavior and LocalSystem black-box packet tests for
existing and new IPv4/IPv6/DNS flows. A successful compile or fake-native
transaction is not leak-protection acceptance.

This gate follows the documented WFP transaction, persistence, service
ownership and filter-arbitration model:

- [FwpmTransactionBegin0](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmtransactionbegin0)
- [FwpmProviderAdd0](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmprovideradd0)
- [FWPM_FILTER0](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_filter0)
- [FWPM_SUBLAYER0](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_sublayer0)
- [WFP filter arbitration](https://learn.microsoft.com/en-us/windows/win32/fwp/filter-arbitration)
