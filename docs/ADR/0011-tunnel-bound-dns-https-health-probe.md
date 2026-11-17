# ADR 0011: Tunnel-bound DNS and HTTPS exit health

Status: accepted for compiled/deterministic Windows scope on 2026-07-28  
Amended for a second probe policy in the same scope on 2026-08-18

## Context

ADR 0010 deliberately kept DNS and HTTPS egress false. WireGuardNT state,
route/DNS policy observation, a fresh handshake and RX prove different facts:
none proves that a name resolves through the active tunnel or that a controlled
HTTPS service observes the signed expected exit region.

The GUI process must not choose arbitrary privileged probe destinations or
declare an exit healthy. A probe must be tied to the exact active
profile/device/manifest/candidate and adapter generation, avoid blocking the
Qt health poll, reject stale or late results and remain fail closed when
interface/source/route binding cannot be demonstrated.

One endpoint is insufficient because its own DNS, TLS or provider failure can
look like a tunnel outage. At the same time, accepting success from a second
endpoint must never hide evidence that traffic used the wrong interface.

## Decision

1. Local-agent protocol v5 carries the signed `exit_policy.region` and
   candidate `probe_policy` through stage IPC and the durable stage journal.
   Both remain included in credential-envelope AAD together with signed
   connect grace. Protocol-v4 material is not relabelled.
2. The GUI sends no endpoint URL. An explicitly enabled Windows service reads
   exactly two host/path/fault-domain records from administrator-owned 64-bit
   HKLM configuration. Hosts and declared fault domains must differ.
3. After successful adapter activation, the session obtains the adapter's
   exact nonzero interface LUID and arms the probe with that LUID, the exact
   session selection, expected region and policy. Failure cleans the adapter
   and durably records `health_unavailable + disconnected`.
4. A bounded background worker performs the probe. Its initial value is
   unready/unhealthy. Results are generation-bound, refreshed every 15 seconds
   and become unavailable after 45 seconds. Stop or re-arm invalidates late
   work.
5. Each endpoint's A/AAAA lookup uses `DnsQueryEx` with the exact converted
   interface index, bypass-cache/no-hosts/wire-only/no-multicast/FQDN flags and
   bounded cancellation.
6. HTTPS uses WinHTTP in direct/no-proxy mode with TLS 1.2, default Schannel
   certificate validation plus revocation, redirects/auth/cookies/keep-alive
   disabled and a per-endpoint deadline.
7. A successful endpoint requires HTTP 204 and exactly one
   `X-Devour-Exit-Region` header equal to the signed region. WinHTTP's remote
   address must be one returned by the tunnel DNS lookup; the local source
   address must belong to the exact LUID; `GetBestRoute2` for that remote must
   select the same LUID.
8. One of the two independent endpoints may establish DNS+HTTPS health. Soft
   resolution/service failures from the other endpoint are tolerated. Any
   interface/source/route/system binding failure dominates the aggregate as
   hard.
9. `Online` still requires the complete non-hard health vector. Probe success
   does not replace native engine, handshake or RX evidence.

## Consequences

- Successful adapter activation can no longer reach `Online` while DNS/egress
  are permanently synthetic false; a composed probe can provide those two
  independent signals.
- Expected-region and probe-policy substitution fails credential
  authentication before adapter mutation.
- Endpoint ownership, DNS/TLS deployment and independent fault domains become
  installer/operations requirements rather than GUI inputs.
- Protocol v5 retains the v4 region/probe binding and adds another intentional
  wire/AAD/stage-payload break because connect grace is authenticated for the
  privileged watchdog. Coordinated upgrade, rollback and journal retirement
  remain release gates.
- The worker is safe for the current one-second GUI polling model and does not
  publish old-generation results after failover/disconnect.
- Signed initial `Connecting` grace, its hard/healthy bypass rules and the
  independent privileged deadline are specified separately by ADR 0012.

## Verification boundary

The deterministic Windows suite covers strict endpoint and request validation,
exact LUID/region/timeout propagation, one-of-two success, all-soft failure,
hard-failure dominance, initial unready state, stop/mismatch rejection and
generation-safe re-arm. Session tests cover exact selection/LUID/region/policy
binding and cleanup when arm fails. Cross-process tests carry positive
DNS/egress evidence only through a fake probe.

The system implementation compiles, but this decision does not claim:

- that the service ran under LocalSystem;
- that controlled endpoints, public DNS or Schannel were contacted;
- that WinHTTP performed no additional resolver activity;
- packet flow, expected public IP, WFP classification or IPv4/IPv6/DNS leak
  freedom;
- behavior across BFE restart, endpoint address change, network change,
  sleep/resume or reboot.

Those remain mandatory live acceptance gates.

## Amendment 2026-08-18: connectivity-only probe policy

### Context

Decision 7 is satisfiable only by a deployment that operates its own HTTPS
endpoints emitting `X-Devour-Exit-Region`. A deployment without such
endpoints can never produce a healthy egress signal, so the health vector
of decision 9 never completes and the privileged connect watchdog of
ADR 0012 tears the tunnel down at the connect grace. A correct tunnel is
destroyed anyway and the client cannot serve its actual purpose.

The endpoints shipped as `scripts/provision-agent.ps1` defaults,
`www.gstatic.com/generate_204` and `cp.cloudflare.com/generate_204`,
return 204 and cannot emit that header. The shipped defaults therefore
only ever made sense under a connectivity-only reading of decision 7.

### Decision

10. A second policy exists: `TunnelNativeHttps204ConnectivityOnly`, wire
    code 1, with `TunnelNativeHttps204` keeping code 0 and remaining the
    default. It is carried by the same signed per-candidate `probe_policy`
    field through the same stage IPC and durable stage journal, and stays
    in credential-envelope AAD exactly as decision 1 specifies. Its
    manifest token is `tunnel-native+https204+connectivity-only`.
11. The wire decoder accepts only assigned policy codes, not any integer
    inside the encoded range. The field's width and position are unchanged,
    so this adds no wire, AAD or stage-payload break; an agent built before
    this amendment rejects code 1 as unassigned.
12. Under the connectivity-only policy, decision 7 loses exactly one
    clause: the `X-Devour-Exit-Region` header is neither required nor read,
    and its duplicate-header check does not run. Everything else in
    decision 7 stays unconditional, namely HTTP 204, the remote address
    being one the tunnel DNS lookup of decision 5 returned, the local
    source address belonging to the exact adapter LUID and `GetBestRoute2`
    selecting that same LUID. Decision 6 is untouched: direct/no-proxy,
    TLS 1.2, default Schannel validation plus revocation,
    redirects/auth/cookies/keep-alive disabled, per-endpoint deadline.
13. What the policy gives up is stated without qualification: it cannot
    detect an otherwise correctly bound tunnel that egresses through the
    wrong or substituted exit. No endpoint announces a region, so a correct
    exit and a wrong one are indistinguishable to the probe. Decision 7
    remains the stronger option.
14. Policy selection remains a server-side signed decision. The client maps
    the manifest token, rejects unknown codes and forwards only what the
    signed manifest carried; it cannot select the weaker policy on its own.
    A policy substituted in transit still fails credential authentication
    before any adapter mutation.
15. Decisions 2, 3, 4, 8 and 9 apply identically under either policy. Two
    independent endpoints, one-of-two success, hard-failure dominance,
    generation binding and the `Online` gate are unchanged.

### Consequences

- Operator-owned region-announcing endpoints remain an installer/operations
  requirement of decision 7 only. Under the connectivity-only policy that
  requirement narrows to two reachable, resolvable, TLS-valid 204 endpoints
  in independent fault domains.
- A deployment selecting the connectivity-only policy accepts an unverified
  exit. Exit correctness then rests on the signed manifest and the
  credential envelope alone, with no runtime confirmation of it.
- Interface, source, route and TLS binding failures are still hard and
  still dominate the aggregate, so the policy weakens the exit claim
  without weakening the tunnel-binding claim.

### Verification boundary

The verification boundary above still applies in full. Additionally, this
amendment does not claim:

- live packet flow, expected public IP, WFP classification or
  IPv4/IPv6/DNS leak freedom under the connectivity-only policy;
- that acceptance evidence obtained under decision 7 transfers to the
  connectivity-only policy, or the reverse.

Those remain mandatory live acceptance gates for this policy.
