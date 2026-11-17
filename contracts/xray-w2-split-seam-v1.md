# Xray W2 split seam v1 — offline variant, capability OFF

The opt-in C++ targets and separate Xray overlay implement the bounded transport
seam. They do not enable split in the production agent or claim native proof.
Pipe protocol 6, the frozen wire shapes, persistent WFP roles/provider/tag values
and the accepted 0.3.47 engine pins remain unchanged. No new listener, system
proxy, physical bypass route or stock `freedom` outbound is introduced.

`XraySplitFlowController::classifyCommon` calls the existing `RulesetEvaluator`.
The verified C2 cache is the host authority, including STOP and strict 24-hour
LKG. Go accepts typed decisions from this host; it never imports ruleset content
or independently matches domains/CIDRs/learned shards. The future authenticated
bridge must bind owner/SID, private profile, held engine instance, boot, bundle
hash, generation, source and destination tuple, underlay LUID, DNS receipt and
dual clock bounds. A name alone never authorizes a physical connector.

The C++ DNS broker accepts only a validated private-profile tunnel exchange,
checks exact question/resolver/profile/interface and bounds CNAME/answer sets.
Minimum TTL (including aliases) is capped by authorization and 300 seconds;
TTL zero does not create a reusable grant. All live aliases and names sharing
an address participate in the same common evaluator; protection wins. Capacity
exhaustion fails closed instead of evicting a protection. Association loss or
epoch replacement closes old direct flows. Public/private/mapped/family address
validation reuses the common ruleset contract rather than resolving a name.

The fake native contract opens one owned dynamic session, binds an unconnected
socket, reads the exact source tuple/interface/instance back, installs the exact
grant, reads the inventory back, then connects and rechecks it. Cleanup intent
is retained before refusal. No new persistent role/provider/tag is represented.
On generation change, STOP, expired LKG/DNS/heartbeat, profile/interface loss or
death: stop issuance, revoke grants, close sockets, drain, verify empty inventory,
close the session, then replace the evaluator/DNS epoch. Failure retains debt and
Closed. A healthy tunnel is required even in Normal. Strict loss closes all paths.
Manual bypass is exclusive; legacy bypass absence must be positively proved.

The actual patched Xray TUN handler dispatches VPN flows to the forced
`devour-reality` tag and disables sniffing while split is active. Port 53 goes
only to the tunnel DNS backend. TCP 9339 and port 853 (TCP/UDP) cannot become direct even
if a fake host issues a wrong decision. Direct forwarding uses only the owned
connector and checks authorization before/after each incoming batch and before
each outgoing batch. UDP active associations use both endpoints and reject
cross-tuple replies; stale Close cannot delete a reused tuple. Both directions
are drained/closed on lease end. Callback implementations must honor deadlines
and close must unblock pending I/O; native acceptance must prove these properties.

`NewNative` refuses unconditionally; the C++ native execution scope refuses
activation. The Go fixture constructor is compiled only with the additional
`devour_w2_fixture` test tag. The W2 executable is built without it and is not
executed or packaged. Future production integration requires explicit controller
authorization and all native gates below, plus authenticated cache/clock custody.

Native acceptance must prove on a separately authorized clean Windows machine:

1. TCP/UDP IPv4+IPv6 numeric direct uses the held physical source/interface and
   exact tuple only. VPN/protected IP/name, shared IP/CNAME and TCP 9339 use the
   selected tunnel. UDP 9339/TCP 9340 keep their independent decision semantics.
2. All name resolution uses the private-profile tunnel resolver. A/AAAA/CNAME,
   TTL zero/expiry, rebinding, association loss, encrypted-DNS policy, Happy
   Eyeballs and IPv6 support fail closed. No system resolver or physical DNS fallback.
3. True `FWPM_SESSION_FLAG_DYNAMIC` composition under the existing firewall
   owner works with the persistent guard and other providers. Port/DNS/protected
   blocks win without broad hard permits. No unknown persistent state is written.
4. Established bidirectional I/O stops after STOP/LKG/TTL/heartbeat expiry,
   mid-flow generation, engine/agent death/hang, BFE loss, underlay change,
   missed sleep/resume notification and long suspend. Job kill-on-close and
   held-instance identity prevent PID reuse/descendant escape.
5. Revoke-before-close/drain is observed at each native fault boundary; failed
   cleanup stays Closed with recoverable exact owned debt. No physical retry.
6. Strict, explicit pause/release, manual mode exclusion, uninstall and emergency
   cleanup preserve the accepted protection semantics. Upgrade/downgrade after
   clean stop and crash to 0.3.45/0.3.46/0.3.47 leaves only readable legacy state.
7. TCP/UDP correctness, PMTU/fragmentation/QUIC, throughput/backpressure and
   cancellation are tested on the real carrier, with no loop or unprotected listener.
8. Build/tag/source/binary pins, privileged adoption/signing and package privacy
   are independently reviewed before any enabled or packaged variant is released.

Open engineering gates: production authenticated host bridge and native owned
connector; private resolver profile and DNS packet exchange; native WFP arbitration
and job/supervisor proof; cache/clock custody; C3-to-runtime composition; release
pin/signature propagation; the native acceptance above. Hy2/WG/AWG, API and UI
remain outside this bounded phase.
