# Ruleset split extension v1 — offline phase 1

This contract is implemented by separate W2 test targets only. No production
pipe dispatcher, native cache backend, engine, DNS, route or WFP integration
exists in this phase. All feature/capability defaults are OFF. The pipe version
remains **6**. Frozen base capabilities, commands 0–31, command 13 and their
request/response payloads remain byte-identical.

The proposed reserved extension commands are 32 capabilities, 33 prepare,
34 chunk, 35 apply, 36 revoke, 37 status. They use the existing v6 outer frame
and request context, with their own exact tagged arrays. Old decoders reject
these commands. A disabled client sends no extension requests. A fixture client
may query a legacy peer once and fails closed when negotiation is unavailable.
Every RPC uses a fresh UUID; a logical mutation retains its bounded idempotency
key. Read-only queries have an empty idempotency key. Existing authenticated
pipe custody and response acknowledgement/receipt are prerequisites for a future
transport adapter; this phase does not add a listener or relax authentication.

`routing_capabilities_v1` is separate from the frozen base capability array.
Version/semantics must be 1, and the complete daily-learned/learned-IP/ports
contract is required. Each engine must positively prove IPv4+IPv6, tunnel DNS
association, authoritative DNS coverage, TCP port steering, dynamic direct
grants and owned healthy VPN protection. Unknown/missing/false fields refuse.
WireGuard/AWG/Hy2/Xray readiness remains OFF in production. Manual bypass is
mutually exclusive; all modes require healthy VPN, including Strict.

Prepare is bound to the authenticated owner scope, profile/device/candidate,
manifest version, tunnel generation, agent boot ID and expected applied epoch.
Every chunk repeats that owner/profile/boot/applied-epoch binding. Prepare contains
the declared full-payload SHA-256/content digest/byte count; it
contains no filesystem path or executable input. Only one preparation exists.
The server issues a cryptographically random opaque operation ID. Chunks are sequential, at most
64 KiB; identical retries are accepted, conflicting/overlapping/gapped chunks
are refused. Full payload is at most 40 MiB, and preparation has at most 30 s
of biased elapsed time including sleep. CBOR frames are separately bounded by
size, depth, node count, types and exact array lengths. The existing maximum
request size is not increased.

Preparation/download never activates a bundle. Apply rechecks the exact full
payload hash, all signed MASTER/LEARNED/ONLINE documents and blobs, independent
floors/source fences/STOP, expiry and authorization through the **agent-owned**
`RulesetCacheStore`. Only its complete durable bundle/ledger/receipt result may
reach the apply-effects seam. Fake effects verify that ordering. A successful
ACK names the verified content digest and new applied epoch. Same logical apply
retry returns the previous ACK without executing effects twice.

Revoke is bound to the same authenticated owner/profile/boot. It may use an
older expected epoch to reconcile an apply whose ACK was lost; a future epoch
is refused. Revoke is idempotent. Missing or inconsistent apply ACK triggers
owned revoke; missing cleanup ACK is RecoveryRequired, never an assertion that
full tunnel was proved. Failed/partial effects retain cleanup debt and disable
capability. STOP, authorization/time/health loss and connection loss revoke the
fake applied selection. No receipt, stage or new persistent WFP role is handed
to a legacy agent.

Native enforcement, real Windows secure-storage custody, transport/API wiring,
DNS coverage, performance and live packet-path acceptance are separate gates.
The FakeAgent tests establish contract/control behavior only. Phase 1 ends
after C3; C7/C8 require controller confirmation.
