# Devour local-agent CBOR protocol v1

Status: superseded first by v2 and now by
`contracts/local-agent-cbor-v5.md`; retained to make the
breaking protocol transition auditable.

Protocol v1 implemented capability discovery, public encryption-identity
discovery and encrypted profile staging. Its successful capabilities payload
was:

```text
[available, protocol_version, maximum_request_bytes, [protocol_codes...]]
```

It did not define connect, disconnect or status commands, a session-capability
bit, a durable session-operation result payload or a server receipt after
response acknowledgement. Because v2 changes the fixed capabilities array and
adds required acknowledgement semantics, v1 and v2 are intentionally not
wire-compatible. The pinned GUI/service pair must use the same protocol
version; silent downgrade is forbidden.

The historical v1-to-v2 transition left the stage payload unchanged. Later
versions did not: new implementations must use the complete normative v5
contract and must not reinterpret an older stage payload or envelope context.
