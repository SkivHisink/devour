# Profile manifest signing contract — schemas 1 and 2

## Algorithm

- Signature: pure Ed25519.
- Public key: 32 raw bytes, provisioned with the application.
- Signature representation: canonical padded base64 of exactly 64 bytes.
- Signature metadata:
  - `alg`: `ed25519`;
  - `canonicalization`: `devour-json-v1` for schema 1 and
    `devour-json-v2` for schema 2;
  - `key_id`: selects a key from the application trust ring;
  - `value`: encoded signature bytes.

## Canonical unsigned payload

1. Read `schema`, then reject the input unless it matches that schema's exact
   JSON shape with unique object keys.
2. Remove the complete top-level `signature` object.
3. Sort object member names lexicographically at every nesting level.
4. Serialize compact UTF-8 JSON with no optional whitespace.
5. Sign the complete serialized byte sequence with pure Ed25519.

Schemas 1 and 2 contain no floating-point values. Only candidate descriptions
may contain non-ASCII text. Emit this text directly as UTF-8, including code
points outside the BMP, without Unicode normalization. Apply JSON escapes to
quotes and backslashes as usual. The serialization algorithm keeps the same
bytes for existing ASCII manifests and the canonicalization identifiers remain
schema-specific.

Equivalent Python serialization for a schema-valid object is:

```python
canonical = json.dumps(
    unsigned_manifest,
    ensure_ascii=False,
    allow_nan=False,
    sort_keys=True,
    separators=(",", ":"),
).encode("utf-8")
```

Duplicate object keys must be rejected while parsing; accepting “first wins” or
“last wins” is not compatible with this contract.

Pairing receipts hash the full canonical UTF-8 manifest, including its
signature. The signed locations resource uses the same JSON serialization with
its existing `robbot-json-v1` signature identifier. Its ETag hashes the full
canonical UTF-8 locations document, including its signature.

## Version and epoch acceptance

The client persists
`(profile_id, highest_version, highest_epoch, sha256(canonical_payload))`
through one atomic compare-and-advance operation. For schema 1,
`highest_epoch` is zero:

- a greater version advances state;
- the same version, epoch, and digest is idempotent;
- a lower version is rollback;
- the same version with another epoch or digest is conflict/equivocation;
- for a greater version, an epoch lower than the stored epoch is rollback;
- after a non-zero epoch is stored, a schema-1 candidate (epoch zero) is
  rollback even if its manifest version is greater.

The store is keyed by `profile_id`. A change of the locally enrolled
`device_id` does not implicitly reset this history; an authorized reset needs a
separate explicit lifecycle operation.

Legacy `RBMV0001` records remain readable and represent epoch zero. A successful
schema-1-to-schema-2 advance writes `RBMV0002`, which adds the little-endian
64-bit epoch without changing the legacy record layout. Schema-2 production
activation remains gated on deadline enforcement and the other conditions in
`docs/ADR/0021-profile-manifest-schema-2-validity.md`.
