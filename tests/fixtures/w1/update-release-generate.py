#!/usr/bin/env python3
"""Fixture-only update release v2 vector generator/verifier.
Uses a deterministic W1 Ed25519 seed and canonical JSON separators matching nlohmann dump().
Production update keys are intentionally absent from this repository.
"""
import base64, hashlib, json, pathlib, sys
try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization
except Exception as exc:
    raise SystemExit(f"cryptography package required for fixture regeneration: {exc}")

ROOT = pathlib.Path(__file__).resolve().parent
seed = bytes(range(1, 33))
key = Ed25519PrivateKey.from_private_bytes(seed)
public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
path = ROOT / "update-release-golden.json"
doc = json.loads(path.read_text(encoding="utf-8"))
signature = doc.pop("signature", None)
canonical = json.dumps(doc, separators=(",", ":"), ensure_ascii=False, sort_keys=True)
sig = key.sign(canonical.encode("utf-8"))
doc["signature"] = {"alg":"ed25519","canonicalization":"devour-json-v1","key_id":"fixture.update","value":base64.b64encode(sig).decode("ascii")}
meta = {
    "public_key_hex": public.hex(),
    "canonical_unsigned_json": canonical,
    "canonical_unsigned_sha256": hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
    "fixture_only": True,
}
if sys.argv[1:] == ["--check"]:
    if json.loads((ROOT / "update-release-golden-meta.json").read_text(encoding="utf-8")) != meta or json.loads(path.read_text(encoding="utf-8")) != doc:
        raise SystemExit("update release cross-language vector mismatch")
    print("update release cross-language vector PASS")
elif not sys.argv[1:]:
    (ROOT / "update-release-golden-meta.json").write_text(json.dumps(meta, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    path.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print("synthetic update release vectors regenerated")
else:
    raise SystemExit("expected --check or no arguments")
