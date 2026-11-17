"""Independent RFC 9180 producer for public, deterministic test fixtures.

Run with Python 3.9+ and cryptography. All keys below are public test vectors;
the deterministic ephemeral key MUST NOT be used for real credentials.
This script prints fixtures and does not write files or import application code.
"""

import hashlib
import hmac
import json
import struct

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat


KEM_SUITE = b"KEM" + struct.pack(">H", 0x20)
HPKE_SUITE = b"HPKE" + struct.pack(">HHH", 0x20, 1, 1)


def extract(salt, value):
    return hmac.new(salt or bytes(32), value, hashlib.sha256).digest()


def expand(prk, info, length):
    result, block = b"", b""
    for counter in range(1, (length + 31) // 32 + 1):
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        result += block
    return result[:length]


def labeled_extract(suite, salt, label, value):
    return extract(salt, b"HPKE-v1" + suite + label + value)


def labeled_expand(suite, prk, label, info, length):
    return expand(prk, struct.pack(">H", length) + b"HPKE-v1" + suite + label + info, length)


def lp16(value):
    encoded = value.encode("ascii")
    return struct.pack(">H", len(encoded)) + encoded


def application_aad(protocol_version, key_id, validity):
    aad = b"Devour.CredentialEnvelope.AAD.v1" + struct.pack(">II", protocol_version, 1)
    aad += lp16("22222222-2222-4222-8222-222222222222")
    aad += lp16("33333333-3333-4333-8333-333333333333")
    aad += struct.pack(">QI", 42, 30)
    if protocol_version >= 6:
        aad += b"\x00" if validity is None else b"\x01" + struct.pack(">7Q", *validity[:7]) + lp16(validity[7]) + struct.pack(">Q", validity[8])
    aad += lp16("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
    aad += lp16("enx_01") + lp16("enx/rack-a") + lp16("wg_adaptive")
    aad += struct.pack(">IBB", 100, 0, 0) + lp16("de") + lp16(key_id)
    return aad


def seal(recipient, ephemeral, aad, plaintext):
    recipient_public = recipient.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    encapsulation = ephemeral.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    eae_prk = labeled_extract(KEM_SUITE, b"", b"eae_prk", ephemeral.exchange(recipient.public_key()))
    shared_secret = labeled_expand(KEM_SUITE, eae_prk, b"shared_secret", encapsulation + recipient_public, 32)
    psk_id_hash = labeled_extract(HPKE_SUITE, b"", b"psk_id_hash", b"")
    info_hash = labeled_extract(HPKE_SUITE, b"", b"info_hash", b"Devour credential envelope v1")
    schedule_context = b"\x00" + psk_id_hash + info_hash
    secret = labeled_extract(HPKE_SUITE, shared_secret, b"secret", b"")
    key = labeled_expand(HPKE_SUITE, secret, b"key", schedule_context, 16)
    nonce = labeled_expand(HPKE_SUITE, secret, b"base_nonce", schedule_context, 12)
    return encapsulation + AESGCM(key).encrypt(nonce, plaintext, aad)


def main():
    recipient = X25519PrivateKey.from_private_bytes(bytes(range(32)))
    ephemeral = X25519PrivateKey.from_private_bytes(bytes(range(32, 64)))
    public_key = recipient.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    key_id = "x25519-" + hashlib.sha256(public_key).hexdigest()[:56]
    plaintext = b"[Interface]\nPrivateKey = deterministic-fixture\n"
    validity = (1789552800, 1789556400, 1789552860, 1789639200, 1789642800, 1789646400, 7, "a" * 64, 100000)
    # This old published fixture independently checks the producer's HPKE and
    # application framing before deriving the new protocol-v6 vectors.
    legacy = seal(recipient, ephemeral, application_aad(5, key_id, None), plaintext)
    assert legacy.hex() == (
        "358072d6365880d1aeea329adf9121383851ed21a28e3b75e965d0d2cd166254"
        "408bb6cddcba3e1f807247d01d06781450099b4688a35860119b9de7e6219bc0"
        "011ed2fbe8e3ac7cecffb7a10c3c8db5381c558ce27e238b6827088e4ef065"
    )
    result = {"recipient_public_key": public_key.hex(), "key_id": key_id}
    for name, value in (("schema1", None), ("schema2", validity)):
        aad = application_aad(6, key_id, value)
        result[name] = {"validity": value, "aad": aad.hex(), "envelope": seal(recipient, ephemeral, aad, plaintext).hex()}
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
