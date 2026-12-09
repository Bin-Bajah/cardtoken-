"""ML-DSA-65 signing of token issuance records."""
import json

import oqs

ALG = "ML-DSA-65"


def canonical(record: dict) -> bytes:
    return json.dumps(record, sort_keys=True, separators=(",", ":")).encode()


def generate_keypair() -> tuple[bytes, bytes]:
    with oqs.Signature(ALG) as s:
        public = s.generate_keypair()
        return public, s.export_secret_key()


def sign(secret: bytes, record: dict) -> bytes:
    with oqs.Signature(ALG, secret) as s:
        return s.sign(canonical(record))


def verify(public: bytes, record: dict, signature: bytes) -> bool:
    with oqs.Signature(ALG) as s:
        return s.verify(canonical(record), signature, public)
