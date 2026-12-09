"""Hybrid ML-KEM-768 + X25519 transport with AES-256-GCM."""
import os
import threading
import time

import oqs
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey, X25519PublicKey)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

KEM = "ML-KEM-768"
INFO = b"cardtoken-v1"
MAX_AGE = 60


def derive_key(ss_mlkem: bytes, ss_x25519: bytes) -> bytes:
    hkdf = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=INFO)
    return hkdf.derive(ss_mlkem + ss_x25519)


def _aad(merchant_id: str, timestamp: int, request_id: str) -> bytes:
    if "|" in merchant_id or "|" in request_id:
        raise ValueError("'|' is not allowed in identifiers")
    return f"{merchant_id}|{timestamp}|{request_id}".encode()


class ServiceKeys:
    def __init__(self, saved: dict | None = None):
        if saved:
            self.mlkem_public = bytes.fromhex(saved["mlkem_public"])
            self._mlkem_secret = bytes.fromhex(saved["mlkem_secret"])
            self._x25519 = X25519PrivateKey.from_private_bytes(
                bytes.fromhex(saved["x25519_secret"]))
        else:
            with oqs.KeyEncapsulation(KEM) as kem:
                self.mlkem_public = kem.generate_keypair()
                self._mlkem_secret = kem.export_secret_key()
            self._x25519 = X25519PrivateKey.generate()
        self.x25519_public = self._x25519.public_key().public_bytes_raw()

    def export(self) -> dict:
        return {"mlkem_public": self.mlkem_public.hex(),
                "mlkem_secret": self._mlkem_secret.hex(),
                "x25519_secret": self._x25519.private_bytes_raw().hex()}

    def session_key(self, kem_ct: bytes, merchant_x25519: bytes) -> bytes:
        with oqs.KeyEncapsulation(KEM, self._mlkem_secret) as kem:
            ss_mlkem = kem.decap_secret(kem_ct)
        peer = X25519PublicKey.from_public_bytes(merchant_x25519)
        return derive_key(ss_mlkem, self._x25519.exchange(peer))


def seal(mlkem_public: bytes, x25519_public: bytes, payload: bytes,
         merchant_id: str, request_id: str, timestamp: int | None = None) -> dict:
    timestamp = int(time.time()) if timestamp is None else timestamp
    with oqs.KeyEncapsulation(KEM) as kem:
        kem_ct, ss_mlkem = kem.encap_secret(mlkem_public)
    eph = X25519PrivateKey.generate()
    ss_x = eph.exchange(X25519PublicKey.from_public_bytes(x25519_public))
    nonce = os.urandom(12)
    ct = AESGCM(derive_key(ss_mlkem, ss_x)).encrypt(
        nonce, payload, _aad(merchant_id, timestamp, request_id))
    return {"kem_ct": kem_ct, "x25519": eph.public_key().public_bytes_raw(),
            "nonce": nonce, "ciphertext": ct, "merchant_id": merchant_id,
            "timestamp": timestamp, "request_id": request_id}


class ReplayGuard:
    def __init__(self):
        self.seen: set[str] = set()
        self.lock = threading.Lock()

    def check(self, request: dict, now: float | None = None) -> None:
        now = time.time() if now is None else now
        if now - request["timestamp"] > MAX_AGE:
            raise ValueError("request is too old")
        if request["request_id"] in self.seen:
            raise ValueError("replayed request")


def open_request(keys: ServiceKeys, request: dict, guard: ReplayGuard) -> bytes:
    guard.check(request)
    key = keys.session_key(request["kem_ct"], request["x25519"])
    payload = AESGCM(key).decrypt(
        request["nonce"], request["ciphertext"],
        _aad(request["merchant_id"], request["timestamp"], request["request_id"]))
    # Record the ID only after authentication succeeds.
    with guard.lock:
        guard.check(request)
        guard.seen.add(request["request_id"])
    return payload
