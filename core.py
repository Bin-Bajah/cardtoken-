"""Tokenization service logic for all six schemes."""
import json
import os
import sqlite3
import threading
import time
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import audit
import luhn
import schemes
import signing
import transport

KEY_VERSION = 1


def _load_keys(path: Path) -> dict:
    """Create the service keys on first start, then reuse them."""
    if path.exists():
        return json.loads(path.read_text())
    dsa_public, dsa_secret = signing.generate_keypair()
    saved = {
        "hybrid": transport.ServiceKeys().export(),
        "dsa_public": dsa_public.hex(), "dsa_secret": dsa_secret.hex(),
        "b4_key": os.urandom(32).hex(), "b5_key": os.urandom(32).hex(),
        "rsa": {s: rsa.generate_private_key(65537, bits).private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()).decode()
            for s, bits in schemes.RSA_BITS.items()},
    }
    path.write_text(json.dumps(saved))
    path.chmod(0o600)
    return saved


class Service:
    def __init__(self, data_dir, get_key, policy: str = "luhn_invalid"):
        """get_key() returns the P tokenization key rebuilt from the key nodes."""
        folder = Path(data_dir)
        folder.mkdir(parents=True, exist_ok=True)
        saved = _load_keys(folder / "service_keys.json")
        self.hybrid = transport.ServiceKeys(saved["hybrid"])
        self.dsa_public = bytes.fromhex(saved["dsa_public"])
        self.dsa_secret = bytes.fromhex(saved["dsa_secret"])
        self.b4_key = bytes.fromhex(saved["b4_key"])
        self.b5_key = bytes.fromhex(saved["b5_key"])
        self.rsa = {s: serialization.load_pem_private_key(p.encode(), None)
                    for s, p in saved["rsa"].items()}
        self.get_key, self.policy = get_key, policy
        self.guard = transport.ReplayGuard()
        self.log = audit.AuditLog(folder / "audit.jsonl")
        self.db = sqlite3.connect(folder / "vault.db", check_same_thread=False)
        self.db.execute("CREATE TABLE IF NOT EXISTS vault (scheme TEXT, "
                        "token TEXT, merchant_id TEXT, blob BLOB, "
                        "PRIMARY KEY (scheme, token))")
        self.lock = threading.Lock()

    def public_keys(self) -> dict:
        out = {"mlkem": self.hybrid.mlkem_public.hex(),
               "x25519": self.hybrid.x25519_public.hex(),
               "mldsa": self.dsa_public.hex(), "rsa": {}}
        for s, key in self.rsa.items():
            out["rsa"][s] = key.public_key().public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo).decode()
        return out

    def _store(self, scheme: str, merchant_id: str, blob: bytes) -> str:
        while True:
            token = schemes.random_token()
            try:
                with self.lock, self.db:
                    self.db.execute("INSERT INTO vault VALUES (?,?,?,?)",
                                    (scheme, token, merchant_id, blob))
                return token
            except sqlite3.IntegrityError:
                continue

    def tokenize(self, scheme: str, merchant_id: str, request: dict) -> dict:
        if scheme == "P":
            fields = {k: bytes.fromhex(request[k])
                      for k in ("kem_ct", "x25519", "nonce", "ciphertext")}
            fields.update(merchant_id=merchant_id,
                          timestamp=int(request["timestamp"]),
                          request_id=str(request["request_id"]))
            payload = transport.open_request(self.hybrid, fields, self.guard)
        else:
            ciphertext = bytes.fromhex(request["ciphertext"])
            payload = schemes.rsa_decrypt(scheme, self.rsa[scheme], ciphertext)
        pan, _expiry = payload.decode().split("|")
        if len(pan) != 16 or not luhn.is_valid(pan):
            raise ValueError("invalid card number")
        out = {"display": pan[-4:]}

        if scheme in ("B1", "B2", "B3"):
            # ASSUMPTION to confirm: the vault keeps the RSA ciphertext.
            out["token"] = self._store(scheme, merchant_id, ciphertext)
        elif scheme == "B4":
            out["token"] = schemes.b4_token(self.b4_key, pan)
        elif scheme == "B5":
            nonce = os.urandom(12)
            blob = nonce + AESGCM(self.b5_key).encrypt(nonce, pan.encode(), None)
            out["token"] = self._store(scheme, merchant_id, blob)
        else:
            key = self.get_key()
            token = schemes.dw_tokenize(key, pan, merchant_id, KEY_VERSION,
                                        self.policy)
            del key  # Python cannot guarantee the memory is wiped
            record = {"token": token, "merchant_id": merchant_id,
                      "key_version": KEY_VERSION, "timestamp": int(time.time())}
            signature = signing.sign(self.dsa_secret, record).hex()
            self.log.append({**record, "event": "issue", "signature": signature})
            out.update(token=token, record=record, signature=signature)
        return out

    def detokenize(self, caller: str, scheme: str, merchant_id: str,
                   token: str) -> str:
        self.log.append({"event": "detokenize", "caller": caller,
                         "scheme": scheme, "merchant_id": merchant_id,
                         "token": token, "timestamp": int(time.time())})
        if scheme == "B4":
            return schemes.b4_token(self.b4_key, token, reverse=True)
        if scheme == "P":
            return schemes.dw_detokenize(self.get_key(), token, merchant_id,
                                         KEY_VERSION)
        with self.lock:
            row = self.db.execute(
                "SELECT blob FROM vault WHERE scheme=? AND token=? AND "
                "merchant_id=?", (scheme, token, merchant_id)).fetchone()
        if row is None:
            raise KeyError("unknown token")
        blob = row[0]
        if scheme == "B5":
            return AESGCM(self.b5_key).decrypt(blob[:12], blob[12:], None).decode()
        payload = schemes.rsa_decrypt(scheme, self.rsa[scheme], blob)
        return payload.decode().split("|")[0]
