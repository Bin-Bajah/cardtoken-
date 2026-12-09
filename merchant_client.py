"""Merchant module: encrypt a card, get a token, store token and display only."""
import os
import sqlite3
import uuid

import httpx
from cryptography.hazmat.primitives import serialization

import schemes
import signing
import transport
from keyclient import to_json


class Merchant:
    def __init__(self, merchant_id: str, url: str, db_path: str = ":memory:"):
        self.id = merchant_id
        self.http = httpx.Client(base_url=url, timeout=30.0, headers={
            "x-merchant-key": os.environ[f"{merchant_id}_KEY"]})
        self.keys = self.http.get("/public-keys").raise_for_status().json()
        self.rsa = {s: serialization.load_pem_public_key(p.encode())
                    for s, p in self.keys["rsa"].items()}
        self.db = sqlite3.connect(db_path)
        self.db.execute("CREATE TABLE IF NOT EXISTS tokens "
                        "(scheme TEXT, token TEXT, display TEXT)")

    def build_request(self, scheme: str, pan: str, expiry: str) -> dict:
        payload = f"{pan}|{expiry}".encode()
        if scheme == "P":
            body = to_json(transport.seal(
                bytes.fromhex(self.keys["mlkem"]),
                bytes.fromhex(self.keys["x25519"]),
                payload, self.id, str(uuid.uuid4())))
        else:
            body = {"ciphertext": schemes.rsa_encrypt(
                scheme, self.rsa[scheme], payload).hex(), "merchant_id": self.id}
        return {**body, "scheme": scheme}

    def tokenize(self, scheme: str, pan: str, expiry: str) -> dict:
        body = self.build_request(scheme, pan, expiry)
        out = self.http.post("/tokenize", json=body).raise_for_status().json()
        if scheme == "P":
            record = out["record"]
            if not (signing.verify(bytes.fromhex(self.keys["mldsa"]), record,
                                   bytes.fromhex(out["signature"]))
                    and record["token"] == out["token"]
                    and record["merchant_id"] == self.id):
                raise ValueError("signature check failed; token not stored")
        with self.db:
            self.db.execute("INSERT INTO tokens VALUES (?,?,?)",
                            (scheme, out["token"], out["display"]))
        return out
