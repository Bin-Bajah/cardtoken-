"""One key node: holds one encrypted share."""
import hmac
import os
import uuid
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import FastAPI, Header, HTTPException

import transport
from keyclient import from_json, to_json

TOKEN = os.environ["NODE_TOKEN"]
STORE = Path(os.environ.get("DATA_DIR", "data")) / "share.bin"
STORAGE = AESGCM(bytes.fromhex(os.environ["NODE_STORAGE_KEY"]))

app = FastAPI()
keys = transport.ServiceKeys()
guard = transport.ReplayGuard()
offline = False  # dashboard switch that simulates stopping this node


def up() -> None:
    if offline:
        raise HTTPException(503, "node offline")


def auth(token: str) -> None:
    if not hmac.compare_digest(token.encode(), TOKEN.encode()):
        raise HTTPException(401, "not authorised")


@app.get("/status")
def status(x_node_token: str = Header("")):
    auth(x_node_token)
    up()
    return {"has_share": STORE.exists()}


@app.get("/public-keys")
def public_keys(x_node_token: str = Header("")):
    auth(x_node_token)
    up()
    return {"mlkem": keys.mlkem_public.hex(), "x25519": keys.x25519_public.hex()}


@app.post("/share")
def store(body: dict, x_node_token: str = Header("")):
    auth(x_node_token)
    up()
    if STORE.exists():
        raise HTTPException(409, "share already stored")
    try:
        share = transport.open_request(keys, from_json(body), guard)
    except (InvalidTag, ValueError, KeyError):
        raise HTTPException(400, "rejected")
    STORE.parent.mkdir(parents=True, exist_ok=True)
    nonce = os.urandom(12)
    STORE.write_bytes(nonce + STORAGE.encrypt(nonce, share, None))
    return {"stored": True}


@app.post("/release")
def release(body: dict, x_node_token: str = Header("")):
    auth(x_node_token)
    up()
    if not STORE.exists():
        raise HTTPException(404, "no share")
    blob = STORE.read_bytes()
    share = STORAGE.decrypt(blob[:12], blob[12:], None)
    return to_json(transport.seal(
        bytes.fromhex(body["mlkem"]), bytes.fromhex(body["x25519"]), share,
        "node", str(uuid.uuid4())))


@app.post("/admin/offline")
def set_offline(body: dict, x_node_token: str = Header("")):
    global offline
    auth(x_node_token)
    offline = bool(body["offline"])
    return {"offline": offline}


@app.get("/admin/state")
def state(x_node_token: str = Header("")):
    auth(x_node_token)
    return {"offline": offline, "has_share": STORE.exists()}
