"""Send shares to the key nodes and rebuild the key from any two."""
import os
import uuid

import httpx

import shamir
import transport


class KeyNodesUnavailable(Exception):
    pass


class KeyClient:
    def __init__(self, urls: list[str], node_token: str):
        self.urls = urls
        self.http = httpx.Client(
            headers={"x-node-token": node_token}, timeout=2.0)
        self.public: dict[str, dict] = {}

    def _public(self, url: str, refresh: bool = False) -> dict:
        if refresh or url not in self.public:
            r = self.http.get(url + "/public-keys").raise_for_status().json()
            self.public[url] = {k: bytes.fromhex(v) for k, v in r.items()}
        return self.public[url]

    def has_share(self, url: str) -> bool:
        return self.http.get(url + "/status").raise_for_status().json()["has_share"]

    def provision(self) -> None:
        """First start only: create the key, split it, send one share per node."""
        held = [self.has_share(u) for u in self.urls]
        if all(held):
            return
        if any(held):
            raise RuntimeError("only some nodes hold a share; reset the volumes")
        for url, (x, y) in zip(self.urls, shamir.split(os.urandom(32))):
            keys = self._public(url, refresh=True)
            sealed = transport.seal(keys["mlkem"], keys["x25519"],
                                    f"{x}:{y}".encode(), "service",
                                    str(uuid.uuid4()))
            self.http.post(url + "/share", json=to_json(sealed)).raise_for_status()

    def rebuild(self) -> bytes:
        reply_keys = transport.ServiceKeys()
        guard = transport.ReplayGuard()
        body = {"mlkem": reply_keys.mlkem_public.hex(),
                "x25519": reply_keys.x25519_public.hex()}
        shares = []
        for url in self.urls:
            try:
                r = self.http.post(url + "/release", json=body).raise_for_status()
                text = transport.open_request(
                    reply_keys, from_json(r.json()), guard).decode()
                x, y = text.split(":")
                shares.append((int(x), int(y)))
            except (httpx.HTTPError, ValueError):
                continue
            if len(shares) == 2:
                return shamir.rebuild(shares)
        raise KeyNodesUnavailable("fewer than 2 key nodes are available")


BINARY = ("kem_ct", "x25519", "nonce", "ciphertext")


def to_json(sealed: dict) -> dict:
    return {k: v.hex() if k in BINARY else v for k, v in sealed.items()}


def from_json(data: dict) -> dict:
    return {k: bytes.fromhex(v) if k in BINARY else v for k, v in data.items()}
