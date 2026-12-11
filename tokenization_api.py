"""Tokenization service API."""
import hmac
import os
import time
from contextlib import asynccontextmanager

import httpx
from cryptography.exceptions import InvalidTag
from fastapi import FastAPI, Header, HTTPException

import core
import schemes
from keyclient import KeyClient, KeyNodesUnavailable
from ratelimit import RateLimiter

nodes = KeyClient(os.environ["NODE_URLS"].split(","), os.environ["NODE_TOKEN"])
service = core.Service(os.environ.get("DATA_DIR", "data"), nodes.rebuild,
                       os.environ.get("LUHN_POLICY", "luhn_invalid"))
MERCHANT_KEYS = {f"M{i}": os.environ[f"M{i}_KEY"] for i in range(1, 6)}
PROCESSOR_KEY = os.environ["PROCESSOR_KEY"]
# Requests per minute per authenticated caller; 0 means no limit.
# Both are on by default; docker-compose.bench.yml switches them off for Test 2.
limiter = RateLimiter({
    "tokenize": int(os.environ.get("TOKENIZE_LIMIT", "100")),
    "detokenize": int(os.environ.get("DETOKENIZE_LIMIT", "100"))})


def rate_limit(endpoint: str, caller: str) -> None:
    if not limiter.allow(endpoint, caller):
        raise HTTPException(429, "rate limit exceeded")


def same(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode(), b.encode())


@asynccontextmanager
async def lifespan(_app):
    for _ in range(60):
        try:
            nodes.provision()
            break
        except httpx.HTTPError:
            time.sleep(1)
    else:
        raise RuntimeError("key nodes did not start")
    yield


app = FastAPI(lifespan=lifespan)


@app.get("/public-keys")
def public_keys():
    return service.public_keys()


@app.post("/tokenize")
def tokenize(body: dict, x_merchant_key: str = Header("")):
    scheme, merchant = body.get("scheme"), body.get("merchant_id")
    if scheme not in schemes.SCHEMES or merchant not in MERCHANT_KEYS:
        raise HTTPException(400, "unknown scheme or merchant")
    if not same(x_merchant_key, MERCHANT_KEYS[merchant]):
        raise HTTPException(401, "not authorised")
    rate_limit("tokenize", merchant)
    try:
        return service.tokenize(scheme, merchant, body)
    except KeyNodesUnavailable as e:
        raise HTTPException(503, str(e))
    except (InvalidTag, ValueError, KeyError, TypeError):
        raise HTTPException(400, "request rejected")


@app.post("/detokenize")
def detokenize(body: dict, x_processor_key: str = Header("")):
    if not same(x_processor_key, PROCESSOR_KEY):
        raise HTTPException(401, "not authorised")
    rate_limit("detokenize", "processor")
    try:
        if body["scheme"] not in schemes.SCHEMES:
            raise ValueError
        return {"pan": service.detokenize("processor", body["scheme"],
                                          body["merchant_id"], body["token"])}
    except KeyNodesUnavailable as e:
        raise HTTPException(503, str(e))
    except (InvalidTag, ValueError, KeyError, TypeError):
        raise HTTPException(400, "request rejected")
