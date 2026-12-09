import json
import time
import uuid

import pytest
from cryptography.exceptions import InvalidTag

import audit
import signing
import transport


@pytest.fixture(scope="module")
def keys():
    return transport.ServiceKeys()


def make(keys, **kw):
    return transport.seal(keys.mlkem_public, keys.x25519_public, b"payload",
                          "M1", str(uuid.uuid4()), **kw)


def test_round_trip_then_replay_rejected(keys):
    guard, req = transport.ReplayGuard(), make(keys)
    assert transport.open_request(keys, req, guard) == b"payload"
    with pytest.raises(ValueError):
        transport.open_request(keys, req, guard)


def test_old_request_rejected(keys):
    req = make(keys, timestamp=int(time.time()) - 61)
    with pytest.raises(ValueError):
        transport.open_request(keys, req, transport.ReplayGuard())


@pytest.mark.parametrize("field", ["ciphertext", "nonce", "kem_ct", "x25519"])
def test_tampering_rejected(keys, field):
    req = make(keys)
    req[field] = bytes([req[field][0] ^ 1]) + req[field][1:]
    with pytest.raises((InvalidTag, ValueError)):
        transport.open_request(keys, req, transport.ReplayGuard())


def test_changed_merchant_rejected(keys):
    req = make(keys)
    req["merchant_id"] = "M2"
    with pytest.raises(InvalidTag):
        transport.open_request(keys, req, transport.ReplayGuard())


def test_signature():
    public, secret = signing.generate_keypair()
    record = {"token": "1", "merchant_id": "M1", "key_version": 1, "timestamp": 0}
    sig = signing.sign(secret, record)
    assert signing.verify(public, record, sig)
    assert not signing.verify(public, {**record, "token": "2"}, sig)


def test_audit_chain_detects_change(tmp_path):
    log = audit.AuditLog(tmp_path / "audit.jsonl")
    for i in range(3):
        log.append({"n": i})
    assert log.verify() is None
    lines = log.path.read_text().splitlines()
    entry = json.loads(lines[1])
    entry["record"]["n"] = 99
    lines[1] = json.dumps(entry)
    log.path.write_text("\n".join(lines) + "\n")
    assert log.verify() == 1
