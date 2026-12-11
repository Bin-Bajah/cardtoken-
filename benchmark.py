"""Test 2: performance benchmarking.

python benchmark.py              all measurements except availability
python benchmark.py --available LABEL   availability check (stop nodes first)
python benchmark.py --quick      small trial run; NOT for reporting
"""
import argparse
import csv
import json
import os
import platform
import random
import statistics
import subprocess
import time
import uuid
from importlib.metadata import version
from pathlib import Path

import httpx
import oqs
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import cardgen
import ff1
import schemes
import shamir
import signing
import transport
from merchant_client import Merchant

URL = os.environ.get("SERVICE_URL", "http://tokenization:8000")
OUT = Path("results/perf")


def save(name, rows):
    with open(OUT / f"{name}.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    print(f"  saved {OUT}/{name}.csv", flush=True)


def percentile(values, p):
    v = sorted(values)
    pos = (len(v) - 1) * p / 100
    low = int(pos)
    high = min(low + 1, len(v) - 1)
    return v[low] + (v[high] - v[low]) * (pos - low)


def summary(ms):
    return {"n": len(ms), "mean_ms": round(statistics.fmean(ms), 5),
            "sd_ms": round(statistics.stdev(ms), 5) if len(ms) > 1 else 0,
            "p50_ms": round(percentile(ms, 50), 5),
            "p95_ms": round(percentile(ms, 95), 5),
            "p99_ms": round(percentile(ms, 99), 5)}


def timed(fn):
    start = time.perf_counter()
    result = fn()
    return result, (time.perf_counter() - start) * 1000


def wait_for_service():
    for _ in range(90):
        try:
            httpx.get(URL + "/public-keys").raise_for_status()
            return
        except httpx.HTTPError:
            time.sleep(1)
    raise SystemExit("service did not start")


def primitives(warmup, n):
    """Single CPU thread, pinned to one core."""
    old = os.sched_getaffinity(0)
    os.sched_setaffinity(0, {min(old)})
    msg, key = b"9900000000000000|12/30", os.urandom(32)
    ops = {}
    for bits, name in ((2048, "B2"), (3072, "B3")):
        private = rsa.generate_private_key(65537, bits)
        public = private.public_key()
        ct = schemes.rsa_encrypt(name, public, msg)
        ops[f"RSA-OAEP-{bits} encrypt"] = lambda p=public, s=name: schemes.rsa_encrypt(s, p, msg)
        ops[f"RSA-OAEP-{bits} decrypt"] = lambda k=private, s=name, c=ct: schemes.rsa_decrypt(s, k, c)
        if bits == 2048:
            raw = schemes.rsa_encrypt("B1", public, msg)
            ops["Textbook RSA-2048 encrypt (Python)"] = lambda p=public: schemes.rsa_encrypt("B1", p, msg)
            ops["Textbook RSA-2048 decrypt (Python)"] = lambda k=private, c=raw: schemes.rsa_decrypt("B1", k, c)
    kem = oqs.KeyEncapsulation(transport.KEM)
    kem_public = kem.generate_keypair()
    kem_ct, _ = kem.encap_secret(kem_public)
    keygen = oqs.KeyEncapsulation(transport.KEM)
    ops["ML-KEM-768 keygen"] = keygen.generate_keypair
    ops["ML-KEM-768 encapsulate"] = lambda: kem.encap_secret(kem_public)
    ops["ML-KEM-768 decapsulate"] = lambda: kem.decap_secret(kem_ct)
    x, peer = X25519PrivateKey.generate(), X25519PrivateKey.generate().public_key()
    ops["X25519 exchange"] = lambda: x.exchange(peer)
    ops["HKDF-SHA256"] = lambda: transport.derive_key(key, key)
    gcm, nonce = AESGCM(key), os.urandom(12)
    sealed = gcm.encrypt(nonce, msg, None)
    ops["AES-256-GCM encrypt"] = lambda: gcm.encrypt(nonce, msg, None)
    ops["AES-256-GCM decrypt"] = lambda: gcm.decrypt(nonce, sealed, None)
    ops["FF1 encrypt, 7 digits (Python)"] = lambda: ff1.encrypt(key, b"t", "1234567")
    ops["FF1 decrypt, 7 digits (Python)"] = lambda: ff1.decrypt(key, b"t", "1234567")
    shares = shamir.split(key)
    ops["Shamir split 2-of-3"] = lambda: shamir.split(key)
    ops["Shamir rebuild"] = lambda: shamir.rebuild(shares[:2])
    public_s, secret_s = signing.generate_keypair()
    record = {"token": "9" * 16, "merchant_id": "M1", "key_version": 1, "timestamp": 0}
    signature = signing.sign(secret_s, record)
    ops["ML-DSA-65 sign"] = lambda: signing.sign(secret_s, record)
    ops["ML-DSA-65 verify"] = lambda: signing.verify(public_s, record, signature)
    rows = []
    for name, op in ops.items():
        for _ in range(warmup):
            op()
        rows.append({"operation": name, **summary([timed(op)[1] for _ in range(n)])})
    os.sched_setaffinity(0, old)
    save("primitives", rows)


def latency(runs, n, warmup):
    cards = list(cardgen.generate(50, 20, 42))
    merchant = Merchant("M1", URL)
    http = httpx.Client(base_url=URL, timeout=60, headers={
        "x-merchant-key": os.environ["M1_KEY"],
        "x-processor-key": os.environ["PROCESSOR_KEY"]})
    rng = random.Random(42)

    def one_run(scheme, count):
        build, tok, detok, issued = [], [], [], []
        for i in range(count):
            pan, expiry = cards[i % len(cards)]
            body, ms = timed(lambda: merchant.build_request(scheme, pan, expiry))
            build.append(ms)
            r, ms = timed(lambda: http.post("/tokenize", json=body))
            tok.append(ms)
            issued.append((pan, r.raise_for_status().json()["token"]))
        for pan, token in issued:
            body = {"scheme": scheme, "merchant_id": "M1", "token": token}
            r, ms = timed(lambda: http.post("/detokenize", json=body))
            detok.append(ms)
            if r.raise_for_status().json()["pan"] != pan:
                raise RuntimeError("detokenize returned the wrong card")
        return {"client_encrypt": build, "tokenize": tok, "detokenize": detok}

    for scheme in schemes.SCHEMES:
        one_run(scheme, warmup)
    everything, run_rows = {}, []
    for run in range(1, runs + 1):
        order = list(schemes.SCHEMES)
        rng.shuffle(order)  # so that slow periods do not favour one scheme
        for scheme in order:
            for endpoint, ms in one_run(scheme, n).items():
                everything.setdefault((scheme, endpoint), []).extend(ms)
                run_rows.append({"run": run, "scheme": scheme,
                                 "endpoint": endpoint, **summary(ms)})
        print(f"  latency run {run}/{runs}", flush=True)
        save("latency_runs", run_rows)
    save("latency_summary", [
        {"scheme": s, "endpoint": e, **summary(everything[s, e])}
        for s in schemes.SCHEMES for e in ("client_encrypt", "tokenize", "detokenize")])


def throughput(users_list, seconds, repeats):
    rows = []
    for repeat in range(1, repeats + 1):
        for scheme in schemes.SCHEMES:
            for users in users_list:
                prefix = f"/tmp/locust_{uuid.uuid4().hex}"
                subprocess.run(
                    ["locust", "-f", "locustfile.py", "--headless", "-u", str(users),
                     "-r", str(users), "-t", f"{seconds}s", "--host", URL,
                     "--csv", prefix, "--only-summary"],
                    env={**os.environ, "SCHEME": scheme},
                    capture_output=True, check=False)
                with open(prefix + "_stats.csv") as f:
                    total = [r for r in csv.DictReader(f) if r["Name"] == "Aggregated"][0]
                count, bad = int(total["Request Count"]), int(total["Failure Count"])
                rows.append({"scheme": scheme, "users": users, "repeat": repeat,
                             "requests": count, "failures": bad,
                             "requests_per_second": round(float(total["Requests/s"]), 3),
                             "error_rate_percent": round(100 * bad / count, 4) if count else ""})
                print(f"  throughput {scheme} users={users} repeat {repeat}/{repeats}: "
                      f"{rows[-1]['requests_per_second']} req/s", flush=True)
                save("throughput", rows)


def sizes():
    merchant = Merchant("M1", URL)
    pan, expiry = next(cardgen.generate(1, 1, 42))
    rows = []
    for scheme in schemes.SCHEMES:
        body = merchant.build_request(scheme, pan, expiry)
        wire = len(httpx.Request("POST", URL, json=body).content)
        out = merchant.tokenize(scheme, pan, expiry)
        if scheme == "P":
            public = len(bytes.fromhex(merchant.keys["mlkem"])) + len(
                bytes.fromhex(merchant.keys["x25519"]))
            cipher = sum(len(bytes.fromhex(body[k]))
                         for k in ("kem_ct", "x25519", "nonce", "ciphertext"))
            signature = len(bytes.fromhex(out["signature"]))
            signing_key = len(bytes.fromhex(merchant.keys["mldsa"]))
            # one audit entry: record, signature and two hashes
            stored = len(json.dumps({"record": {**out["record"], "event": "issue",
                                                "signature": out["signature"]},
                                     "prev_hash": "0" * 64, "hash": "0" * 64})) + 1
        else:
            public = len(merchant.rsa[scheme].public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo))
            cipher = len(bytes.fromhex(body["ciphertext"]))
            signature = signing_key = 0
            vault_blob = {"B1": 256, "B2": 256, "B3": 384, "B5": 12 + 16 + 16}
            stored = 0 if scheme == "B4" else len(out["token"]) + 2 + vault_blob[scheme]
        rows.append({"scheme": scheme, "transport_public_key_bytes": public,
                     "ciphertext_bytes": cipher, "signature_bytes": signature,
                     "signing_public_key_bytes": signing_key,
                     "request_payload_bytes": wire,
                     "server_storage_bytes_per_card": stored,
                     "merchant_storage_bytes_per_card": len(out["token"]) + 4})
    save("sizes", rows)


def available(label, n=100):
    merchant = Merchant("M1", URL)
    pan, expiry = next(cardgen.generate(1, 1, 42))
    ok, times, errors = 0, [], set()
    for _ in range(n):
        body = merchant.build_request("P", pan, expiry)
        r, ms = timed(lambda: merchant.http.post("/tokenize", json=body))
        times.append(ms)
        if r.status_code == 200:
            ok += 1
        else:
            errors.add(f"{r.status_code} {r.json().get('detail')}")
    row = {"condition": label, "succeeded": ok, "error": "; ".join(errors),
           **summary(times)}
    path = OUT / "availability.csv"
    new = not path.exists()
    with open(path, "a", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(row))
        if new:
            w.writeheader()
        w.writerow(row)
    print(f"  {label}: {ok}/{n} succeeded, mean {row['mean_ms']} ms {row['error']}")


def configuration(settings):
    info = {"test_settings": settings, "python": platform.python_version(),
            "kernel": platform.release(), "cpus_seen_by_docker": os.cpu_count(),
            "liboqs": oqs.oqs_version(),
            "libraries": {p: version(p) for p in (
                "cryptography", "liboqs-python", "fastapi", "uvicorn", "httpx", "locust")},
            "rsa_bits": schemes.RSA_BITS, "shamir": "t=2, n=3, prime 2^521-1",
            "ml_kem": transport.KEM, "ml_dsa": signing.ALG,
            "tweak": "BIN|merchant_id|key_version", "luhn_policy": "luhn_invalid",
            "detokenize_rate_limit_during_timing": "off",
            "tokenize_rate_limit_during_timing": "off", "seed": 42}
    for line in Path("/proc/cpuinfo").read_text().splitlines():
        if line.startswith("model name"):
            info["processor"] = line.split(":", 1)[1].strip()
            break
    info["memory_seen_by_docker"] = Path("/proc/meminfo").read_text().splitlines()[0]
    (OUT / "configuration.json").write_text(json.dumps(info, indent=2))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--available", metavar="LABEL")
    args = ap.parse_args()
    global OUT
    if args.quick:
        OUT = Path("results/perf_quick")
    OUT.mkdir(parents=True, exist_ok=True)
    wait_for_service()
    if args.available:
        available(args.available)
        return
    s = (dict(warmup=10, primitive_n=50, runs=2, n=20, users=[1, 10, 50],
              seconds=3, repeats=1) if args.quick else
         dict(warmup=100, primitive_n=1000, runs=30, n=1000, users=[1, 10, 50],
              seconds=60, repeats=3))
    began = time.time()
    (OUT / "availability.csv").unlink(missing_ok=True)
    configuration(s)
    primitives(s["warmup"], s["primitive_n"])
    sizes()
    latency(s["runs"], s["n"], s["warmup"])
    throughput(s["users"], s["seconds"], s["repeats"])
    print(f"Test 2 finished in {(time.time() - began) / 60:.1f} minutes")


if __name__ == "__main__":
    main()
