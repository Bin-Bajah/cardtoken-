"""Test 1 (S1-S8) and the separate vulnerability demonstration.

Attacks run in-process against the same code the services use.
Attack searches cover all 10,000 middle digits (no Luhn filtering). The number
of those guesses that are Luhn-valid is recorded beside each query count.
The rate-limited run of S2b is s2b_limit.py.
Usage: python security_tests.py [--quick] [--only s1 s2a s2b demo]
"""
import argparse
import csv
import itertools
import math
import os
import random
import tempfile
import time
import uuid
from multiprocessing import Pool, get_context
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import cardgen
import core
import luhn
import schemes
import shamir
import signing
import transport
from keyclient import to_json

OUT = Path("results")
MERCHANTS = [f"M{i}" for i in range(1, 6)]
REJECT = (InvalidTag, ValueError, KeyError)


def wilson(k: int, n: int, z: float = 1.959964) -> tuple[float, float]:
    p, d = k / n, 1 + z * z / n
    mid = (p + z * z / (2 * n)) / d
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0.0, mid - half), min(1.0, mid + half)


def rate(k: int, n: int) -> dict:
    low, high = wilson(k, n)
    return {"successes": k, "trials": n, "percent": round(100 * k / n, 4),
            "ci95_low": round(100 * low, 4), "ci95_high": round(100 * high, 4)}


def save(name: str, rows: list[dict]) -> None:
    fields = list(dict.fromkeys(k for r in rows for k in r))
    with open(OUT / f"{name}.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)
    print(f"  saved results/{name}.csv")


def load(name: str) -> list[tuple[str, str]]:
    path = Path(f"data/dataset_{name}.csv")
    if not path.exists():
        raise SystemExit(f"{path} is missing: run cardgen.py first")
    with path.open() as f:
        return [(r["pan"], r["expiry"]) for r in csv.DictReader(f)]


def candidates(pan: str):
    """All 10,000 cards that share the BIN and last four: (middle, card)."""
    for middle in range(10_000):
        yield middle, f"{pan[:8]}{middle:04d}{pan[12:]}"


def luhn_valid_up_to(pan: str, queries: int) -> int:
    """How many of the first `queries` candidates pass the Luhn check."""
    return sum(luhn.is_valid(card) for _, card in
               itertools.islice(candidates(pan), queries))


def mean(values, places=2):
    return round(sum(values) / len(values), places) if values else ""


# Set before the worker processes are forked, so that they share one Lab.
LAB = None


def parallel(function, jobs, workers):
    if workers <= 1:
        yield from map(function, jobs)
        return
    with get_context("fork").Pool(workers) as pool:
        yield from pool.imap(function, jobs, chunksize=1)


class Lab:
    """A service instance with a 2-of-3 key, in a temporary folder."""

    def __init__(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.key = os.urandom(32)
        self.shares = shamir.split(self.key)
        self.svc = core.Service(self.tmp.name,
                                lambda: shamir.rebuild(self.shares[:2]))
        self.public = {s: k.public_key() for s, k in self.svc.rsa.items()}

    def request(self, scheme: str, pan: str, expiry: str, merchant="M1") -> dict:
        payload = f"{pan}|{expiry}".encode()
        if scheme == "P":
            return to_json(transport.seal(
                self.svc.hybrid.mlkem_public, self.svc.hybrid.x25519_public,
                payload, merchant, str(uuid.uuid4())))
        return {"merchant_id": merchant, "ciphertext": schemes.rsa_encrypt(
            scheme, self.public[scheme], payload).hex()}

    def token(self, scheme: str, pan: str, merchant: str) -> str:
        """The token an accepted request would get (transport left out)."""
        if scheme == "B4":
            return schemes.b4_token(self.svc.b4_key, pan)
        if scheme == "P":
            return schemes.dw_tokenize(self.key, pan, merchant, core.KEY_VERSION)
        return schemes.random_token()


def s1_target(job):
    scheme, pan, expiry = job
    seen = LAB.request(scheme, pan, expiry)["ciphertext"]
    start, tried = time.perf_counter(), None
    for middle, card in candidates(pan):
        if LAB.request(scheme, card, expiry)["ciphertext"] == seen:
            tried = middle + 1 if card == pan else None
            break
    seconds = time.perf_counter() - start
    return tried, luhn_valid_up_to(pan, tried) if tried else None, seconds


def s1(targets, workers):
    """Dictionary attack on the encrypted request. The attacker is also given
    the expiry date, which is the best case for the attacker. Seconds per
    target are measured with `workers` processes running side by side."""
    rows = []
    for scheme in schemes.SCHEMES:
        tried, valid, times = [], [], []
        jobs = [(scheme, pan, expiry) for pan, expiry in targets]
        for i, (n, v, seconds) in enumerate(parallel(s1_target, jobs, workers), 1):
            times.append(seconds)
            if n:
                tried.append(n)
                valid.append(v)
            if i % 100 == 0:
                print(f"  S1 {scheme}: {i}/{len(targets)} targets", flush=True)
        rows.append({"scheme": scheme, **rate(len(tried), len(targets)),
                     "mean_seconds_per_target": mean(times, 5),
                     "mean_candidates_tried_on_success": mean(tried),
                     "mean_luhn_valid_tried_on_success": mean(valid),
                     "workers": workers})
        print(f"  S1 {scheme}: {len(tried)}/{len(targets)} recovered", flush=True)
        save("S1_dictionary", rows)


def s2a(lab, cards, ks=(100, 1_000, 5_000)):
    """Codebook attack on Dataset C (one BIN): k leaked pairs from merchant M1,
    1,000 separate target cards tokenized by M1 and by M2."""
    pans = [p for p, _ in cards]
    leaked = pans[:cardgen.C_LEAKED]
    targets = pans[cardgen.C_LEAKED:cardgen.C_LEAKED + cardgen.C_TARGETS]
    assert len({p[:8] for p in pans}) == 1 and not set(leaked) & set(targets)
    part = lambda s, t: t[8:12] if s == "B4" else t[8:15] if s == "P" else t
    plain = lambda s, c: c[8:12] if s == "B4" else c[8:15]
    rows = []
    for scheme in schemes.SCHEMES:
        pairs = [(part(scheme, lab.token(scheme, c, "M1")), plain(scheme, c))
                 for c in leaked]
        for where in ("M1", "M2"):
            seen = [part(scheme, lab.token(scheme, p, where)) for p in targets]
            for k in ks:
                book = dict(pairs[:k])
                found = sum(book.get(t) == plain(scheme, p)
                            for t, p in zip(seen, targets))
                rows.append({"scheme": scheme, "k": k, "target_merchant": where,
                             "codebook_merchant": "M1", **rate(found, len(targets))})
        print(f"  S2a {scheme} done")
    save("S2a_codebook", rows)


def s2b_target(job):
    scheme, oracle, pan = job
    stolen = LAB.token(scheme, pan, "M1")
    start = time.perf_counter()
    for middle, card in candidates(pan):
        if LAB.token(scheme, card, oracle) == stolen:
            if card != pan:
                break
            queries = middle + 1
            seconds = time.perf_counter() - start
            return queries, luhn_valid_up_to(pan, queries), seconds
    return None


def s2b(targets, workers):
    """Oracle enumeration with a stolen M1 token, rate limit off. The time under
    the limit is queries / 100 per minute."""
    rows = []
    for scheme in schemes.SCHEMES:
        for oracle in ("M1", "M2"):
            jobs = [(scheme, oracle, pan) for pan, _ in targets]
            hits = [h for h in parallel(s2b_target, jobs, workers) if h]
            queries = mean([h[0] for h in hits])
            valid = mean([h[1] for h in hits])
            rows.append({
                "scheme": scheme, "stolen_from": "M1", "oracle": oracle,
                **rate(len(hits), len(targets)),
                "mean_queries_on_success": queries,
                "mean_luhn_valid_queries_on_success": valid,
                "mean_compute_seconds": mean([h[2] for h in hits], 5),
                "mean_minutes_at_100_per_min": round(queries / 100, 2) if hits else "",
                "mean_minutes_luhn_filtered": round(valid / 100, 2) if hits else ""})
        print(f"  S2b {scheme} done", flush=True)
        save("S2b_oracle", rows)


def s3(lab, targets):
    """Give the attacker each component, then each pair, and try to recover."""
    rows = []
    for scheme in schemes.SCHEMES:
        records, vault = [], {}
        for pan, expiry in targets:
            out = lab.svc.tokenize(scheme, "M1", lab.request(scheme, pan, expiry))
            records.append((pan, out["token"], out["display"]))
        if scheme in ("B1", "B2", "B3", "B5"):
            vault = dict(lab.svc.db.execute(
                "SELECT token, blob FROM vault WHERE scheme=?", (scheme,)))

        def from_vault(blob):
            if scheme == "B5":
                return AESGCM(lab.svc.b5_key).decrypt(blob[:12], blob[12:], None).decode()
            return schemes.rsa_decrypt(
                scheme, lab.svc.rsa[scheme], blob).decode().split("|")[0]

        if scheme == "P":
            parts = ["node1", "node2", "node3", "merchant_db", "service_host"]
        elif scheme == "B4":
            parts = ["key", "merchant_db", "service_host"]
        else:
            parts = ["vault_data", "key", "merchant_db", "service_host"]

        for size in (1, 2):
            for held in itertools.combinations(parts, size):
                have = set(held)
                exposed = 0
                if scheme == "P":
                    # The service host holds the node password and an audit
                    # log of tokens, so it can ask two nodes for their shares.
                    nodes = [int(h[-1]) - 1 for h in held if h.startswith("node")]
                    key = None
                    if len(nodes) >= 2:
                        key = shamir.rebuild([lab.shares[i] for i in nodes])
                    if "service_host" in have:
                        key = shamir.rebuild(lab.shares[:2])
                    if key and have & {"merchant_db", "service_host"}:
                        exposed = sum(schemes.dw_detokenize(
                            key, t, "M1", core.KEY_VERSION) == p
                            for p, t, _ in records)
                elif scheme == "B4":
                    if "service_host" in have or have >= {"key", "merchant_db"}:
                        exposed = sum(schemes.b4_token(lab.svc.b4_key, t, True) == p
                                      for p, t, _ in records)
                elif "service_host" in have or have >= {"vault_data", "key"}:
                    exposed = sum(from_vault(vault[t]) == p for p, t, _ in records)
                rows.append({"scheme": scheme, "compromised": " + ".join(held),
                             "components": size, "cards_exposed": exposed,
                             "of": len(records),
                             "out_of_scope": sum(h.startswith("node") for h in held) >= 2})
        print(f"  S3 {scheme} done")
    save("S3_compromise", rows)


def accepted(lab, scheme, merchant, body) -> bool:
    try:
        lab.svc.tokenize(scheme, merchant, body)
        return True
    except REJECT:
        return False


def flip(data: bytes, rng) -> bytes:
    i = rng.randrange(len(data) * 8)
    out = bytearray(data)
    out[i // 8] ^= 1 << (i % 8)
    return bytes(out)


def s4_s5(targets, n):
    lab, rng = Lab(), random.Random(7)
    tamper, replay = [], []
    for scheme in schemes.SCHEMES:
        fields = ["ciphertext"]
        if scheme == "P":
            fields += ["nonce", "associated_data", "signature"]
        for field in fields:
            rejected = 0
            if field == "signature":
                pan, expiry = targets[0]
                out = lab.svc.tokenize("P", "M1", lab.request("P", pan, expiry))
                sig = bytes.fromhex(out["signature"])
                for _ in range(n):
                    rejected += not signing.verify(
                        lab.svc.dsa_public, out["record"], flip(sig, rng))
            else:
                for i in range(n):
                    body = lab.request(scheme, *targets[i % len(targets)])
                    merchant = "M1"
                    if field == "associated_data":
                        which = rng.choice(["merchant_id", "timestamp", "request_id"])
                        if which == "timestamp":
                            body["timestamp"] ^= 1 << rng.randrange(16)
                        else:
                            text = bytearray(body[which].encode())
                            text[rng.randrange(len(text))] ^= 1 << rng.randrange(7)
                            body[which] = text.decode()
                            if which == "merchant_id":
                                merchant = body[which]
                    else:
                        body[field] = flip(bytes.fromhex(body[field]), rng).hex()
                    rejected += not accepted(lab, scheme, merchant, body)
            tamper.append({"scheme": scheme, "field": field, **rate(rejected, n)})
        if scheme != "P":
            for field in ("nonce", "associated_data", "signature"):
                tamper.append({"scheme": scheme, "field": field,
                               "percent": "not applicable"})

        rejected = 0
        for i in range(n):
            body = lab.request(scheme, *targets[i % len(targets)])
            if not accepted(lab, scheme, "M1", body):
                raise RuntimeError("a valid request was refused")
            rejected += not accepted(lab, scheme, "M1", body)
        replay.append({"scheme": scheme, **rate(rejected, n)})
        print(f"  S4/S5 {scheme} done")
    save("S4_tampering", tamper)
    save("S5_replay", replay)


def collide(job):
    scheme, merchant, key, limit = job
    cards = [p for p, _ in load("B")[:limit]]
    seen, retries = set(), 0
    bin_ok = length_ok = luhn_ok = 0
    for pan in cards:
        if scheme == "B4":
            token = schemes.b4_token(key, pan)
        elif scheme == "P":
            token = schemes.dw_tokenize(key, pan, merchant, core.KEY_VERSION)
        else:
            token = schemes.random_token()
            while token in seen:
                retries += 1
                token = schemes.random_token()
        seen.add(token)
        bin_ok += token[:8] == pan[:8]
        length_ok += len(token) == 16
        if scheme == "P":
            luhn_ok += not luhn.is_valid(token)
        elif scheme == "B4":
            luhn_ok += luhn.is_valid(token)
    n = len(cards)
    return ({"scheme": scheme, "merchant": merchant, "cards": n,
             "collisions": n - len(seen), "regeneration_retries": retries},
            {"scheme": scheme, "merchant": merchant, "tokens": n,
             "bin_preserved_percent": 100 * bin_ok / n,
             "length_16_percent": 100 * length_ok / n,
             "obeys_luhn_invalid_percent": 100 * luhn_ok / n if scheme == "P" else "",
             "luhn_valid_percent": 100 * luhn_ok / n if scheme == "B4" else ""})


def s6_s7(limit, workers):
    keys = {"B4": os.urandom(32), "P": os.urandom(32)}
    jobs = [(s, m, keys.get(s), limit) for s in schemes.SCHEMES for m in MERCHANTS]
    results = []
    with Pool(workers) as pool:
        for i, result in enumerate(pool.imap(collide, jobs), 1):
            results.append(result)
            print(f"  S6/S7 {i}/{len(jobs)}", flush=True)
    save("S6_collisions", [r[0] for r in results])
    save("S7_format", [r[1] for r in results])


def s8():
    rsa_why = "card data travels under RSA, which Shor's algorithm breaks"
    rows = [{"scheme": s, "recorded_traffic_decryptable": "yes", "reason": rsa_why}
            for s in ("B1", "B2", "B3", "B4", "B5")]
    rows.append({"scheme": "P", "recorded_traffic_decryptable": "no",
                 "reason": "session key needs both ML-KEM-768 and X25519; "
                           "ML-KEM-768 has no known quantum attack that breaks it"})
    save("S8_quantum", rows)


def demonstration(cards):
    """VULNERABLE BASELINE: full service calls, saved apart from Test 1."""
    lab = Lab()
    targets = random.Random(11).sample(cards, 10)
    rows = []
    for number, (pan, expiry) in enumerate(targets, 1):
        for scheme, attack in (("B1", "dictionary"), ("B4", "oracle"),
                               ("P", "dictionary"), ("P", "oracle")):
            if attack == "dictionary":
                seen = lab.request(scheme, pan, expiry)["ciphertext"]
            else:
                seen = lab.svc.tokenize(
                    scheme, "M1", lab.request(scheme, pan, expiry))["token"]
            start, found, n = time.perf_counter(), False, 0
            for n, (_, card) in enumerate(candidates(pan), 1):
                body = lab.request(scheme, card, expiry)
                if attack == "dictionary":
                    match = body["ciphertext"] == seen
                else:
                    try:
                        match = lab.svc.tokenize(scheme, "M1", body)["token"] == seen
                    except ValueError:  # the service refuses a Luhn-invalid card
                        match = False
                if match:
                    found = card == pan
                    break
            rows.append({"label": "VULNERABLE BASELINE", "target": number,
                         "scheme": scheme, "attack": attack, "recovered": found,
                         "candidates_tried": n,
                         "luhn_valid_tried": luhn_valid_up_to(pan, n),
                         "seconds": round(time.perf_counter() - start, 4)})
        print(f"  demonstration {number}/10", flush=True)
    save("VULNERABLE_BASELINE_demo", rows)


def main():
    steps = ("s1", "s2a", "s2b", "s3", "s4", "s6", "s8", "demo")
    ap = argparse.ArgumentParser()
    ap.add_argument("--quick", action="store_true",
                    help="small trial run; NOT for reporting")
    ap.add_argument("--workers", type=int, default=3)
    ap.add_argument("--only", nargs="+", choices=steps, default=steps,
                    help="s4 includes S5; s6 includes S7")
    ap.add_argument("--s2b-targets", type=int, default=100,
                    help="the first N of the seed-7 targets")
    args = ap.parse_args()
    global OUT, LAB
    if args.quick:
        OUT = Path("results/quick_trial")
    OUT.mkdir(parents=True, exist_ok=True)
    cards = load("A")
    targets = random.Random(7).sample(cards, 1_000)
    s2b_targets = targets[:args.s2b_targets]
    if args.quick:
        targets, s2b_targets = targets[:4], targets[:4]
    n = 100 if args.quick else 10_000
    LAB, began = Lab(), time.time()
    run = {"s1": lambda: s1(targets, args.workers),
           "s2a": lambda: s2a(LAB, load("C")),
           "s2b": lambda: s2b(s2b_targets, args.workers),
           "s3": lambda: s3(LAB, targets),
           "s4": lambda: s4_s5(targets, n),
           "s6": lambda: s6_s7(2_000 if args.quick else 1_000_000, args.workers),
           "s8": s8,
           "demo": lambda: demonstration(cards)}
    for step in steps:
        if step in args.only:
            start = time.time()
            run[step]()
            print(f"{step} took {(time.time() - start) / 60:.1f} minutes", flush=True)
    print(f"Test 1 finished in {(time.time() - began) / 60:.1f} minutes")


if __name__ == "__main__":
    main()
