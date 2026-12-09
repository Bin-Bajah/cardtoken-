"""Test 1 (S1-S8) and the separate vulnerability demonstration.

Attacks run in-process against the same code the services use.
Usage: python security_tests.py [--quick]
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
from multiprocessing import Pool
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
    """Valid cards that share the BIN and last four: (middle, card)."""
    for middle in range(10_000):
        card = f"{pan[:8]}{middle:04d}{pan[12:]}"
        if luhn.is_valid(card):
            yield middle, card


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


def s1(lab, targets):
    """Dictionary attack on the encrypted request. The attacker is also given
    the expiry date, which is the best case for the attacker."""
    rows = []
    for scheme in schemes.SCHEMES:
        found, tried_valid, tried_all, times = 0, [], [], []
        for pan, expiry in targets:
            seen = bytes.fromhex(lab.request(scheme, pan, expiry)["ciphertext"])
            start = time.perf_counter()
            for n, (middle, card) in enumerate(candidates(pan), 1):
                guess = lab.request(scheme, card, expiry)["ciphertext"]
                if bytes.fromhex(guess) == seen:
                    found += 1
                    tried_valid.append(n)
                    tried_all.append(middle + 1)
                    break
            times.append(time.perf_counter() - start)
        mean = lambda v: round(sum(v) / len(v), 2) if v else ""
        rows.append({"scheme": scheme, **rate(found, len(targets)),
                     "mean_seconds_per_target": round(sum(times) / len(times), 5),
                     "mean_valid_cards_tried_on_success": mean(tried_valid),
                     "mean_of_10000_order_on_success": mean(tried_all)})
        print(f"  S1 {scheme}: {found}/{len(targets)} recovered")
    save("S1_dictionary", rows)


def s2a(lab, targets, ks=(100, 1_000, 5_000)):
    """Codebook attack with k leaked pairs under one BIN and merchant M1.
    The leaked cards are a separate pool (Dataset A has only 2,000 per BIN)."""
    rng = random.Random(7)
    bins = sorted({p[:8] for p, _ in targets})
    skip = {p for p, _ in targets}
    pools = {}
    for b in bins:
        cards = []
        for account in rng.sample(range(10**7), max(ks) + 50):
            body = f"{b}{account:07d}"
            card = body + luhn.check_digit(body)
            if card not in skip:
                cards.append(card)
        pools[b] = cards[:max(ks)]

    part = lambda s, t: t[8:12] if s == "B4" else t[8:15] if s == "P" else t
    plain = lambda s, c: c[8:12] if s == "B4" else c[8:15]
    rows = []
    for scheme in schemes.SCHEMES:
        books = {b: [(part(scheme, lab.token(scheme, c, "M1")), plain(scheme, c))
                     for c in pools[b]] for b in bins}
        for k in ks:
            book = {b: dict(books[b][:k]) for b in bins}
            for where in ("M1", "M2"):
                found = 0
                for pan, _ in targets:
                    seen = part(scheme, lab.token(scheme, pan, where))
                    hit = book[pan[:8]].get(seen)
                    found += hit is not None and hit == plain(scheme, pan)
                rows.append({"scheme": scheme, "k": k, "target_merchant": where,
                             "codebook_merchant": "M1", **rate(found, len(targets))})
        print(f"  S2a {scheme} done")
    save("S2a_codebook", rows)


def s2b(lab, targets):
    """Oracle enumeration with a stolen M1 token."""
    rows = []
    for scheme in schemes.SCHEMES:
        for oracle in ("M1", "M2"):
            found, queries, spent = 0, [], []
            for pan, _ in targets:
                stolen = lab.token(scheme, pan, "M1")
                start = time.perf_counter()
                for n, (_, card) in enumerate(candidates(pan), 1):
                    if lab.token(scheme, card, oracle) == stolen:
                        if card == pan:
                            found += 1
                            queries.append(n)
                            spent.append(time.perf_counter() - start)
                        break
            q = sum(queries) / len(queries) if queries else None
            rows.append({
                "scheme": scheme, "stolen_from": "M1", "oracle": oracle,
                **rate(found, len(targets)),
                "mean_queries_on_success": round(q, 2) if q else "",
                "mean_compute_seconds": round(sum(spent) / len(spent), 5) if q else "",
                "mean_minutes_at_100_per_min": round(q / 100, 2) if q else ""})
        print(f"  S2b {scheme} done")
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
                    match = lab.svc.tokenize(scheme, "M1", body)["token"] == seen
                if match:
                    found = card == pan
                    break
            rows.append({"label": "VULNERABLE BASELINE", "target": number,
                         "scheme": scheme, "attack": attack, "recovered": found,
                         "candidates_tried": n,
                         "seconds": round(time.perf_counter() - start, 4)})
        print(f"  demonstration {number}/10")
    save("VULNERABLE_BASELINE_demo", rows)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--quick", action="store_true",
                    help="small trial run; NOT for reporting")
    ap.add_argument("--workers", type=int, default=3)
    args = ap.parse_args()
    global OUT
    if args.quick:
        OUT = Path("results/quick_trial")
    OUT.mkdir(parents=True, exist_ok=True)
    cards = load("A")
    targets = random.Random(7).sample(cards, 20 if args.quick else 1_000)
    n = 100 if args.quick else 10_000
    lab, began = Lab(), time.time()
    s1(lab, targets)
    s2a(lab, targets)
    s2b(lab, targets)
    s3(lab, targets)
    s4_s5(targets, n)
    s6_s7(2_000 if args.quick else 1_000_000, args.workers)
    s8()
    demonstration(cards)
    print(f"Test 1 finished in {(time.time() - began) / 60:.1f} minutes")


if __name__ == "__main__":
    main()
