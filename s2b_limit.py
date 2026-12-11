"""S2b short real run: show that the /tokenize limit is enforced.

Runs against the live service with the limit ON (default 100 per minute).
For each scheme, merchant M1 submits 50 candidates for each of the first three
seed-7 targets (150 requests); the service should accept 100 and refuse 50.
Takes about 6 minutes. Run: docker compose exec dashboard python s2b_limit.py
"""
import itertools
import os
import random
import time

import schemes
import security_tests as t
from merchant_client import Merchant


def main():
    merchant = Merchant("M1", os.environ.get("SERVICE_URL", "http://tokenization:8000"))
    targets = random.Random(7).sample(t.load("A"), 1_000)[:3]
    rows = []
    for scheme in schemes.SCHEMES:
        print(f"  {scheme}: waiting 61 s for an empty window", flush=True)
        time.sleep(61)
        codes, first_refused, sent = {200: 0, 400: 0, 429: 0}, None, 0
        start = time.perf_counter()
        for pan, expiry in targets:
            for _, card in itertools.islice(t.candidates(pan), 50):
                body = merchant.build_request(scheme, card, expiry)
                status = merchant.http.post("/tokenize", json=body).status_code
                sent += 1
                codes[status] = codes.get(status, 0) + 1
                if status == 429 and first_refused is None:
                    first_refused = sent
        rows.append({"scheme": scheme, "targets": len(targets), "requests": sent,
                     "accepted_by_limiter": sent - codes[429],
                     "tokenized_200": codes[200], "rejected_luhn_400": codes[400],
                     "rate_limited_429": codes[429],
                     "first_refused_request": first_refused or "",
                     "seconds": round(time.perf_counter() - start, 2)})
        print(f"  {scheme}: {sent - codes[429]} accepted, {codes[429]} refused", flush=True)
        t.save("S2b_limit", rows)


if __name__ == "__main__":
    main()
