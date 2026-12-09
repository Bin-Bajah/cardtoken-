"""End-to-end check of every scheme against the running services."""
import os
import time

import httpx

import cardgen
import schemes
from merchant_client import Merchant

URL = os.environ.get("SERVICE_URL", "http://127.0.0.1:8000")


def wait():
    for _ in range(60):
        try:
            httpx.get(URL + "/public-keys").raise_for_status()
            return
        except httpx.HTTPError:
            time.sleep(1)
    raise SystemExit("service did not start; see: docker compose logs tokenization")


def main():
    wait()
    pan, expiry = next(cardgen.generate(1, 1, 42))
    m1, m2 = Merchant("M1", URL), Merchant("M2", URL)
    processor = {"x-processor-key": os.environ["PROCESSOR_KEY"]}
    failed = 0
    for scheme in schemes.SCHEMES:
        try:
            a, b = m1.tokenize(scheme, pan, expiry), m2.tokenize(scheme, pan, expiry)
            r = httpx.post(URL + "/detokenize", headers=processor, timeout=30,
                           json={"scheme": scheme, "merchant_id": "M1",
                                 "token": a["token"]}).raise_for_status()
            ok = r.json()["pan"] == pan
            failed += not ok
            print(f"{scheme:3} {'PASS' if ok else 'FAIL'}  M1={a['token']}  "
                  f"M2={b['token']}")
        except httpx.HTTPStatusError as e:
            failed += 1
            print(f"{scheme:3} ERROR {e.response.status_code} "
                  f"{e.response.json().get('detail')}")
    print(f"{len(schemes.SCHEMES) - failed} of {len(schemes.SCHEMES)} schemes passed")


if __name__ == "__main__":
    main()
