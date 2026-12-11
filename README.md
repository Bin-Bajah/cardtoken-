# Mitigating Small-Domain Attacks in 8-Digit BIN Card Tokenization with Quantum-Resilient Distributed Keys

Python framework and evaluation for domain-widened format-preserving tokenization (DW-FF1) of 16-digit card numbers with 8-digit BINs, protected by a hybrid post-quantum transport, a 2-of-3 distributed key and signed, hash-chained issuance records. Developed on synthetic card data.

**Research prototype - not for production use.** Only synthetic card numbers are used. The CVV is never handled. Schemes B1 and B4 are deliberately vulnerable baselines.

## What this project does

- Compares six schemes: B1 textbook RSA (vulnerable), B2 RSA-OAEP-2048, B3 RSA-OAEP-3072, B4 standard FF1 keeping BIN and last four (vulnerable), B5 AES-256-GCM vault, and P (proposed).
- P encrypts 7 account digits with FF1 (domain 10^7 instead of 10^4), tweak = `BIN|merchant_id|key_version`, Luhn policy luhn_invalid (default) or luhn_valid.
- P protects the key and the channel with ML-KEM-768 + X25519 (hybrid transport), a 2-of-3 Shamir split across three key nodes, ML-DSA-65 signed issuance and a hash-chained audit log.
- Test 1 (security): S1 dictionary, S2a codebook, S2b oracle, S3 component compromise, S4 tampering, S5 replay, S6 collisions, S7 format, S8 quantum, plus a separate vulnerability demonstration.
- Test 2 (performance): tokenize and detokenize latency, throughput at 10 users, request sizes, post-quantum overhead, availability with 0, 1 and 2 nodes down.
- Statistics: Welch and Mann-Whitney, Holm correction, Fisher exact test, Cliff's delta and Cohen's d.
- An eight-module Streamlit dashboard.

## Repository layout

| Path | Content |
|---|---|
| `luhn.py`, `ff1.py`, `shamir.py`, `transport.py`, `signing.py`, `audit.py` | Building blocks (unit tested, including NIST SP 800-38G sample vectors) |
| `cardgen.py` | Synthetic cards: Dataset A (100,000, seed 42), Dataset B (1,000,000, seed 43), Dataset C (10,000, one BIN, seed 44) |
| `schemes.py`, `core.py` | Token formats and service logic for B1-B5 and P |
| `key_node.py`, `keyclient.py` | Key nodes and share handling |
| `tokenization_api.py`, `merchant_client.py` | Service API and merchant module |
| `security_tests.py`, `demo.py` | Test 1 and the end-to-end demo |
| `ratelimit.py`, `s2b_limit.py` | Rate limit and the live S2b run that shows it is enforced |
| `benchmark.py`, `locustfile.py` | Test 2 |
| `analysis.py` | Comparison tables, statistics and charts |
| `dashboard.py` | Streamlit dashboard (eight modules) |
| `tests/` | Unit tests |
| `results/` | Result tables and figures from the reported runs |
| `Dockerfile`, `docker-compose.yml`, `docker-compose.bench.yml` | Environment and services |
| `requirements.txt` | Exact library versions |
| `ASSUMPTIONS.md` | Assumptions and deviations from the brief |

## Installation

Windows 11 with Docker Desktop (WSL 2). Nothing else is installed on the host: Python, liboqs 0.16.0 and all libraries are built inside the image. In PowerShell, from the project folder:

```powershell
docker build -t cardtoken .
docker run --rm cardtoken                                          # unit tests (28 expected)
docker run --rm -v "${PWD}:/app" cardtoken python make_env.py      # creates .env with random secrets
docker run --rm -v "${PWD}/data:/app/data" cardtoken python cardgen.py
```

## Running the pipeline

```powershell
docker compose up -d                                         # 3 key nodes, tokenization service, dashboard
docker compose exec tokenization python demo.py              # all six schemes end to end

# S2b live run with the rate limit on, about 6 minutes (services running)
docker compose exec dashboard python s2b_limit.py

# Test 1: security, several hours (stop the services first)
docker compose down
docker run --rm -e PYTHONUNBUFFERED=1 -v "${PWD}/data:/app/data" -v "${PWD}/results:/app/results" cardtoken python security_tests.py --workers 4

# Test 2: performance, about 2 hours (close other applications first)
$env:COMPOSE_FILE="docker-compose.yml;docker-compose.bench.yml"
docker compose up -d
docker compose run --rm -T bench python benchmark.py
docker compose run --rm -T bench python benchmark.py --available all_nodes
docker compose stop node1
docker compose run --rm -T bench python benchmark.py --available one_down
docker compose stop node2
docker compose run --rm -T bench python benchmark.py --available two_down
docker compose down -v
$env:COMPOSE_FILE=$null

# Comparison, statistics and charts
docker run --rm -v "${PWD}/results:/app/results" cardtoken python analysis.py

# Dashboard: http://localhost:8501
docker compose up -d
```

Random seeds are fixed: Dataset A 42, Dataset B 43, Dataset C 44, attack targets 7, vulnerability demonstration 11, merchant card pool 42. The performance configuration is saved in `results/perf/configuration.json`.

## Method notes

- 16-digit PAN = 8-digit BIN + 7 account digits + Luhn check digit. Standard FF1 with BIN and last four kept leaves a domain of 10^4, below the 10^6 minimum in the NIST SP 800-38G Rev. 1 second draft. DW-FF1 widens it to 10^7 (23.25 bits).
- Attack searches cover all 10,000 possible middle digits. About 1,000 of them pass the Luhn check, so an attacker who filters first needs about one tenth of the queries.
- Saha et al. (2025) do not specify a padding scheme; B1 is the unpadded (worst-case) reading of their design, B2 (RSA-OAEP) the best-practice reading.
- The tokenization key is split with Shamir secret sharing (2-of-3) over the prime 2^521-1. Shares are held by three key nodes.
- Merchants and the processor authenticate with secrets, so a token issued for one merchant cannot be reversed with another merchant's tweak.
- `/tokenize` and `/detokenize` are limited to 100 requests per minute per authenticated caller; both limits are off while timing.

## Security claim

DW-FF1 raises the FF1 domain from 10^4 to 10^7, which meets NIST's minimum domain size and defeats codebook attacks built from leaked card-token pairs. It does not prevent an attacker who can submit cards for tokenization and already knows the BIN and last four digits from trying the 10,000 possible middle digits. That threat is controlled by the per-merchant tweak, authentication and rate limiting, not by domain size.

## Standards

- Dworkin, M. (2016). *NIST SP 800-38G: Recommendation for block cipher modes of operation: Methods for format-preserving encryption*. https://doi.org/10.6028/NIST.SP.800-38G (domain at least 100; at least 1,000,000 recommended)
- Dworkin, M., & Mouha, N. (2025). *NIST SP 800-38G Rev. 1 (Second Public Draft)*. DRAFT. https://doi.org/10.6028/NIST.SP.800-38Gr1.2pd (1,000,000 becomes a requirement)
- NIST FIPS 203 (ML-KEM) and FIPS 204 (ML-DSA).

## Limitations

- The tokenization key is rebuilt in the service process, not in a hardware security module. Compromising the service host exposes every card it issued (S3), in every scheme including P.
- The three key nodes run on one machine, and "stop node" in the dashboard is a software switch.
- Attack tests call the service code directly, not over the network.
- B1-B3 and B5 use random tokens, so oracle and codebook attacks cannot succeed on them by design.
- B1 uses pure-Python textbook RSA, so its latency is higher than the library RSA of B2 and B3.
- B4 throughput varied between repeats.
- Synthetic data only; no formal security proofs; side channels are not tested.

## Author

[Add name, institution and year]

## Data and licence

All card data are synthetic and generated by `cardgen.py`. [Add your chosen licence for the code.]
