# Quantum-resilient format-preserving tokenization for 8-digit BIN cards

Research prototype for *Mitigating Small-Domain Attacks in 8-Digit BIN Card
Tokenization with Quantum-Resilient Distributed Keys*.

**Synthetic data only.** No real card numbers are used, collected or logged.
The CVV is never handled. Schemes B1 and B4 are deliberately vulnerable
baselines and are labelled as such everywhere.

## What is in this repository

| Scheme | Description |
|---|---|
| B1 | Textbook RSA-2048 (no padding), random token, single vault (VULNERABLE BASELINE) |
| B2 | RSA-OAEP-2048, random token, single vault |
| B3 | RSA-OAEP-3072, random token, single vault |
| B4 | Standard FF1, BIN and last four kept, 4 digits encrypted (VULNERABLE BASELINE) |
| B5 | Random token, AES-256-GCM-encrypted card in a single vault |
| P | Proposed: ML-KEM-768 + X25519 transport, DW-FF1 token, 2-of-3 Shamir key split, ML-DSA-65 signed issuance, hash-chained audit log |

Assumptions made where the brief is silent are listed in `ASSUMPTIONS.md`.

## Requirements

- Windows 11 with Docker Desktop (WSL 2). Nothing else needs installing.
- Run every command from PowerShell inside the project folder.

## Install and run

```powershell
docker build -t cardtoken .
docker run --rm cardtoken                                   # unit tests, incl. NIST FF1 vectors
docker run --rm -v "${PWD}:/app" cardtoken python make_env.py   # creates .env with random secrets
docker run --rm -v "${PWD}/data:/app/data" cardtoken python cardgen.py   # Datasets A and B
docker compose up -d                                        # key nodes, service, dashboard
docker compose exec tokenization python demo.py             # all six schemes end to end
```

The dashboard is at <http://localhost:8501>.

## Reproduce the results

```powershell
# Test 1: security (S1-S8 and the vulnerability demonstration), about 1 to 2 hours
docker compose down
docker run --rm -e PYTHONUNBUFFERED=1 -v "${PWD}/data:/app/data" -v "${PWD}/results:/app/results" cardtoken python security_tests.py --workers 2

# Test 2: performance, about 2 hours. Close other applications first.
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
```

Seeds: Dataset A 42, Dataset B 43, attack targets 7, vulnerability
demonstration 11, merchant card pool 42. Library versions are pinned in
`requirements.txt`; liboqs 0.16.0 is built in the `Dockerfile`. The full
configuration is saved in `results/perf/configuration.json`.

## Layout

| File | Purpose |
|---|---|
| `luhn.py`, `ff1.py`, `shamir.py`, `transport.py`, `signing.py`, `audit.py` | Cryptographic building blocks (unit tested) |
| `cardgen.py` | Synthetic card generator |
| `schemes.py`, `core.py` | Token formats and service logic for B1-B5 and P |
| `key_node.py`, `keyclient.py` | Key nodes and share handling |
| `tokenization_api.py`, `merchant_client.py` | Service API and merchant module |
| `security_tests.py`, `benchmark.py`, `locustfile.py`, `analysis.py` | Test 1, Test 2, load test, statistics |
| `dashboard.py` | Streamlit dashboard (eight modules) |
| `results/` | All result files (CSV, PNG, JSON) from the reported runs |
| `tests/` | Unit tests, including NIST SP 800-38G sample vectors |

## Limitations

- The tokenization key is rebuilt in the service process, not in a hardware
  security module. Compromising the service host exposes every card it issued.
- The three key nodes run on one machine.
- The data are synthetic; there are no formal security proofs; side channels
  are not tested.
- The attack tests call the service code directly, not over the network.
