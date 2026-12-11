# Assumptions and deviations from the brief

1. Attack searches (S1, S2b, demonstration) cover all 10,000 middle digits with no Luhn filtering, as agreed. Only about 1,000 of them are Luhn-valid and the service refuses the rest, so an attacker who filters first needs about one tenth of the queries; both counts are recorded.
2. B4 and B5 send the card with RSA-OAEP-2048 (the brief gives no transport for them).
3. B1-B3 vaults store the RSA ciphertext. B1-B3 and B5 tokens are 32 random hex characters and do not keep the BIN.
4. Merchants and the processor authenticate with shared secrets, so one merchant cannot use another's tweak.
5. Dataset B has 50 BINs with 20,000 cards each.
6. S1 gives the attacker the expiry date (best case for the attacker).
7. S2a uses Dataset C (10,000 cards, one BIN, seed 44): rows 1-5,000 are the leaked pairs (k = 100, 1,000, 5,000), the next 1,000 are targets, the rest are unused.
8. `/tokenize` and `/detokenize` are each limited to 100 requests per minute per authenticated caller (configurable). Both limits are off for the Test 2 timing runs. S2b enumerates with the limit off, on the first 100 of the seed-7 targets, and reports time as queries / 100 per minute; `s2b_limit.py` shows the limit being enforced on the live service.
9. "Stop a node" in the dashboard switches the node to refuse requests; the container keeps running.
10. The textbook RSA decrypt of B1 is plain Python, so its latency is higher than the library RSA of B2 and B3.
11. B1, B2, B3 and B5 use random tokens, so oracle and codebook attacks cannot succeed on them by design.
12. Saha et al. (2025) do not specify a padding scheme; B1 is the unpadded (worst-case) reading of their design, B2 (RSA-OAEP) the best-practice reading. B1 is a VULNERABLE BASELINE.

## Security claim

DW-FF1 raises the FF1 domain from 10^4 to 10^7, which meets NIST's minimum domain size and defeats codebook attacks built from leaked card-token pairs. It does not prevent an attacker who can submit cards for tokenization and already knows the BIN and last four digits from trying the 10,000 possible middle digits. That threat is controlled by the per-merchant tweak, authentication and rate limiting, not by domain size.
