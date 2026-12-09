# Assumptions and deviations from the brief

1. Attack candidates: the Luhn check removes 9 of 10 guesses, so S1, S2b and the demonstration try about 1,000 valid candidates. The encryption domain of B4 stays 10,000.
2. B4 and B5 send the card with RSA-OAEP-2048 (the brief gives no transport for them).
3. B1-B3 vaults store the RSA ciphertext. B1-B3 and B5 tokens are 32 random hex characters and do not keep the BIN.
4. Merchants and the processor authenticate with shared secrets, so one merchant cannot use another's tweak.
5. Dataset B has 50 BINs with 20,000 cards each.
6. S1 gives the attacker the expiry date (best case for the attacker).
7. S2a uses a separate pool of leaked cards under one BIN, because Dataset A has only 2,000 cards per BIN.
8. The `/tokenize` rate limit exists but is off by default; `/detokenize` is limited to 100 requests per minute. The detokenize limit is off while timing.
9. "Stop a node" in the dashboard switches the node to refuse requests; the container keeps running.
10. The textbook RSA decrypt of B1 is plain Python, so its latency is higher than the library RSA of B2 and B3.
11. B1, B2, B3 and B5 use random tokens, so oracle and codebook attacks cannot succeed on them by design.
