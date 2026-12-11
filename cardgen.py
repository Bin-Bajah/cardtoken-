"""Synthetic, Luhn-valid card numbers. No real card data."""
import csv
import random
from pathlib import Path

import luhn

# BINs, accounts per BIN, seed
DATASETS = {"A": (50, 2_000, 42), "B": (50, 20_000, 43), "C": (1, 10_000, 44)}
# Dataset C (codebook attack S2a), split by row order; the rest is unused.
C_LEAKED, C_TARGETS = 5_000, 1_000


def role_c(row: int) -> str:
    if row < C_LEAKED:
        return "leaked"
    return "target" if row < C_LEAKED + C_TARGETS else "unused"


def generate(bins: int, accounts: int, seed: int):
    rng = random.Random(seed)
    # Prefix 99 marks these BINs as fictitious.
    for tail in rng.sample(range(10**6), bins):
        bin_ = f"99{tail:06d}"
        for account in rng.sample(range(10**7), accounts):
            body = bin_ + f"{account:07d}"
            expiry = f"{rng.randint(1, 12):02d}/{rng.randint(27, 32)}"
            yield body + luhn.check_digit(body), expiry


def write(name: str, folder: str = "data") -> None:
    bins, accounts, seed = DATASETS[name]
    Path(folder).mkdir(exist_ok=True)
    seen, valid, total = set(), 0, 0
    with open(f"{folder}/dataset_{name}.csv", "w", newline="") as f:
        out = csv.writer(f)
        out.writerow(["pan", "expiry", "synthetic", "seed"]
                     + (["role"] if name == "C" else []))
        for pan, expiry in generate(bins, accounts, seed):
            out.writerow([pan, expiry, "TRUE", seed]
                         + ([role_c(total)] if name == "C" else []))
            total += 1
            valid += luhn.is_valid(pan)
            seen.add(pan)
    print(f"Dataset {name}: {total} cards, {bins} BINs, seed {seed}, "
          f"Luhn-valid {valid}, duplicates {total - len(seen)}")


if __name__ == "__main__":
    for name in DATASETS:
        write(name)
