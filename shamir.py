"""Shamir t-of-n secret sharing over the prime field 2^521 - 1."""
import secrets

PRIME = 2**521 - 1
SECRET_LEN = 32


def split(secret: bytes, t: int = 2, n: int = 3) -> list[tuple[int, int]]:
    if len(secret) != SECRET_LEN:
        raise ValueError("secret must be 32 bytes")
    if not 2 <= t <= n:
        raise ValueError("need 2 <= t <= n")
    coeffs = [int.from_bytes(secret, "big")]
    coeffs += [secrets.randbelow(PRIME) for _ in range(t - 1)]
    return [(x, sum(c * pow(x, k, PRIME) for k, c in enumerate(coeffs)) % PRIME)
            for x in range(1, n + 1)]


def rebuild(shares: list[tuple[int, int]], t: int = 2) -> bytes:
    if len({x for x, _ in shares}) < t:
        raise ValueError(f"need at least {t} different shares")
    points = list(dict(shares).items())[:t]
    secret = 0
    for xi, yi in points:
        num = den = 1
        for xj, _ in points:
            if xj != xi:
                num = num * -xj % PRIME
                den = den * (xi - xj) % PRIME
        secret = (secret + yi * num * pow(den, -1, PRIME)) % PRIME
    return secret.to_bytes(SECRET_LEN, "big")
