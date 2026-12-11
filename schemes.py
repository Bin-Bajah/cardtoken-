"""Token formats and request encryption for B1-B5 and P.

Security claim: DW-FF1 raises the FF1 domain from 10^4 to 10^7, which meets NIST's minimum domain size and defeats codebook attacks built from leaked card-token pairs. It does not prevent an attacker who can submit cards for tokenization and already knows the BIN and last four digits from trying the 10,000 possible middle digits. That threat is controlled by the per-merchant tweak, authentication and rate limiting, not by domain size.

Saha et al. (2025) do not specify a padding scheme; B1 is the unpadded (worst-case) reading of their design, B2 (RSA-OAEP) the best-practice reading.
"""
import secrets

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding

import ff1
import luhn

SCHEMES = ("B1", "B2", "B3", "B4", "B5", "P")
# ASSUMPTION to confirm: the brief gives no transport for B4 and B5.
RSA_BITS = {"B1": 2048, "B2": 2048, "B3": 3072, "B4": 2048, "B5": 2048}
OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),
                    algorithm=hashes.SHA256(), label=None)


def rsa_encrypt(scheme: str, public_key, payload: bytes) -> bytes:
    if scheme == "B1":  # VULNERABLE BASELINE: textbook RSA, no padding
        nums = public_key.public_numbers()
        c = pow(int.from_bytes(payload, "big"), nums.e, nums.n)
        return c.to_bytes(public_key.key_size // 8, "big")
    return public_key.encrypt(payload, OAEP)


def rsa_decrypt(scheme: str, private_key, ciphertext: bytes) -> bytes:
    if scheme == "B1":  # VULNERABLE BASELINE (CRT in plain Python)
        k = private_key.private_numbers()
        c = int.from_bytes(ciphertext, "big")
        m1, m2 = pow(c, k.dmp1, k.p), pow(c, k.dmq1, k.q)
        m = m2 + (k.iqmp * (m1 - m2) % k.p) * k.q
        return m.to_bytes((m.bit_length() + 7) // 8, "big")
    return private_key.decrypt(ciphertext, OAEP)


def random_token() -> str:
    return secrets.token_hex(16)


def b4_token(key: bytes, pan: str, reverse: bool = False) -> str:
    """VULNERABLE BASELINE: only 4 digits encrypted, tweak = BIN."""
    fn = ff1.decrypt if reverse else ff1.encrypt
    middle = fn(key, pan[:8].encode(), pan[8:12], allow_small_domain=True)
    return pan[:8] + middle + pan[12:]


def tweak(bin_: str, merchant_id: str, key_version: int) -> bytes:
    return f"{bin_}|{merchant_id}|{key_version}".encode()


def dw_tokenize(key: bytes, pan: str, merchant_id: str, key_version: int,
                policy: str = "luhn_invalid") -> str:
    if policy not in ("luhn_invalid", "luhn_valid"):
        raise ValueError("unknown Luhn policy")
    body = pan[:8] + ff1.encrypt(key, tweak(pan[:8], merchant_id, key_version),
                                 pan[8:15])
    check = luhn.check_digit(body)
    if policy == "luhn_invalid":
        check = str((int(check) + 1) % 10)
    return body + check


def dw_detokenize(key: bytes, token: str, merchant_id: str, key_version: int) -> str:
    body = token[:8] + ff1.decrypt(
        key, tweak(token[:8], merchant_id, key_version), token[8:15])
    return body + luhn.check_digit(body)
