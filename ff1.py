"""FF1 format-preserving encryption (NIST SP 800-38G) over AES."""
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

ALPHABET = "0123456789abcdefghijklmnopqrstuvwxyz"
MIN_DOMAIN = 1_000_000


def _num(s: str, radix: int) -> int:
    n = 0
    for ch in s:
        n = n * radix + ALPHABET.index(ch)
    return n


def _str(n: int, radix: int, length: int) -> str:
    out = []
    for _ in range(length):
        n, r = divmod(n, radix)
        out.append(ALPHABET[r])
    return "".join(reversed(out))


def _ff1(key, tweak, text, radix, decrypt, allow_small_domain):
    n, t = len(text), len(tweak)
    if not 2 <= radix <= 36:
        raise ValueError("radix must be 2 to 36")
    if n < 2 or any(c not in ALPHABET[:radix] for c in text):
        raise ValueError("invalid input string")
    if radix**n < MIN_DOMAIN and not allow_small_domain:
        raise ValueError("domain is below 1,000,000")

    aes = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    u = n // 2
    v = n - u
    a, b_str = text[:u], text[u:]
    b = ((radix**v - 1).bit_length() + 7) // 8
    d = 4 * ((b + 3) // 4) + 4
    p = (bytes([1, 2, 1]) + radix.to_bytes(3, "big") + bytes([10, u % 256])
         + n.to_bytes(4, "big") + t.to_bytes(4, "big"))

    for i in (reversed(range(10)) if decrypt else range(10)):
        half = a if decrypt else b_str
        q = (tweak + bytes((-t - b - 1) % 16) + bytes([i])
             + _num(half, radix).to_bytes(b, "big"))
        # PRF: AES-CBC-MAC of P || Q
        r = bytes(16)
        data = p + q
        for j in range(0, len(data), 16):
            r = aes.update(bytes(x ^ y for x, y in zip(r, data[j:j + 16])))
        s = r
        for j in range(1, (d + 15) // 16):
            s += aes.update(bytes(x ^ y for x, y in zip(r, j.to_bytes(16, "big"))))
        y = int.from_bytes(s[:d], "big")
        m = u if i % 2 == 0 else v
        if decrypt:
            c = (_num(b_str, radix) - y) % radix**m
            b_str, a = a, _str(c, radix, m)
        else:
            c = (_num(a, radix) + y) % radix**m
            a, b_str = b_str, _str(c, radix, m)
    return a + b_str


def encrypt(key: bytes, tweak: bytes, plaintext: str, radix: int = 10,
            allow_small_domain: bool = False) -> str:
    """allow_small_domain is only for the vulnerable baseline B4."""
    return _ff1(key, tweak, plaintext, radix, False, allow_small_domain)


def decrypt(key: bytes, tweak: bytes, ciphertext: str, radix: int = 10,
            allow_small_domain: bool = False) -> str:
    return _ff1(key, tweak, ciphertext, radix, True, allow_small_domain)
