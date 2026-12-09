"""NIST FF1 sample vectors:
https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/FF1samples.pdf
"""
import pytest

import ff1

K128 = "2B7E151628AED2A6ABF7158809CF4F3C"
K192 = K128 + "EF4359D8D580AA4F"
K256 = K192 + "7F036D6F04FC6A94"
T10 = "39383736353433323130"
T36 = "3737373770717273373737"
P10 = "0123456789"
P36 = "0123456789abcdefghi"

VECTORS = [
    (K128, 10, "", P10, "2433477484"),
    (K128, 10, T10, P10, "6124200773"),
    (K128, 36, T36, P36, "a9tv40mll9kdu509eum"),
    (K192, 10, "", P10, "2830668132"),
    (K192, 10, T10, P10, "2496655549"),
    (K192, 36, T36, P36, "xbj3kv35jrawxv32ysr"),
    (K256, 10, "", P10, "6657667009"),
    (K256, 10, T10, P10, "1001623463"),
    (K256, 36, T36, P36, "xs8a0azh2avyalyzuwd"),
]


@pytest.mark.parametrize("key,radix,tweak,pt,ct", VECTORS,
                         ids=[f"sample{i}" for i in range(1, 10)])
def test_nist_vector(key, radix, tweak, pt, ct):
    k, t = bytes.fromhex(key), bytes.fromhex(tweak)
    assert ff1.encrypt(k, t, pt, radix) == ct
    assert ff1.decrypt(k, t, ct, radix) == pt


def test_small_domain_rejected():
    key = bytes(32)
    with pytest.raises(ValueError):
        ff1.encrypt(key, b"", "1234")
    ct = ff1.encrypt(key, b"", "1234", allow_small_domain=True)
    assert ff1.decrypt(key, b"", ct, allow_small_domain=True) == "1234"


def test_seven_digit_round_trip():
    key = bytes(32)
    for pt in ("0000000", "1234567", "9999999"):
        assert ff1.decrypt(key, b"t", ff1.encrypt(key, b"t", pt)) == pt
