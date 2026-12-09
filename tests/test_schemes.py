import os

import cardgen
import luhn
import schemes


def test_cards_are_valid_and_unique():
    cards = [p for p, _ in cardgen.generate(2, 500, 42)]
    assert all(luhn.is_valid(p) for p in cards) and len(set(cards)) == 1000


def test_dw_ff1_round_trip_and_policy():
    key = os.urandom(32)
    for pan, _ in cardgen.generate(2, 100, 1):
        for policy, valid in (("luhn_invalid", False), ("luhn_valid", True)):
            token = schemes.dw_tokenize(key, pan, "M1", 1, policy)
            assert token[:8] == pan[:8] and luhn.is_valid(token) is valid
            assert schemes.dw_detokenize(key, token, "M1", 1) == pan


def test_b4_round_trip():
    key = os.urandom(32)
    pan, _ = next(cardgen.generate(1, 1, 1))
    token = schemes.b4_token(key, pan)
    assert token[:8] == pan[:8] and token[12:] == pan[12:]
    assert schemes.b4_token(key, token, reverse=True) == pan
