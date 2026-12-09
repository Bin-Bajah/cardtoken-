import itertools
import os

import pytest

import luhn
import shamir


def test_luhn():
    assert luhn.check_digit("7992739871") == "3"
    assert luhn.is_valid("4111111111111111")
    assert not luhn.is_valid("4111111111111112")


def test_any_two_shares_rebuild():
    secret = os.urandom(32)
    for pair in itertools.combinations(shamir.split(secret), 2):
        assert shamir.rebuild(list(pair)) == secret


def test_one_share_is_not_enough():
    share = shamir.split(os.urandom(32))[0]
    with pytest.raises(ValueError):
        shamir.rebuild([share])
    with pytest.raises(ValueError):
        shamir.rebuild([share, share])
