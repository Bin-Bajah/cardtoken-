"""Luhn check digit."""


def check_digit(body: str) -> str:
    """Return the digit that makes body + digit pass the Luhn check."""
    if not (body.isascii() and body.isdigit()):
        raise ValueError("digits only")
    total = 0
    for i, ch in enumerate(reversed(body)):
        d = int(ch)
        if i % 2 == 0:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return str((10 - total % 10) % 10)


def is_valid(number: str) -> bool:
    return len(number) > 1 and check_digit(number[:-1]) == number[-1]
