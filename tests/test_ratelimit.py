from ratelimit import RateLimiter


def test_100_per_minute_per_merchant():
    now = [0.0]
    limiter = RateLimiter({"tokenize": 100}, clock=lambda: now[0])
    assert all(limiter.allow("tokenize", "M1") for _ in range(100))
    assert not limiter.allow("tokenize", "M1")
    assert limiter.allow("tokenize", "M2")  # each merchant has its own window
    now[0] = 59.9
    assert not limiter.allow("tokenize", "M1")
    now[0] = 60.0
    assert limiter.allow("tokenize", "M1")


def test_limit_zero_is_off():
    limiter = RateLimiter({"tokenize": 0})
    assert all(limiter.allow("tokenize", "M1") for _ in range(1000))
