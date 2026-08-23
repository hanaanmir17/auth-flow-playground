import time

from app.rate_limit import RateLimiter


def test_allows_requests_under_the_threshold():
    limiter = RateLimiter(max_attempts=5, window_seconds=60)
    for _ in range(5):
        assert limiter.hit("1.2.3.4") is True


def test_blocks_the_request_that_exceeds_the_threshold():
    limiter = RateLimiter(max_attempts=3, window_seconds=60)
    for _ in range(3):
        assert limiter.hit("1.2.3.4") is True
    assert limiter.hit("1.2.3.4") is False


def test_is_allowed_reflects_current_capacity_without_consuming_it():
    limiter = RateLimiter(max_attempts=1, window_seconds=60)
    assert limiter.is_allowed("1.2.3.4") is True
    # is_allowed must not itself consume capacity.
    assert limiter.is_allowed("1.2.3.4") is True
    limiter.hit("1.2.3.4")
    assert limiter.is_allowed("1.2.3.4") is False


def test_allows_again_after_the_window_resets():
    limiter = RateLimiter(max_attempts=2, window_seconds=1)
    assert limiter.hit("1.2.3.4") is True
    assert limiter.hit("1.2.3.4") is True
    assert limiter.hit("1.2.3.4") is False
    time.sleep(1.2)
    assert limiter.hit("1.2.3.4") is True


def test_different_keys_are_tracked_independently():
    limiter = RateLimiter(max_attempts=1, window_seconds=60)
    assert limiter.hit("ip-a") is True
    assert limiter.hit("ip-b") is True
    assert limiter.hit("ip-a") is False
    assert limiter.hit("ip-b") is False


def test_reset_clears_a_single_key():
    limiter = RateLimiter(max_attempts=1, window_seconds=60)
    limiter.hit("ip-a")
    assert limiter.hit("ip-a") is False
    limiter.reset("ip-a")
    assert limiter.hit("ip-a") is True


def test_reset_with_no_key_clears_everything():
    limiter = RateLimiter(max_attempts=1, window_seconds=60)
    limiter.hit("ip-a")
    limiter.hit("ip-b")
    limiter.reset()
    assert limiter.hit("ip-a") is True
    assert limiter.hit("ip-b") is True


def test_remaining_seconds_is_zero_with_no_attempts():
    limiter = RateLimiter(max_attempts=5, window_seconds=60)
    assert limiter.remaining_seconds("ip-a") == 0


def test_remaining_seconds_is_positive_after_hitting_limit():
    limiter = RateLimiter(max_attempts=1, window_seconds=60)
    limiter.hit("ip-a")
    assert limiter.remaining_seconds("ip-a") > 0
