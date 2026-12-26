import sys; sys.path.insert(0, "tools")
import pytest
from rate_window import SlidingWindowCounter
def test_allow_until_limit():
    c = SlidingWindowCounter(2, 60)
    assert c.allow("u1", 100) is True
    assert c.allow("u1", 110) is True
    assert c.allow("u1", 120) is False
    assert c.count("u1", 120) == 2
def test_window_slides():
    c = SlidingWindowCounter(2, 60)
    c.allow("u1", 100); c.allow("u1", 110)
    assert c.allow("u1", 161) is True
    assert c.count("u1", 161) == 2
def test_retry_after_and_keys_and_reset():
    c = SlidingWindowCounter(1, 60)
    c.allow("u1", 100)
    assert c.retry_after("u1", 130) == 30.0
    assert c.retry_after("u2", 130) == 0.0
    assert c.allow("u2", 130) is True
    c.reset("u1")
    assert c.count("u1", 130) == 0
def test_invalid_config():
    with pytest.raises(ValueError):
        SlidingWindowCounter(0, 60)
