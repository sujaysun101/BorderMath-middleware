"""Standard HTTP rate-limit header helper built on SlidingWindowCounter."""
from __future__ import annotations

import math

from tools.rate_window import SlidingWindowCounter


def evaluate_rate_limit(counter: SlidingWindowCounter, key: str, now: float) -> tuple[bool, dict[str, str]]:
    """Check and record one request, returning (allowed, standard HTTP headers)."""
    allowed = counter.allow(key, now)
    used = counter.count(key, now)
    remaining = max(0, counter.limit - used)
    headers = {
        "X-RateLimit-Limit": str(counter.limit),
        "X-RateLimit-Remaining": str(remaining),
    }
    if not allowed:
        retry = max(1, math.ceil(counter.retry_after(key, now)))
        headers["Retry-After"] = str(retry)
    return allowed, headers
