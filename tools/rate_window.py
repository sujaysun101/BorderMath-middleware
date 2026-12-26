"""Sliding-window rate limit counter logic (pure, clock passed in)."""
class SlidingWindowCounter:
    def __init__(self, limit, window_seconds):
        if int(limit) <= 0:
            raise ValueError("limit must be positive")
        if float(window_seconds) <= 0:
            raise ValueError("window_seconds must be positive")
        self.limit = int(limit)
        self.window = float(window_seconds)
        self._events = {}
    def _prune(self, key, now):
        cutoff = float(now) - self.window
        kept = [t for t in self._events.get(key, []) if t > cutoff]
        self._events[key] = kept
        return kept
    def count(self, key, now):
        return len(self._prune(key, now))
    def allow(self, key, now):
        """Record an event and return True when under the limit; return False (and record nothing) at the limit."""
        kept = self._prune(key, now)
        if len(kept) >= self.limit:
            return False
        kept.append(float(now))
        self._events[key] = kept
        return True
    def retry_after(self, key, now):
        """Seconds until the oldest in-window event expires; 0.0 when a slot is free."""
        kept = self._prune(key, now)
        if len(kept) < self.limit:
            return 0.0
        return round(min(kept) + self.window - float(now), 3)
    def reset(self, key=None):
        if key is None:
            self._events.clear()
        else:
            self._events.pop(key, None)
