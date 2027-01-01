import sys
import unittest

sys.path.insert(0, "tools")
from rate_headers import evaluate_rate_limit
from rate_window import SlidingWindowCounter


class TestRateHeaders(unittest.TestCase):
    def test_headers_allow_then_throttle_with_retry_after(self):
        counter = SlidingWindowCounter(limit=2, window_seconds=10)
        ok1, h1 = evaluate_rate_limit(counter, "tenant-a", 100.0)
        self.assertTrue(ok1)
        self.assertEqual(h1["X-RateLimit-Limit"], "2")
        self.assertEqual(h1["X-RateLimit-Remaining"], "1")
        self.assertNotIn("Retry-After", h1)

        ok2, h2 = evaluate_rate_limit(counter, "tenant-a", 101.0)
        self.assertTrue(ok2)
        self.assertEqual(h2["X-RateLimit-Remaining"], "0")

        ok3, h3 = evaluate_rate_limit(counter, "tenant-a", 102.0)
        self.assertFalse(ok3)
        self.assertEqual(h3["X-RateLimit-Remaining"], "0")
        self.assertEqual(h3["Retry-After"], "8")

        ok4, h4 = evaluate_rate_limit(counter, "tenant-a", 111.0)
        self.assertTrue(ok4)
        self.assertEqual(h4["X-RateLimit-Remaining"], "1")


if __name__ == "__main__":
    unittest.main()
