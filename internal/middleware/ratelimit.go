package middleware

import (
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"
)

type bucket struct {
	tokens     float64
	lastRefill time.Time
}

const maxRateLimitBuckets = 10000
const staleBucketTTL = 10 * time.Minute

type RateLimiter struct {
	mu       sync.Mutex
	buckets  map[string]*bucket
	capacity float64
	ratePerS float64
}

func NewRateLimiter(capacity int, refillPerSecond float64) *RateLimiter {
	return &RateLimiter{
		buckets:  make(map[string]*bucket),
		capacity: float64(capacity),
		ratePerS: refillPerSecond,
	}
}

func (rl *RateLimiter) pruneLocked(now time.Time) {
	for k, b := range rl.buckets {
		if now.Sub(b.lastRefill) > staleBucketTTL {
			delete(rl.buckets, k)
		}
	}
	if len(rl.buckets) >= maxRateLimitBuckets {
		// Evict oldest entries if cardinality still hits the cap.
		var oldestKey string
		var oldestTime time.Time
		for k, b := range rl.buckets {
			if oldestKey == "" || b.lastRefill.Before(oldestTime) {
				oldestKey = k
				oldestTime = b.lastRefill
			}
		}
		if oldestKey != "" {
			delete(rl.buckets, oldestKey)
		}
	}
}

func (rl *RateLimiter) Allow(key string) (bool, int) {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := time.Now()
	b, ok := rl.buckets[key]
	if !ok {
		if len(rl.buckets) >= maxRateLimitBuckets {
			rl.pruneLocked(now)
		}
		b = &bucket{tokens: rl.capacity, lastRefill: now}
		rl.buckets[key] = b
	}

	elapsed := now.Sub(b.lastRefill).Seconds()
	b.tokens = minFloat(rl.capacity, b.tokens+elapsed*rl.ratePerS)
	b.lastRefill = now

	if b.tokens < 1.0 {
		return false, 0
	}
	b.tokens -= 1.0
	return true, int(b.tokens)
}

func clientKey(r *http.Request) string {
	// Only trust TenantID after RequireTenant has verified membership.
	if tc := GetTenantContext(r.Context()); tc != nil && tc.TenantID != "" {
		return "tenant:" + tc.TenantID
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil && host != "" {
		return "ip:" + host
	}
	return "ip:" + r.RemoteAddr
}

func (rl *RateLimiter) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := clientKey(r)
		allowed, remaining := rl.Allow(key)
		w.Header().Set("X-RateLimit-Limit", strconv.Itoa(int(rl.capacity)))
		w.Header().Set("X-RateLimit-Remaining", strconv.Itoa(remaining))
		if !allowed {
			retryAfter := 1
			if rl.ratePerS > 0 {
				retryAfter = int(1.0/rl.ratePerS) + 1
			}
			w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":"rate limit exceeded"}`))
			return
		}
		next.ServeHTTP(w, r)
	})
}

func minFloat(a, b float64) float64 {
	if a < b {
		return a
	}
	return b
}
