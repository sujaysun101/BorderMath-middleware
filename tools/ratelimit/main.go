package main

import (
	"fmt"
	"sync"
	"time"
)

// Bucket is a per-key token bucket.
type Bucket struct {
	mu     sync.Mutex
	tokens map[string]float64
	last   map[string]time.Time
	Cap    float64
	Refill float64 // tokens per second
}

func NewBucket(capacity, refillPerSecond float64) *Bucket {
	return &Bucket{tokens: map[string]float64{}, last: map[string]time.Time{}, Cap: capacity, Refill: refillPerSecond}
}

// Allow consumes one token for key at time now; false means respond 429.
func (b *Bucket) Allow(key string, now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, ok := b.tokens[key]; !ok {
		b.tokens[key] = b.Cap
		b.last[key] = now
	}
	elapsed := now.Sub(b.last[key]).Seconds()
	if elapsed > 0 {
		b.tokens[key] += elapsed * b.Refill
		if b.tokens[key] > b.Cap {
			b.tokens[key] = b.Cap
		}
		b.last[key] = now
	}
	if b.tokens[key] >= 1 {
		b.tokens[key]--
		return true
	}
	return false
}

var roleRank = map[string]int{"viewer": 1, "editor": 2, "admin": 3}

// HasRole reports whether role meets the required minimum; unknown roles fail closed.
func HasRole(role, required string) bool {
	r, ok1 := roleRank[role]
	q, ok2 := roleRank[required]
	return ok1 && ok2 && r >= q
}

func main() {
	b := NewBucket(3, 1)
	now := time.Now()
	for i := 0; i < 5; i++ {
		fmt.Println(i, b.Allow("demo", now))
	}
	fmt.Println("editor can view:", HasRole("editor", "viewer"))
}
