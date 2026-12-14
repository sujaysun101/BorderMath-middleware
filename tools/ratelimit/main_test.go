package main

import (
	"testing"
	"time"
)

func TestBucketExhaustsAndRefills(t *testing.T) {
	b := NewBucket(2, 1)
	now := time.Unix(1000, 0)
	if !b.Allow("k", now) || !b.Allow("k", now) {
		t.Fatal("first two requests should pass")
	}
	if b.Allow("k", now) {
		t.Fatal("third request should be rate limited")
	}
	if !b.Allow("k", now.Add(2*time.Second)) {
		t.Fatal("bucket should refill after 2s")
	}
	if !b.Allow("other", now) {
		t.Fatal("keys are independent")
	}
}

func TestHasRoleFailsClosed(t *testing.T) {
	if !HasRole("admin", "editor") || HasRole("viewer", "editor") {
		t.Fatal("hierarchy wrong")
	}
	if HasRole("superuser", "viewer") || HasRole("admin", "root") {
		t.Fatal("unknown roles must fail closed")
	}
}
