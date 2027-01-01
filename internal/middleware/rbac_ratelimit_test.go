package middleware

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHasMinRoleFailClosed(t *testing.T) {
	if HasMinRole("unknown", "unknown") {
		t.Fatal("unknown roles must fail closed")
	}
	if HasMinRole("", "") {
		t.Fatal("empty roles must fail closed")
	}
	if HasMinRole("member", "nonexistent") {
		t.Fatal("unknown required role must fail closed")
	}
	if HasMinRole("superadmin", "admin") {
		t.Fatal("unmapped actual role must fail closed")
	}
	if !HasMinRole("admin", "member") {
		t.Fatal("admin should satisfy member")
	}
	if HasMinRole("viewer", "member") {
		t.Fatal("viewer must not satisfy member")
	}
}

func TestRequireRoleReturns403(t *testing.T) {
	called := false
	h := RequireRole("admin", func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	})
	req := httptest.NewRequest(http.MethodPost, "/members", nil)
	ctx := context.WithValue(req.Context(), tenantCtxKey, &TenantContext{UserID: "u1", TenantID: "t1", Role: "viewer"})
	rec := httptest.NewRecorder()
	h(rec, req.WithContext(ctx))
	if rec.Code != http.StatusForbidden || called {
		t.Fatalf("expected 403 and handler not called, got %d called=%v", rec.Code, called)
	}
}

func TestRateLimiterIgnoresSpoofedTenantHeader(t *testing.T) {
	rl := NewRateLimiter(1, 0)
	h := rl.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req1 := httptest.NewRequest(http.MethodGet, "/test", nil)
	req1.RemoteAddr = "203.0.113.10:12345"
	req1.Header.Set("X-Tenant-ID", "spoof-a")
	rec1 := httptest.NewRecorder()
	h.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusOK {
		t.Fatalf("first request should pass, got %d", rec1.Code)
	}

	req2 := httptest.NewRequest(http.MethodGet, "/test", nil)
	req2.RemoteAddr = "203.0.113.10:54321"
	req2.Header.Set("X-Tenant-ID", "spoof-b")
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusTooManyRequests {
		t.Fatalf("spoofed X-Tenant-ID must not bypass IP rate limit, got %d", rec2.Code)
	}
}

func TestSafeIdentifierRegex(t *testing.T) {
	for _, bad := range []string{"../admin", "t1/../../etc", "a b", ""} {
		if safeIdentifierRe.MatchString(bad) {
			t.Fatalf("identifier %q must be rejected", bad)
		}
	}
	for _, good := range []string{"tenant_01", "user-abc.123"} {
		if !safeIdentifierRe.MatchString(good) {
			t.Fatalf("identifier %q should be allowed", good)
		}
	}
}
