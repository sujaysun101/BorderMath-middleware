package proxy

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestForwardReturnsValidJSONOnUpstreamTimeout(t *testing.T) {
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(150 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer slow.Close()

	client := NewClientWithTimeout("test-secret", 30*time.Millisecond)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/fx/rates", nil)
	rec := httptest.NewRecorder()

	client.Forward(rec, req, slow.URL+"/api/v1/fx/rates", ServiceIdentity{
		UserID:   "u1",
		TenantID: "t1",
		Role:     "member",
		Email:    "user@example.com",
	})

	if rec.Code != http.StatusBadGateway {
		t.Fatalf("expected status 502, got %d", rec.Code)
	}
	var payload map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("expected valid JSON error body, got %q: %v", rec.Body.String(), err)
	}
	if payload["error"] == "" {
		t.Fatalf("expected non-empty error message")
	}
}

func TestSignRequestSetsHeadersAndSignature(t *testing.T) {
	client := NewClient("secret-key")
	req := httptest.NewRequest(http.MethodGet, "http://example.internal/api/v1/profile", nil)
	client.SignRequest(req, ServiceIdentity{
		UserID:   "user-1",
		TenantID: "tenant-1",
		Role:     "admin",
		Email:    "admin@example.com",
	})

	for _, hdr := range []string{"X-User-ID", "X-Tenant-ID", "X-Tenant-Role", "X-User-Email", "X-Internal-Timestamp", "X-Internal-Signature"} {
		if req.Header.Get(hdr) == "" {
			t.Fatalf("expected header %s to be set", hdr)
		}
	}
}
