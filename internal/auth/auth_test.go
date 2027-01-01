package auth

import (
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/sujaysun101/BorderMath-middleware/internal/config"
)

func testCfg(mode string) *config.Config {
	return &config.Config{
		AuthMode:     mode,
		DevJWTSecret: "unit-test-secret-key-at-least-32-chars!!",
	}
}

func TestVerifyBearerDevTokenRoundTrip(t *testing.T) {
	v := NewVerifier(testCfg("dev"))
	tok, err := v.IssueDevToken("u-123", "USER@Example.com", "Test User")
	if err != nil {
		t.Fatalf("IssueDevToken failed: %v", err)
	}
	p, err := v.VerifyBearer("Bearer " + tok)
	if err != nil {
		t.Fatalf("VerifyBearer failed: %v", err)
	}
	if p.UserID != "u-123" || p.Email != "user@example.com" || p.Provider != "dev" {
		t.Fatalf("unexpected principal: %+v", p)
	}
}

func TestVerifyBearerRejectsWrongIssuerAudienceAndAlg(t *testing.T) {
	cfg := testCfg("dev")
	v := NewVerifier(cfg)

	badIss := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"sub": "u1", "email": "a@b.com", "iss": "evil", "aud": "bordermath-api",
		"exp": time.Now().Add(time.Hour).Unix(),
	})
	rawIss, _ := badIss.SignedString([]byte(cfg.DevJWTSecret))
	if _, err := v.VerifyBearer("Bearer " + rawIss); err == nil {
		t.Fatal("expected issuer mismatch rejection")
	}

	badAud := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"sub": "u1", "email": "a@b.com", "iss": "bordermath-dev-auth", "aud": "other-api",
		"exp": time.Now().Add(time.Hour).Unix(),
	})
	rawAud, _ := badAud.SignedString([]byte(cfg.DevJWTSecret))
	if _, err := v.VerifyBearer("Bearer " + rawAud); err == nil {
		t.Fatal("expected audience mismatch rejection")
	}

	noneTok := jwt.NewWithClaims(jwt.SigningMethodNone, jwt.MapClaims{
		"sub": "u1", "email": "a@b.com",
	})
	rawNone, _ := noneTok.SignedString(jwt.UnsafeAllowNoneSignatureType)
	if _, err := v.VerifyBearer("Bearer " + rawNone); err == nil {
		t.Fatal("expected alg=none rejection")
	}
}

func TestVerifyBearerRejectsMissingAndDisabledDevAuth(t *testing.T) {
	v := NewVerifier(testCfg("azure"))
	if _, err := v.VerifyBearer(""); err == nil {
		t.Fatal("expected missing bearer error")
	}
	devToken, _ := NewVerifier(testCfg("dev")).IssueDevToken("u1", "a@b.com", "A")
	if _, err := v.VerifyBearer("Bearer " + devToken); err == nil {
		t.Fatal("expected dev token rejected when AuthMode=azure")
	}
}
