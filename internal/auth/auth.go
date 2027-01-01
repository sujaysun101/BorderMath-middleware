package auth

import (
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/sujaysun101/BorderMath-middleware/internal/config"
)

type Principal struct {
	UserID        string `json:"user_id"`
	AzureOID      string `json:"azure_oid,omitempty"`
	AzureTenantID string `json:"azure_tenant_id,omitempty"`
	Email         string `json:"email"`
	DisplayName   string `json:"display_name"`
	Provider      string `json:"provider"` // "azure_entra" | "dev"
}

type jwksResponse struct {
	Keys []jwkKey `json:"keys"`
}

type jwkKey struct {
	Kid string `json:"kid"`
	Kty string `json:"kty"`
	N   string `json:"n"`
	E   string `json:"e"`
}

type Verifier struct {
	cfg       *config.Config
	mu        sync.RWMutex
	keys      map[string]*rsa.PublicKey
	fetchedAt time.Time
}

func NewVerifier(cfg *config.Config) *Verifier {
	return &Verifier{
		cfg:  cfg,
		keys: make(map[string]*rsa.PublicKey),
	}
}

func (v *Verifier) IssueDevToken(userID, email, displayName string) (string, error) {
	claims := jwt.MapClaims{
		"sub":  userID,
		"email": email,
		"name": displayName,
		"iss":  "bordermath-dev-auth",
		"aud":  "bordermath-api",
		"iat":  time.Now().Unix(),
		"exp":  time.Now().Add(24 * time.Hour).Unix(),
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return token.SignedString([]byte(v.cfg.DevJWTSecret))
}

func (v *Verifier) VerifyBearer(authHeader string) (*Principal, error) {
	if !strings.HasPrefix(strings.ToLower(authHeader), "bearer ") {
		return nil, errors.New("missing bearer token")
	}
	raw := strings.TrimSpace(authHeader[7:])
	if raw == "" {
		return nil, errors.New("empty bearer token")
	}

	// Inspect unverified header to route RS256 (Microsoft Entra ID) vs HS256 (Local Dev)
	parser := jwt.NewParser()
	unverified, _, err := parser.ParseUnverified(raw, jwt.MapClaims{})
	if err != nil {
		return nil, fmt.Errorf("malformed jwt: %w", err)
	}

	alg, _ := unverified.Header["alg"].(string)
	switch alg {
	case "RS256":
		if !v.cfg.AzureEnabled() {
			return nil, errors.New("microsoft entra id is not configured on gateway")
		}
		return v.verifyAzureEntraToken(raw)
	case "HS256":
		if !v.cfg.DevAuthEnabled() {
			return nil, errors.New("dev tokens are disabled; sign in with microsoft entra id")
		}
		return v.verifyDevToken(raw)
	default:
		return nil, fmt.Errorf("unsupported jwt algorithm: %s", alg)
	}
}

func (v *Verifier) verifyDevToken(raw string) (*Principal, error) {
	token, err := jwt.Parse(raw, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, errors.New("unexpected signing method")
		}
		return []byte(v.cfg.DevJWTSecret), nil
	},
		jwt.WithValidMethods([]string{"HS256"}),
		jwt.WithIssuer("bordermath-dev-auth"),
		jwt.WithAudience("bordermath-api"),
	)
	if err != nil || !token.Valid {
		return nil, fmt.Errorf("invalid dev token: %w", err)
	}
	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok {
		return nil, errors.New("invalid claims")
	}
	sub, _ := claims["sub"].(string)
	email, _ := claims["email"].(string)
	name, _ := claims["name"].(string)
	if email == "" {
		return nil, errors.New("token missing email")
	}
	return &Principal{
		UserID:      sub,
		Email:       strings.ToLower(email),
		DisplayName: name,
		Provider:    "dev",
	}, nil
}

func (v *Verifier) verifyAzureEntraToken(raw string) (*Principal, error) {
	token, err := jwt.Parse(raw, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodRSA); !ok {
			return nil, errors.New("unexpected signing method for Entra ID")
		}
		kid, _ := t.Header["kid"].(string)
		if kid == "" {
			return nil, errors.New("token missing kid header")
		}
		return v.getAzurePublicKey(kid)
	}, jwt.WithValidMethods([]string{"RS256"}))
	if err != nil || !token.Valid {
		return nil, fmt.Errorf("invalid entra id token: %w", err)
	}

	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok {
		return nil, errors.New("invalid entra claims")
	}

	// Verify audience matches configured Azure Client ID / Audience
	aud, _ := claims["aud"].(string)
	allowedAuds := []string{v.cfg.AzureClientID, v.cfg.AzureAudience, "api://" + v.cfg.AzureClientID}
	audOK := false
	for _, a := range allowedAuds {
		if a != "" && aud == a {
			audOK = true
			break
		}
	}
	if !audOK {
		return nil, fmt.Errorf("token audience mismatch: %s", aud)
	}

	oid, _ := claims["oid"].(string)
	if oid == "" {
		oid, _ = claims["sub"].(string)
	}
	tid, _ := claims["tid"].(string)
	iss, _ := claims["iss"].(string)
	if v.cfg.AzureTenantID != "" && v.cfg.AzureTenantID != "common" {
		expectedIss := fmt.Sprintf("https://login.microsoftonline.com/%s/v2.0", v.cfg.AzureTenantID)
		if tid != v.cfg.AzureTenantID || iss != expectedIss {
			return nil, errors.New("entra token tenant/issuer mismatch")
		}
	} else if !strings.HasPrefix(iss, "https://login.microsoftonline.com/") || !strings.HasSuffix(iss, "/v2.0") {
		return nil, errors.New("entra token issuer mismatch")
	}
	email := firstNonEmpty(
		stringClaim(claims, "preferred_username"),
		stringClaim(claims, "email"),
		stringClaim(claims, "upn"),
	)
	name := firstNonEmpty(stringClaim(claims, "name"), email)
	if email == "" {
		return nil, errors.New("entra token missing email/preferred_username claim")
	}

	return &Principal{
		AzureOID:      oid,
		AzureTenantID: tid,
		Email:         strings.ToLower(email),
		DisplayName:   name,
		Provider:      "azure_entra",
	}, nil
}

func (v *Verifier) getAzurePublicKey(kid string) (*rsa.PublicKey, error) {
	v.mu.RLock()
	if key, ok := v.keys[kid]; ok && time.Since(v.fetchedAt) < 12*time.Hour {
		v.mu.RUnlock()
		return key, nil
	}
	v.mu.RUnlock()

	if err := v.refreshAzureJWKS(); err != nil {
		return nil, err
	}

	v.mu.RLock()
	defer v.mu.RUnlock()
	key, ok := v.keys[kid]
	if !ok {
		return nil, fmt.Errorf("signing key %s not found in Entra ID JWKS", kid)
	}
	return key, nil
}

func (v *Verifier) refreshAzureJWKS() error {
	tenant := v.cfg.AzureTenantID
	if tenant == "" {
		tenant = "common"
	}
	jwksURL := fmt.Sprintf("https://login.microsoftonline.com/%s/discovery/v2.0/keys", tenant)
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get(jwksURL)
	if err != nil {
		return fmt.Errorf("failed to fetch Entra ID JWKS: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("Entra ID JWKS endpoint returned HTTP %d", resp.StatusCode)
	}

	var payload jwksResponse
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return fmt.Errorf("failed to decode Entra ID JWKS: %w", err)
	}

	parsed := make(map[string]*rsa.PublicKey)
	for _, k := range payload.Keys {
		if k.Kty != "RSA" || k.N == "" || k.E == "" {
			continue
		}
		pub, err := parseRSAPublicKey(k.N, k.E)
		if err == nil {
			parsed[k.Kid] = pub
		}
	}

	v.mu.Lock()
	v.keys = parsed
	v.fetchedAt = time.Now()
	v.mu.Unlock()
	return nil
}

func parseRSAPublicKey(nStr, eStr string) (*rsa.PublicKey, error) {
	nBytes, err := base64.RawURLEncoding.DecodeString(nStr)
	if err != nil {
		return nil, err
	}
	eBytes, err := base64.RawURLEncoding.DecodeString(eStr)
	if err != nil {
		return nil, err
	}
	n := new(big.Int).SetBytes(nBytes)
	e := 0
	for _, b := range eBytes {
		e = e<<8 + int(b)
	}
	return &rsa.PublicKey{N: n, E: e}, nil
}

func stringClaim(c jwt.MapClaims, key string) string {
	s, _ := c[key].(string)
	return s
}

func firstNonEmpty(vals ...string) string {
	for _, s := range vals {
		if strings.TrimSpace(s) != "" {
			return s
		}
	}
	return ""
}
