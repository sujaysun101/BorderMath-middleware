package middleware

import (
	"context"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/sujaysun101/BorderMath-middleware/internal/auth"
	"github.com/sujaysun101/BorderMath-middleware/internal/config"
	"github.com/sujaysun101/BorderMath-middleware/internal/proxy"
)

type ctxKey string

const (
	principalKey ctxKey = "principal"
	tenantCtxKey ctxKey = "tenant_ctx"
)

type TenantContext struct {
	UserID   string
	TenantID string
	Role     string
	Email    string
}

type cachedMembership struct {
	role      string
	expiresAt time.Time
}

type AuthTenantMiddleware struct {
	cfg      *config.Config
	verifier *auth.Verifier
	client   *proxy.Client
	mu       sync.RWMutex
	cache    map[string]cachedMembership
}

func NewAuthTenantMiddleware(cfg *config.Config, verifier *auth.Verifier, client *proxy.Client) *AuthTenantMiddleware {
	return &AuthTenantMiddleware{
		cfg:      cfg,
		verifier: verifier,
		client:   client,
		cache:    make(map[string]cachedMembership),
	}
}

func (m *AuthTenantMiddleware) InvalidateCache(tenantID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cache = make(map[string]cachedMembership)
}

func GetPrincipal(ctx context.Context) *auth.Principal {
	p, _ := ctx.Value(principalKey).(*auth.Principal)
	return p
}

func GetTenantContext(ctx context.Context) *TenantContext {
	tc, _ := ctx.Value(tenantCtxKey).(*TenantContext)
	return tc
}

type bootstrapResponse struct {
	User struct {
		ID          string `json:"id"`
		Email       string `json:"email"`
		DisplayName string `json:"display_name"`
	} `json:"user"`
	Tenants []struct {
		ID   string `json:"id"`
		Name string `json:"name"`
		Role string `json:"role"`
	} `json:"tenants"`
}

type membershipResponse struct {
	TenantID string `json:"tenant_id"`
	UserID   string `json:"user_id"`
	Role     string `json:"role"`
	Status   string `json:"status"`
}

// RequireAuth validates the Bearer JWT (Microsoft Entra ID or Dev JWT) and ensures the user exists in Data Service.
func (m *AuthTenantMiddleware) RequireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, err := m.verifier.VerifyBearer(r.Header.Get("Authorization"))
		if err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(fmt.Sprintf(`{"error":"unauthorized: %s"}`, err.Error())))
			return
		}

		// If token came from Microsoft Entra ID (no internal UserID yet), bootstrap/resolve internal UserID
		if p.UserID == "" {
			var boot bootstrapResponse
			_, err := m.client.DoJSON(
				http.MethodPost,
				m.cfg.DataServiceURL+"/internal/auth/bootstrap",
				proxy.ServiceIdentity{Email: p.Email},
				map[string]any{
					"azure_oid":       p.AzureOID,
					"email":           p.Email,
					"display_name":    p.DisplayName,
					"azure_tenant_id": p.AzureTenantID,
				},
				&boot,
			)
			if err != nil {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadGateway)
				_, _ = w.Write([]byte(`{"error":"failed to resolve user profile"}`))
				return
			}
			p.UserID = boot.User.ID
		}

		ctx := context.WithValue(r.Context(), principalKey, p)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// RequireTenant verifies X-Tenant-ID membership and attaches TenantContext (UserID, TenantID, Role).
func (m *AuthTenantMiddleware) RequireTenant(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := GetPrincipal(r.Context())
		if p == nil {
			http.Error(w, `{"error":"unauthenticated"}`, http.StatusUnauthorized)
			return
		}

		tenantID := r.Header.Get("X-Tenant-ID")
		if tenantID == "" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"missing X-Tenant-ID header"}`))
			return
		}

		role, err := m.resolveRole(tenantID, p.UserID)
		if err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"user does not belong to requested tenant"}`))
			return
		}

		tc := &TenantContext{
			UserID:   p.UserID,
			TenantID: tenantID,
			Role:     role,
			Email:    p.Email,
		}
		ctx := context.WithValue(r.Context(), tenantCtxKey, tc)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (m *AuthTenantMiddleware) resolveRole(tenantID, userID string) (string, error) {
	cacheKey := tenantID + ":" + userID
	m.mu.RLock()
	if c, ok := m.cache[cacheKey]; ok && time.Now().Before(c.expiresAt) {
		m.mu.RUnlock()
		return c.role, nil
	}
	m.mu.RUnlock()

	var resp membershipResponse
	url := fmt.Sprintf("%s/internal/tenants/%s/membership/%s", m.cfg.DataServiceURL, tenantID, userID)
	_, err := m.client.DoJSON(http.MethodGet, url, proxy.ServiceIdentity{UserID: userID, TenantID: tenantID}, nil, &resp)
	if err != nil {
		return "", err
	}

	m.mu.Lock()
	m.cache[cacheKey] = cachedMembership{
		role:      resp.Role,
		expiresAt: time.Now().Add(30 * time.Second),
	}
	m.mu.Unlock()
	return resp.Role, nil
}
