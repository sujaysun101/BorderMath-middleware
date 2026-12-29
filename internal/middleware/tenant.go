package middleware

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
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

var safeIdentifierRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)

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

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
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
			writeJSONError(w, http.StatusUnauthorized, "unauthorized: "+err.Error())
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
				writeJSONError(w, http.StatusBadGateway, "failed to resolve user profile")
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
			writeJSONError(w, http.StatusUnauthorized, "unauthenticated")
			return
		}

		tenantID := r.Header.Get("X-Tenant-ID")
		if tenantID == "" {
			writeJSONError(w, http.StatusBadRequest, "missing X-Tenant-ID header")
			return
		}
		if !safeIdentifierRe.MatchString(tenantID) || !safeIdentifierRe.MatchString(p.UserID) {
			writeJSONError(w, http.StatusBadRequest, "invalid tenant or user identifier")
			return
		}

		role, err := m.resolveRole(tenantID, p.UserID)
		if err != nil {
			writeJSONError(w, http.StatusForbidden, "user does not belong to requested tenant")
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
	endpoint := m.cfg.DataServiceURL + "/internal/tenants/" + url.PathEscape(tenantID) + "/membership/" + url.PathEscape(userID)
	_, err := m.client.DoJSON(http.MethodGet, endpoint, proxy.ServiceIdentity{UserID: userID, TenantID: tenantID}, nil, &resp)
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
