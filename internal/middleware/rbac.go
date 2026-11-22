package middleware

import "net/http"

var roleRank = map[string]int{
	"viewer": 1,
	"member": 2,
	"admin":  3,
	"owner":  4,
}

func HasMinRole(actualRole, requiredRole string) bool {
	return roleRank[actualRole] >= roleRank[requiredRole]
}

func RequireRole(minRole string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tc := GetTenantContext(r.Context())
		if tc == nil || !HasMinRole(tc.Role, minRole) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"insufficient workspace role; requires ` + minRole + `"}`))
			return
		}
		next(w, r)
	}
}
