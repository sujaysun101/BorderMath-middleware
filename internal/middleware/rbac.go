package middleware

import (
	"encoding/json"
	"net/http"
)

var roleRank = map[string]int{
	"viewer": 1,
	"member": 2,
	"admin":  3,
	"owner":  4,
}

func HasMinRole(actualRole, requiredRole string) bool {
	act, okAct := roleRank[actualRole]
	req, okReq := roleRank[requiredRole]
	if !okAct || !okReq {
		return false
	}
	return act >= req
}

func RequireRole(minRole string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tc := GetTenantContext(r.Context())
		if tc == nil || !HasMinRole(tc.Role, minRole) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]string{
				"error": "insufficient workspace role; requires " + minRole,
			})
			return
		}
		next(w, r)
	}
}
