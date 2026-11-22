package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/sujaysun101/BorderMath-middleware/internal/auth"
	"github.com/sujaysun101/BorderMath-middleware/internal/config"
	"github.com/sujaysun101/BorderMath-middleware/internal/middleware"
	"github.com/sujaysun101/BorderMath-middleware/internal/proxy"
)

type Gateway struct {
	Cfg      *config.Config
	Verifier *auth.Verifier
	Client   *proxy.Client
	AuthMW   *middleware.AuthTenantMiddleware
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (g *Gateway) Health(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":             "ok",
		"service":            "bordermath-middleware",
		"language":           "go",
		"auth_mode":          g.Cfg.AuthMode,
		"azure_entra_ready":  g.Cfg.AzureEnabled(),
		"dev_auth_enabled":   g.Cfg.DevAuthEnabled(),
	})
}

// AuthConfig exposes public OIDC/Entra ID configuration so the React MSAL frontend configures itself dynamically.
func (g *Gateway) AuthConfig(w http.ResponseWriter, r *http.Request) {
	authority := ""
	if g.Cfg.AzureTenantID != "" {
		authority = fmt.Sprintf("https://login.microsoftonline.com/%s", g.Cfg.AzureTenantID)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"auth_mode":        g.Cfg.AuthMode,
		"dev_auth_enabled": g.Cfg.DevAuthEnabled(),
		"azure": map[string]any{
			"enabled":   g.Cfg.AzureEnabled(),
			"tenant_id": g.Cfg.AzureTenantID,
			"client_id": g.Cfg.AzureClientID,
			"authority": authority,
			"scopes":    []string{"openid", "profile", "email"},
		},
	})
}

// DevLogin issues a signed HS256 JWT when AUTH_MODE is dev or hybrid, and bootstraps the user's personal workspace.
func (g *Gateway) DevLogin(w http.ResponseWriter, r *http.Request) {
	if !g.Cfg.DevAuthEnabled() {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "dev login is disabled; use Microsoft Entra ID"})
		return
	}
	var req struct {
		Email       string `json:"email"`
		DisplayName string `json:"display_name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.Email) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "valid email is required"})
		return
	}
	email := strings.ToLower(strings.TrimSpace(req.Email))
	name := strings.TrimSpace(req.DisplayName)
	if name == "" {
		name = strings.Split(email, "@")[0]
	}

	var boot map[string]any
	_, err := g.Client.DoJSON(
		http.MethodPost,
		g.Cfg.DataServiceURL+"/internal/auth/bootstrap",
		proxy.ServiceIdentity{Email: email},
		map[string]any{
			"email":        email,
			"display_name": name,
		},
		&boot,
	)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "data service bootstrap failed: " + err.Error()})
		return
	}

	userMap, _ := boot["user"].(map[string]any)
	userID, _ := userMap["id"].(string)
	token, err := g.Verifier.IssueDevToken(userID, email, name)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to sign token"})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"access_token": token,
		"token_type":   "Bearer",
		"provider":     "dev",
		"user":         boot["user"],
		"tenants":      boot["tenants"],
	})
}

// Session returns the authenticated user and all workspaces/tenants they belong to.
func (g *Gateway) Session(w http.ResponseWriter, r *http.Request) {
	p := middleware.GetPrincipal(r.Context())
	var boot map[string]any
	_, err := g.Client.DoJSON(
		http.MethodPost,
		g.Cfg.DataServiceURL+"/internal/auth/bootstrap",
		proxy.ServiceIdentity{UserID: p.UserID, Email: p.Email},
		map[string]any{
			"azure_oid":       p.AzureOID,
			"email":           p.Email,
			"display_name":    p.DisplayName,
			"azure_tenant_id": p.AzureTenantID,
		},
		&boot,
	)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "failed to load session: " + err.Error()})
		return
	}
	boot["provider"] = p.Provider
	writeJSON(w, http.StatusOK, boot)
}

// ProxyUserScoped forwards authenticated requests that do not require an existing X-Tenant-ID (e.g. GET/POST /v1/tenants).
func (g *Gateway) ProxyUserScoped(targetPath string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p := middleware.GetPrincipal(r.Context())
		target := g.Cfg.DataServiceURL + targetPath
		if r.URL.RawQuery != "" {
			target += "?" + r.URL.RawQuery
		}
		g.Client.Forward(w, r, target, proxy.ServiceIdentity{
			UserID: p.UserID,
			Email:  p.Email,
		})
	}
}

// ProxyTenantScoped forwards tenant-scoped requests to the Python Data Service.
func (g *Gateway) ProxyTenantScoped(targetPath string, invalidateCache bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tc := middleware.GetTenantContext(r.Context())
		target := g.Cfg.DataServiceURL + targetPath
		if r.URL.RawQuery != "" {
			target += "?" + r.URL.RawQuery
		}
		if invalidateCache {
			g.AuthMW.InvalidateCache(tc.TenantID)
		}
		g.Client.Forward(w, r, target, proxy.ServiceIdentity{
			UserID:   tc.UserID,
			TenantID: tc.TenantID,
			Role:     tc.Role,
			Email:    tc.Email,
		})
	}
}

// ProxyDynamicData forwards requests where the path after /api maps directly to /v1/... on Data Service.
func (g *Gateway) ProxyDynamicData(invalidateCache bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tc := middleware.GetTenantContext(r.Context())
		upstreamPath := strings.TrimPrefix(r.URL.Path, "/api")
		target := g.Cfg.DataServiceURL + upstreamPath
		if r.URL.RawQuery != "" {
			target += "?" + r.URL.RawQuery
		}
		if invalidateCache {
			g.AuthMW.InvalidateCache(tc.TenantID)
		}
		g.Client.Forward(w, r, target, proxy.ServiceIdentity{
			UserID:   tc.UserID,
			TenantID: tc.TenantID,
			Role:     tc.Role,
			Email:    tc.Email,
		})
	}
}

// EvaluateCompliance orchestrates Python Data Service (itinerary + profile + visas) + Rust Compliance Engine.
func (g *Gateway) EvaluateCompliance(w http.ResponseWriter, r *http.Request) {
	tc := middleware.GetTenantContext(r.Context())
	id := proxy.ServiceIdentity{
		UserID:   tc.UserID,
		TenantID: tc.TenantID,
		Role:     tc.Role,
		Email:    tc.Email,
	}

	var (
		wg         sync.WaitGroup
		itinResp   struct{ Legs []map[string]any `json:"legs"` }
		profResp   map[string]any
		visasResp  struct{ Visas []map[string]any `json:"visas"` }
		errItin    error
	)

	wg.Add(3)
	go func() {
		defer wg.Done()
		_, errItin = g.Client.DoJSON(http.MethodGet, g.Cfg.DataServiceURL+"/v1/itinerary", id, nil, &itinResp)
	}()
	go func() {
		defer wg.Done()
		_, _ = g.Client.DoJSON(http.MethodGet, g.Cfg.DataServiceURL+"/v1/profile", id, nil, &profResp)
	}()
	go func() {
		defer wg.Done()
		_, _ = g.Client.DoJSON(http.MethodGet, g.Cfg.DataServiceURL+"/v1/visas", id, nil, &visasResp)
	}()
	wg.Wait()

	if errItin != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "failed to fetch itinerary: " + errItin.Error()})
		return
	}

	legs := itinResp.Legs
	if legs == nil {
		legs = []map[string]any{}
	}
	visas := visasResp.Visas
	if visas == nil {
		visas = []map[string]any{}
	}

	evalReq := map[string]any{
		"itinerary":                  legs,
		"profile":                    profResp,
		"visas":                      visas,
		"schengen_safety_buffer_days": 2,
	}

	var rustReport map[string]any
	_, err := g.Client.DoJSON(http.MethodPost, g.Cfg.ComplianceEngineURL+"/v1/compliance/evaluate", id, evalReq, &rustReport)
	if err == nil {
		w.Header().Set("X-BorderMath-Engine", "rust")
		rustReport["engine"] = "rust"
		writeJSON(w, http.StatusOK, rustReport)
		return
	}

	// Deterministic Go fallback when Rust engine is not running locally
	w.Header().Set("X-BorderMath-Engine", "go-fallback")
	fallback := evaluateComplianceFallback(legs, profResp, visas)
	fallback["engine"] = "go-fallback"
	writeJSON(w, http.StatusOK, fallback)
}

// ResolveVisa calls the Rust Compliance Engine visa matrix (with Go fallback).
func (g *Gateway) ResolveVisa(w http.ResponseWriter, r *http.Request) {
	tc := middleware.GetTenantContext(r.Context())
	id := proxy.ServiceIdentity{
		UserID:   tc.UserID,
		TenantID: tc.TenantID,
		Role:     tc.Role,
		Email:    tc.Email,
	}

	var req struct {
		Citizenships []string `json:"citizenships"`
		Destination  string   `json:"destination"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Destination == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "destination is required"})
		return
	}

	var rustResp map[string]any
	_, err := g.Client.DoJSON(http.MethodPost, g.Cfg.ComplianceEngineURL+"/v1/visa/resolve", id, req, &rustResp)
	if err == nil {
		w.Header().Set("X-BorderMath-Engine", "rust")
		writeJSON(w, http.StatusOK, rustResp)
		return
	}

	w.Header().Set("X-BorderMath-Engine", "go-fallback")
	writeJSON(w, http.StatusOK, resolveVisaFallback(req.Citizenships, req.Destination))
}

// --- Deterministic Go Fallback (mirrors Rust Compliance Engine) ---

var schengenCodes = map[string]bool{
	"AT": true, "BE": true, "BG": true, "HR": true, "CZ": true, "DK": true, "EE": true,
	"FI": true, "FR": true, "DE": true, "GR": true, "HU": true, "IS": true, "IT": true,
	"LV": true, "LI": true, "LT": true, "LU": true, "MT": true, "NL": true, "NO": true,
	"PL": true, "PT": true, "RO": true, "SK": true, "SI": true, "ES": true, "SE": true, "CH": true,
}

func parseDate(v any) (time.Time, bool) {
	s, ok := v.(string)
	if !ok || s == "" {
		return time.Time{}, false
	}
	if len(s) >= 10 {
		s = s[:10]
	}
	t, err := time.Parse("2006-01-02", s)
	return t, err == nil
}

func evaluateComplianceFallback(legs []map[string]any, profile map[string]any, visas []map[string]any) map[string]any {
	type parsedLeg struct {
		id, code, name string
		entry, exit    time.Time
		isSchengen     bool
		stayLimit      int
		cost           float64
	}
	var parsed []parsedLeg
	totalCost := 0.0
	for _, l := range legs {
		entry, ok1 := parseDate(l["entry_date"])
		exit, ok2 := parseDate(l["exit_date"])
		if !ok1 || !ok2 {
			continue
		}
		code := strings.ToUpper(fmt.Sprint(l["country_code"]))
		isSch, _ := l["is_schengen"].(bool)
		if schengenCodes[code] {
			isSch = true
		}
		limit := 90
		if sl, ok := l["stay_limit_days"].(float64); ok && sl > 0 {
			limit = int(sl)
		}
		cost, _ := l["estimated_cost"].(float64)
		totalCost += cost
		parsed = append(parsed, parsedLeg{
			id: fmt.Sprint(l["id"]), code: code, name: fmt.Sprint(l["country_name"]),
			entry: entry, exit: exit, isSchengen: isSch, stayLimit: limit, cost: cost,
		})
	}

	effectiveLimit := 88
	maxDays := 0
	maxOverstay := 0
	var critDate string
	var timeline []map[string]any
	var schNotes []string
	var pivots []string

	hasSchengen := false
	var minStart, maxEnd time.Time
	for i, pl := range parsed {
		if pl.isSchengen {
			hasSchengen = true
		}
		if i == 0 || pl.entry.Before(minStart) {
			minStart = pl.entry
		}
		if i == 0 || pl.exit.After(maxEnd) {
			maxEnd = pl.exit
		}
	}

	if hasSchengen && !minStart.IsZero() {
		for d := minStart; !d.After(maxEnd); d = d.AddDate(0, 0, 1) {
			ws := d.AddDate(0, 0, -179)
			days := 0
			for _, pl := range parsed {
				if !pl.isSchengen {
					continue
				}
				os := pl.entry
				if ws.After(os) {
					os = ws
				}
				oe := pl.exit
				if d.Before(oe) {
					oe = d
				}
				if !os.After(oe) {
					days += int(oe.Sub(os).Hours()/24) + 1
				}
			}
			if days > maxDays {
				maxDays = days
			}
			if days > effectiveLimit {
				ov := days - effectiveLimit
				if ov > maxOverstay {
					maxOverstay = ov
					critDate = d.Format("2006-01-02")
				}
			}
			timeline = append(timeline, map[string]any{
				"date":       d.Format("Jan 02"),
				"iso_date":   d.Format("2006-01-02"),
				"days_spent": days,
				"limit":      effectiveLimit,
			})
		}
		if maxOverstay > 0 {
			schNotes = append(schNotes, fmt.Sprintf("Schengen 88-day safety limit exceeded by %d days (peak %d/88 days on %s).", maxOverstay, maxDays, critDate))
			pivots = []string{"United Kingdom", "Ireland", "Albania", "Montenegro", "Cyprus", "Turkey", "Georgia"}
		} else {
			schNotes = append(schNotes, fmt.Sprintf("Schengen compliance verified: peak %d / 88 days used (2-day safety buffer applied).", maxDays))
		}
	} else {
		schNotes = append(schNotes, "No Schengen travel detected.")
	}

	var countryAlerts []map[string]any
	yearCounts := map[string]int{}
	countryNames := map[string]string{}
	for _, pl := range parsed {
		countryNames[pl.code] = pl.name
		dur := int(pl.exit.Sub(pl.entry).Hours()/24) + 1
		if dur > pl.stayLimit {
			countryAlerts = append(countryAlerts, map[string]any{
				"country_code":  pl.code,
				"country_name":  pl.name,
				"leg_id":        pl.id,
				"stay_days":     dur,
				"limit_days":    pl.stayLimit,
				"overstay_days": dur - pl.stayLimit,
				"message":       fmt.Sprintf("Overstay in %s: %d days exceeds %d-day limit.", pl.name, dur, pl.stayLimit),
			})
		}
		for y := pl.entry.Year(); y <= pl.exit.Year(); y++ {
			ys := time.Date(y, 1, 1, 0, 0, 0, 0, time.UTC)
			ye := time.Date(y, 12, 31, 0, 0, 0, 0, time.UTC)
			os := pl.entry
			if ys.After(os) {
				os = ys
			}
			oe := pl.exit
			if ye.Before(oe) {
				oe = ye
			}
			if !os.After(oe) {
				key := fmt.Sprintf("%s:%d", pl.code, y)
				yearCounts[key] += int(oe.Sub(os).Hours()/24) + 1
			}
		}
	}

	var taxAlerts []map[string]any
	for key, days := range yearCounts {
		if days >= 150 {
			parts := strings.Split(key, ":")
			code := parts[0]
			sev := "warning"
			if days >= 183 {
				sev = "critical"
			}
			taxAlerts = append(taxAlerts, map[string]any{
				"country_code":   code,
				"country_name":   countryNames[code],
				"year":           parts[1],
				"days_in_year":   days,
				"threshold_days": 183,
				"severity":       sev,
				"message":        fmt.Sprintf("Tax residency risk in %s (%s): %d / 183 days.", countryNames[code], parts[1], days),
			})
		}
	}

	var docIssues []map[string]any
	passportStatus := map[string]any{"is_critical": false, "is_warning": false, "months_remaining": 999}
	if profile != nil {
		if exp, ok := parseDate(profile["passport_expiry"]); ok {
			monthsRem := int(time.Until(exp).Hours() / (24 * 30))
			thresh := 9
			if t, ok := profile["passport_alert_threshold_months"].(float64); ok && t > 0 {
				thresh = int(t)
			}
			passportStatus = map[string]any{
				"is_critical":      monthsRem < 6,
				"is_warning":       monthsRem < thresh,
				"months_remaining": monthsRem,
			}
			for _, pl := range parsed {
				if pl.entry.After(exp) || pl.exit.After(exp) {
					docIssues = append(docIssues, map[string]any{
						"id":       pl.id,
						"type":     "passport",
						"severity": "critical",
						"message":  fmt.Sprintf("CRITICAL: Passport expires (%s) before/during stay in %s.", exp.Format("2006-01-02"), pl.name),
					})
				} else if pl.entry.After(exp.AddDate(0, 0, -180)) {
					docIssues = append(docIssues, map[string]any{
						"id":       pl.id,
						"type":     "passport",
						"severity": "warning",
						"message":  fmt.Sprintf("WARNING: Entry to %s is within 6 months of passport expiry.", pl.name),
					})
				}
			}
		}
	}

	isCompliant := maxOverstay == 0 && len(countryAlerts) == 0
	for _, di := range docIssues {
		if di["severity"] == "critical" {
			isCompliant = false
		}
	}
	score := 100
	if maxOverstay > 0 {
		score -= 35
	}
	score -= len(countryAlerts) * 15
	if len(docIssues) > 0 {
		score -= 15
	}
	if score < 0 {
		score = 0
	}

	notes := append([]string{}, schNotes...)
	for _, ca := range countryAlerts {
		notes = append(notes, fmt.Sprint(ca["message"]))
	}
	for _, ta := range taxAlerts {
		notes = append(notes, fmt.Sprint(ta["message"]))
	}

	return map[string]any{
		"is_compliant":  isCompliant,
		"overall_score": score,
		"overstay_days": maxOverstay,
		"critical_date": critDate,
		"schengen": map[string]any{
			"is_compliant":         maxOverstay == 0,
			"overstay_days":        maxOverstay,
			"max_days_in_window":   maxDays,
			"effective_limit_days": effectiveLimit,
			"buffer_days":          2,
			"critical_date":        critDate,
			"notes":                schNotes,
			"suggested_pivots":     pivots,
		},
		"country_stay_alerts":       countryAlerts,
		"tax_residency_alerts":      taxAlerts,
		"document_issues":           docIssues,
		"passport_status":           passportStatus,
		"timeline":                  timeline,
		"total_estimated_visa_cost": totalCost,
		"notes":                     notes,
	}
}

func resolveVisaFallback(citizenships []string, destination string) map[string]any {
	dest := strings.ToUpper(destination)
	cit := "US"
	if len(citizenships) > 0 {
		cit = strings.ToUpper(citizenships[0])
	}
	if schengenCodes[dest] && (cit == "US" || cit == "GB" || cit == "CA" || cit == "AU" || schengenCodes[cit]) {
		return map[string]any{
			"best_citizenship": cit,
			"destination":      dest,
			"type":             "visa-free",
			"stay_limit_days":  90,
			"notes":            "Schengen 90/180 rolling window applies.",
			"estimated_cost":   0,
			"is_schengen":      true,
		}
	}
	return map[string]any{
		"best_citizenship": cit,
		"destination":      dest,
		"type":             "e-visa",
		"stay_limit_days":  60,
		"notes":            "Standard e-visa / entry rules apply; verify with destination consulate.",
		"estimated_cost":   35,
		"is_schengen":      schengenCodes[dest],
	}
}
