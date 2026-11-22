package config

import (
	"os"
	"strings"
)

type Config struct {
	Port                string
	AuthMode            string // "azure" | "dev" | "hybrid"
	AzureTenantID       string
	AzureClientID       string
	AzureAudience       string
	DevJWTSecret        string
	InternalSecret      string
	DataServiceURL      string
	ComplianceEngineURL string
	CORSOrigins         []string
}

func Load() *Config {
	azureTenant := os.Getenv("AZURE_TENANT_ID")
	azureClient := os.Getenv("AZURE_CLIENT_ID")
	authMode := os.Getenv("AUTH_MODE")
	if authMode == "" {
		if azureTenant != "" && azureClient != "" {
			authMode = "hybrid"
		} else {
			authMode = "dev"
		}
	}

	aud := os.Getenv("AZURE_AUDIENCE")
	if aud == "" && azureClient != "" {
		aud = azureClient
	}

	originsEnv := getEnv("CORS_ORIGINS", "http://localhost:3000,http://127.0.0.1:3000,http://localhost:5173")
	var origins []string
	for _, o := range strings.Split(originsEnv, ",") {
		if trimmed := strings.TrimSpace(o); trimmed != "" {
			origins = append(origins, trimmed)
		}
	}

	return &Config{
		Port:                getEnv("PORT", "8080"),
		AuthMode:            strings.ToLower(authMode),
		AzureTenantID:       azureTenant,
		AzureClientID:       azureClient,
		AzureAudience:       aud,
		DevJWTSecret:        getEnv("DEV_JWT_SECRET", "bordermath-local-dev-jwt-secret-change-in-prod"),
		InternalSecret:      getEnv("INTERNAL_SERVICE_SECRET", "bordermath-internal-hmac-secret-change-in-prod"),
		DataServiceURL:      strings.TrimRight(getEnv("DATA_SERVICE_URL", "http://127.0.0.1:8082"), "/"),
		ComplianceEngineURL: strings.TrimRight(getEnv("COMPLIANCE_ENGINE_URL", "http://127.0.0.1:8081"), "/"),
		CORSOrigins:         origins,
	}
}

func (c *Config) AzureEnabled() bool {
	return c.AzureTenantID != "" && c.AzureClientID != ""
}

func (c *Config) DevAuthEnabled() bool {
	return c.AuthMode == "dev" || c.AuthMode == "hybrid"
}

func getEnv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
