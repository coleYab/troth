package auth

import (
	"fmt"
	"os"
	"strings"
)

type Config struct {
	ServerPort        string
	DatabaseDSN       string
	LogLevel          string
	Environment       string

	EsignetIssuer       string
	EsignetClientID     string
	EsignetClientSecret string
	EsignetRedirectURI  string
	EsignetScopes       string

	Sandbox bool
}

func getEnv(key, fallback string) string {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		return v
	}
	return fallback
}

func LoadAuthConfig() (*Config, error) {
	env := getEnv("ENVIRONMENT", "development")
	sandbox := env == "sandbox" || getEnv("ESIGNET_SANDBOX", "") == "true"

	cfg := &Config{
		ServerPort:        getEnv("SERVER_PORT", "8080"),
		DatabaseDSN:       os.Getenv("DATABASE_DSN"),
		LogLevel:          getEnv("LOG_LEVEL", "info"),
		Environment:       env,
		EsignetIssuer:     getEnv("ESIGNET_ISSUER", "https://esignet.example.com"),
		EsignetClientID:   getEnv("ESIGNET_CLIENT_ID", "troth-client"),
		EsignetClientSecret: os.Getenv("ESIGNET_CLIENT_SECRET"),
		EsignetRedirectURI: getEnv("ESIGNET_REDIRECT_URI", "http://localhost:8080/auth/esignet/callback"),
		EsignetScopes:     getEnv("ESIGNET_SCOPES", "openid age"),
		Sandbox:           sandbox,
	}

	if cfg.DatabaseDSN == "" {
		return nil, fmt.Errorf("DATABASE_DSN is required")
	}

	validLevels := map[string]bool{"debug": true, "info": true, "warn": true, "error": true}
	if !validLevels[strings.ToLower(cfg.LogLevel)] {
		return nil, fmt.Errorf("LOG_LEVEL %q is not valid", cfg.LogLevel)
	}

	if !sandbox && cfg.EsignetClientSecret == "" {
		return nil, fmt.Errorf("ESIGNET_CLIENT_SECRET is required in non-sandbox mode")
	}

	return cfg, nil
}

func (c *Config) Issuer() string {
	if c.Sandbox {
		return "http://localhost:0/mock/esignet"
	}
	return c.EsignetIssuer
}

func (c *Config) Scopes() []string {
	return strings.Split(c.EsignetScopes, " ")
}
