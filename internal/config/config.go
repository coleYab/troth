package config

import (
	"fmt"
	"os"
	"strings"
)

type Config struct {
	ServerPort             string
	DatabaseDSN            string
	JWTSecretKey           string
	JWTPrivateKeyPath      string
	JWTPublicKeyPath       string
	LogLevel               string
	Environment            string
	LegalHoldRetentionDays int
}

func getEnv(key, fallback string) string {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		return v
	}
	return fallback
}

func getEnvInt(key string, fallback int) int {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		var i int
		if _, err := fmt.Sscanf(v, "%d", &i); err == nil {
			return i
		}
	}
	return fallback
}

func Load() (*Config, error) {
	cfg := &Config{
		ServerPort:             getEnv("SERVER_PORT", "8080"),
		DatabaseDSN:            os.Getenv("DATABASE_DSN"),
		JWTSecretKey:           os.Getenv("JWT_SECRET_KEY"),
		JWTPrivateKeyPath:      os.Getenv("JWT_PRIVATE_KEY_PATH"),
		JWTPublicKeyPath:       os.Getenv("JWT_PUBLIC_KEY_PATH"),
		LogLevel:               getEnv("LOG_LEVEL", "info"),
		Environment:            getEnv("ENVIRONMENT", "development"),
		LegalHoldRetentionDays: getEnvInt("LEGAL_HOLD_RETENTION_DAYS", 90),
	}

	validEnvs := map[string]bool{"development": true, "sandbox": true, "production": true}
	if !validEnvs[cfg.Environment] {
		return nil, fmt.Errorf("ENVIRONMENT must be one of: development, sandbox, production")
	}

	validLevels := map[string]bool{"debug": true, "info": true, "warn": true, "error": true, "fatal": true, "panic": true, "trace": true, "no": true, "disabled": true}
	if !validLevels[strings.ToLower(cfg.LogLevel)] {
		return nil, fmt.Errorf("LOG_LEVEL %q is not a valid zerolog level", cfg.LogLevel)
	}

	return cfg, nil
}
