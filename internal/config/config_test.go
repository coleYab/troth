package config

import (
	"testing"
)

func TestLoad_Valid(t *testing.T) {
	t.Setenv("SERVER_PORT", "9090")
	t.Setenv("DATABASE_DSN", "postgres://user:pass@localhost:5432/testdb")
	t.Setenv("LOG_LEVEL", "debug")
	t.Setenv("ENVIRONMENT", "sandbox")
	t.Setenv("JWT_SECRET_KEY", "super-secret")
	t.Setenv("JWT_PRIVATE_KEY_PATH", "/keys/private.pem")
	t.Setenv("JWT_PUBLIC_KEY_PATH", "/keys/public.pem")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if cfg.ServerPort != "9090" {
		t.Errorf("expected ServerPort 9090, got %s", cfg.ServerPort)
	}
	if cfg.DatabaseDSN != "postgres://user:pass@localhost:5432/testdb" {
		t.Errorf("expected DSN, got %s", cfg.DatabaseDSN)
	}
	if cfg.LogLevel != "debug" {
		t.Errorf("expected debug, got %s", cfg.LogLevel)
	}
	if cfg.Environment != "sandbox" {
		t.Errorf("expected sandbox, got %s", cfg.Environment)
	}
	if cfg.JWTSecretKey != "super-secret" {
		t.Errorf("expected super-secret, got %s", cfg.JWTSecretKey)
	}
	if cfg.JWTPrivateKeyPath != "/keys/private.pem" {
		t.Errorf("expected /keys/private.pem, got %s", cfg.JWTPrivateKeyPath)
	}
	if cfg.JWTPublicKeyPath != "/keys/public.pem" {
		t.Errorf("expected /keys/public.pem, got %s", cfg.JWTPublicKeyPath)
	}
}

func TestLoad_Defaults(t *testing.T) {
	t.Setenv("DATABASE_DSN", "postgres://user:pass@localhost:5432/testdb")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if cfg.ServerPort != "8080" {
		t.Errorf("expected default 8080, got %s", cfg.ServerPort)
	}
	if cfg.LogLevel != "info" {
		t.Errorf("expected default info, got %s", cfg.LogLevel)
	}
	if cfg.Environment != "development" {
		t.Errorf("expected default development, got %s", cfg.Environment)
	}
}

func TestLoad_MissingDatabaseDSN(t *testing.T) {
	t.Setenv("DATABASE_DSN", "")
	t.Setenv("SERVER_PORT", "8080")
	t.Setenv("LOG_LEVEL", "info")
	t.Setenv("ENVIRONMENT", "development")

	_, err := Load()
	if err == nil {
		t.Fatal("expected error, got nil")
	}
}

func TestLoad_InvalidEnvironment(t *testing.T) {
	t.Setenv("DATABASE_DSN", "postgres://user:pass@localhost:5432/testdb")
	t.Setenv("ENVIRONMENT", "invalid-env")

	_, err := Load()
	if err == nil {
		t.Fatal("expected error, got nil")
	}
}

func TestLoad_InvalidLogLevel(t *testing.T) {
	t.Setenv("DATABASE_DSN", "postgres://user:pass@localhost:5432/testdb")
	t.Setenv("LOG_LEVEL", "super-verbose")

	_, err := Load()
	if err == nil {
		t.Fatal("expected error, got nil")
	}
}

func TestLoad_ValidEnvironments(t *testing.T) {
	for _, env := range []string{"development", "sandbox", "production"} {
		t.Run(env, func(t *testing.T) {
			t.Setenv("DATABASE_DSN", "postgres://user:pass@localhost:5432/testdb")
			t.Setenv("ENVIRONMENT", env)

			cfg, err := Load()
			if err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
			if cfg.Environment != env {
				t.Errorf("expected %s, got %s", env, cfg.Environment)
			}
		})
	}
}

func TestLoad_ValidLogLevels(t *testing.T) {
	for _, lvl := range []string{"debug", "info", "warn", "error", "fatal", "panic", "trace", "no"} {
		t.Run(lvl, func(t *testing.T) {
			t.Setenv("DATABASE_DSN", "postgres://user:pass@localhost:5432/testdb")
			t.Setenv("LOG_LEVEL", lvl)

			cfg, err := Load()
			if err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
			if cfg.LogLevel != lvl {
				t.Errorf("expected %s, got %s", lvl, cfg.LogLevel)
			}
		})
	}
}

func TestLoad_MissingAllEnv(t *testing.T) {
	t.Setenv("DATABASE_DSN", "")
	t.Setenv("SERVER_PORT", "")
	t.Setenv("LOG_LEVEL", "")
	t.Setenv("ENVIRONMENT", "")
	t.Setenv("JWT_SECRET_KEY", "")
	t.Setenv("JWT_PRIVATE_KEY_PATH", "")
	t.Setenv("JWT_PUBLIC_KEY_PATH", "")

	_, err := Load()
	if err == nil {
		t.Fatal("expected error, got nil")
	}
}
