package main

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/coleYab/troth/internal/config"
	"github.com/coleYab/troth/internal/handler"
	"github.com/coleYab/troth/internal/middleware"
	"github.com/coleYab/troth/internal/repository"
	consentsvc "github.com/coleYab/troth/internal/service/consent"
	dashsvc "github.com/coleYab/troth/internal/service/dashboard"
	devsvc "github.com/coleYab/troth/internal/service/developer"
	oauthsvc "github.com/coleYab/troth/internal/service/oauth"
	ratelimit "github.com/coleYab/troth/internal/service/ratelimit"
)

// @title Troth API
// @version 1.0
// @description Troth backend API
// @BasePath /
func main() {
	cfg, err := config.Load()
	if err != nil {
		slog.Error("failed to load config", "error", err)
		os.Exit(1)
	}

	var level slog.Level
	if err := level.UnmarshalText([]byte(cfg.LogLevel)); err != nil {
		level = slog.LevelInfo
	}
	slog.SetLogLoggerLevel(level)

	var db interface{ Ping(ctx context.Context) error }
	if cfg.DatabaseDSN != "" {
		slog.Warn("database DSN set but using nil DB - wire up actual connection in production",
			"dsn", cfg.DatabaseDSN)
	}
	db = &nilPingChecker{}
	healthHandler := handler.NewHealthHandler(db)

	repos := repository.NewMockRepositories()
	consentSvc := consentsvc.NewService(repos)
	consentHandler := handler.NewConsentHandler(consentSvc)
	oauthSvc := oauthsvc.NewService(repos)
	if err := oauthSvc.InitSigner(); err != nil {
		slog.Error("failed to init token signer", "error", err)
		os.Exit(1)
	}
	oauthHandler := handler.NewOAuthHandler(oauthSvc)

	devSvc := devsvc.NewService(repos)
	devHandler := handler.NewDeveloperHandler(devSvc, oauthSvc)
	sdkHandler := handler.NewSDKHandler()

	dashSvc := dashsvc.NewService(repos, cfg.LegalHoldRetentionDays)
	dashHandler := handler.NewDashboardHandler(dashSvc)

	rateLimiter := ratelimit.NewService(repos)
	adminHandler := handler.NewAdminHandler(repos)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", healthHandler.Healthz)
	mux.HandleFunc("GET /readyz", healthHandler.Readyz)
	mux.HandleFunc("GET /consent/preview", consentHandler.Preview)
	mux.HandleFunc("POST /consent/approve", consentHandler.Approve)
	mux.HandleFunc("POST /consent/deny", consentHandler.Deny)
	mux.HandleFunc("GET /oauth/authorize", oauthHandler.Authorize)
	mux.HandleFunc("POST /oauth/token", oauthHandler.Token)
	mux.HandleFunc("POST /oauth/introspect", oauthHandler.Introspect)
	mux.HandleFunc("GET /verify-status", oauthHandler.VerifyStatus)
	mux.HandleFunc("GET /.well-known/jwks.json", oauthHandler.JWKS)
	mux.HandleFunc("POST /developer/apps", devHandler.RegisterApp)
	mux.HandleFunc("GET /developer/apps/{id}", devHandler.GetApp)
	mux.HandleFunc("PUT /developer/apps/{id}", devHandler.UpdateApp)
	mux.HandleFunc("POST /developer/apps/{id}/sandbox-profile", devHandler.SetSandboxProfile)
	mux.HandleFunc("POST /developer/apps/{id}/sandbox-login", devHandler.SandboxLogin)
	mux.HandleFunc("GET /sdk/verify-button.js", sdkHandler.VerifyButtonJS)
	mux.HandleFunc("GET /dashboard/linked-apps", dashHandler.LinkedApps)
	mux.HandleFunc("GET /dashboard/audit-history", dashHandler.AuditHistory)
	mux.HandleFunc("POST /dashboard/apps/{merchantId}/revoke", dashHandler.RevokeApp)
	mux.HandleFunc("DELETE /dashboard/account", dashHandler.DeleteAccount)

	mux.HandleFunc("GET /admin/merchants", adminHandler.ListMerchants)
	mux.HandleFunc("POST /admin/merchants/{id}/approve", adminHandler.ApproveMerchant)
	mux.HandleFunc("POST /admin/merchants/{id}/suspend", adminHandler.SuspendMerchant)
	mux.HandleFunc("POST /admin/merchants/{id}/rate-limit", adminHandler.SetRateLimit)

	var h http.Handler = mux
	h = middleware.RequestID(h)
	h = middleware.StructuredLogger(h)
	h = middleware.Recovery(h)
	h = middleware.RateLimit(rateLimiter, middleware.ExtractClientID)(h)
	h = middleware.AdminAuth(middleware.AdminAuthConfig{APIKey: os.Getenv("ADMIN_API_KEY")})(h)

	srv := &http.Server{
		Addr:    ":" + cfg.ServerPort,
		Handler: h,
	}

	go func() {
		slog.Info("server starting", "port", cfg.ServerPort)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			slog.Error("server failed", "error", err)
			os.Exit(1)
		}
	}()

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit
	slog.Info("shutting down server")

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		slog.Error("server shutdown failed", "error", err)
	}
}

type nilPingChecker struct{}

func (n *nilPingChecker) Ping(ctx context.Context) error {
	return nil
}
