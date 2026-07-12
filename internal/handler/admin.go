package handler

import (
	"encoding/json"
	"log/slog"
	"net/http"

	"github.com/coleYab/troth/internal/domain"
	"github.com/coleYab/troth/internal/repository"
	"github.com/coleYab/troth/internal/telemetry"

	errs "github.com/coleYab/troth/internal/errors"
)

type AdminHandler struct {
	repos   *repository.Repositories
	metrics *telemetry.Metrics
}

func NewAdminHandler(repos *repository.Repositories) *AdminHandler {
	return &AdminHandler{repos: repos}
}

func NewAdminHandlerWithMetrics(repos *repository.Repositories, m *telemetry.Metrics) *AdminHandler {
	return &AdminHandler{repos: repos, metrics: m}
}

type merchantResponse struct {
	ClientID      string   `json:"client_id"`
	Name          string   `json:"name"`
	Status        string   `json:"status"`
	RateLimitTier string   `json:"rate_limit_tier"`
	RedirectURIs  []string `json:"redirect_uris"`
	CreatedAt     string   `json:"created_at"`
	UpdatedAt     string   `json:"updated_at"`
}

func merchantToResponse(m *domain.Merchant) *merchantResponse {
	return &merchantResponse{
		ClientID:      m.ClientID,
		Name:          m.Name,
		Status:        m.Status,
		RateLimitTier: m.RateLimitTier,
		RedirectURIs:  m.RedirectURIs,
		CreatedAt:     m.CreatedAt.Format("2006-01-02T15:04:05Z"),
		UpdatedAt:     m.UpdatedAt.Format("2006-01-02T15:04:05Z"),
	}
}

func (h *AdminHandler) ListMerchants(w http.ResponseWriter, r *http.Request) {
	status := r.URL.Query().Get("status")
	if status == "" {
		status = "all"
	}

	var merchants []*domain.Merchant
	var err error

	if status == "all" {
		merchants, err = h.repos.Merchants.ListByStatus(r.Context(), "")
		if err != nil {
			slog.Error("failed to list merchants", "error", err)
			writeError(w, errs.NewWithMsg(errs.ErrServerError, "failed to list merchants"))
			return
		}
	} else {
		merchant, err := h.repos.Merchants.ListByStatus(r.Context(), status)
		if err != nil {
			slog.Error("failed to list merchants", "status", status, "error", err)
			writeError(w, errs.NewWithMsg(errs.ErrServerError, "failed to list merchants"))
			return
		}
		merchants = merchant
	}

	resp := make([]*merchantResponse, 0, len(merchants))
	for _, m := range merchants {
		resp = append(resp, merchantToResponse(m))
	}
	respondWithJSON(w, http.StatusOK, resp)
}

type approveRequest struct{}

func (h *AdminHandler) ApproveMerchant(w http.ResponseWriter, r *http.Request) {
	merchantID := r.PathValue("id")
	if merchantID == "" {
		writeError(w, errs.NewWithMsg(errs.ErrInvalidRequest, "merchant id is required"))
		return
	}

	merchant, err := h.repos.Merchants.Get(r.Context(), merchantID)
	if err != nil {
		writeError(w, errs.New(errs.ErrMerchantNotFound))
		return
	}
	if merchant.Status != "pending" {
		writeError(w, errs.NewWithMsg(errs.ErrConflict, "merchant is not in pending status"))
		return
	}

	if err := h.repos.Merchants.UpdateStatus(r.Context(), merchantID, "approved"); err != nil {
		slog.Error("failed to approve merchant", "merchant_id", merchantID, "error", err)
		writeError(w, errs.NewWithMsg(errs.ErrServerError, "failed to approve merchant"))
		return
	}

	slog.Info("merchant approved", "merchant_id", merchantID)
	respondWithJSON(w, http.StatusOK, map[string]string{"status": "approved"})
}

func (h *AdminHandler) SuspendMerchant(w http.ResponseWriter, r *http.Request) {
	merchantID := r.PathValue("id")
	if merchantID == "" {
		writeError(w, errs.NewWithMsg(errs.ErrInvalidRequest, "merchant id is required"))
		return
	}

	merchant, err := h.repos.Merchants.Get(r.Context(), merchantID)
	if err != nil {
		writeError(w, errs.New(errs.ErrMerchantNotFound))
		return
	}
	if merchant.Status == "suspended" {
		writeError(w, errs.NewWithMsg(errs.ErrConflict, "merchant is already suspended"))
		return
	}

	if err := h.repos.Merchants.UpdateStatus(r.Context(), merchantID, "suspended"); err != nil {
		slog.Error("failed to suspend merchant", "merchant_id", merchantID, "error", err)
		writeError(w, errs.NewWithMsg(errs.ErrServerError, "failed to suspend merchant"))
		return
	}

	if err := h.repos.Tokens.RevokeAllUserTokensForMerchant(r.Context(), "", merchantID); err != nil {
		slog.Warn("failed to revoke some tokens during suspension", "merchant_id", merchantID, "error", err)
	}

	if h.metrics != nil {
		tokens, _ := h.repos.Tokens.ListByMerchant(r.Context(), merchantID)
		for range tokens {
			h.metrics.TokenRevoked.Inc()
			h.metrics.ActiveSessions.Dec()
		}
	}

	slog.Info("merchant suspended", "merchant_id", merchantID)
	respondWithJSON(w, http.StatusOK, map[string]string{"status": "suspended"})
}

type rateLimitRequest struct {
	Tier string `json:"tier"`
}

func (h *AdminHandler) SetRateLimit(w http.ResponseWriter, r *http.Request) {
	merchantID := r.PathValue("id")
	if merchantID == "" {
		writeError(w, errs.NewWithMsg(errs.ErrInvalidRequest, "merchant id is required"))
		return
	}

	var req rateLimitRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, errs.NewWithMsg(errs.ErrInvalidRequest, "invalid request body"))
		return
	}
	if req.Tier == "" {
		writeError(w, errs.NewWithMsg(errs.ErrInvalidRequest, "tier is required"))
		return
	}

	merchant, err := h.repos.Merchants.Get(r.Context(), merchantID)
	if err != nil {
		writeError(w, errs.New(errs.ErrMerchantNotFound))
		return
	}

	validTiers := map[string]bool{"standard": true, "elevated": true, "premium": true}
	if !validTiers[req.Tier] {
		writeError(w, errs.NewWithMsg(errs.ErrInvalidRequest, "invalid tier, must be standard, elevated, or premium"))
		return
	}

	if err := h.repos.Merchants.Update(r.Context(), merchantID, merchant.Name, merchant.RedirectURIs, req.Tier); err != nil {
		slog.Error("failed to update rate limit tier", "merchant_id", merchantID, "error", err)
		writeError(w, errs.NewWithMsg(errs.ErrServerError, "failed to update rate limit"))
		return
	}

	slog.Info("rate limit tier updated", "merchant_id", merchantID, "tier", req.Tier)
	respondWithJSON(w, http.StatusOK, map[string]string{"status": "updated", "tier": req.Tier})
}

func respondWithJSON(w http.ResponseWriter, code int, payload interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(payload)
}
