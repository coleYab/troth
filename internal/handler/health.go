package handler

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/coleYab/troth/internal/domain"
	errs "github.com/coleYab/troth/internal/errors"
)

type PingChecker interface {
	Ping(ctx context.Context) error
}

type HealthHandler struct {
	db PingChecker
}

func NewHealthHandler(db PingChecker) *HealthHandler {
	return &HealthHandler{db: db}
}

// Healthz returns the liveness status.
// @Summary Liveness probe
// @Description Returns OK if the service is alive
// @Tags health
// @Success 200 {object} domain.HealthStatus
// @Router /healthz [get]
func (h *HealthHandler) Healthz(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, domain.HealthStatus{Status: "ok"})
}

// Readyz returns the readiness status.
// @Summary Readiness probe
// @Description Returns OK if the service can accept traffic (DB is connected)
// @Tags health
// @Success 200 {object} domain.HealthStatus
// @Failure 503 {object} domain.HealthStatus
// @Router /readyz [get]

func (h *HealthHandler) Readyz(w http.ResponseWriter, r *http.Request) {
	if err := h.db.Ping(r.Context()); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, domain.HealthStatus{
			Status: "unavailable",
			Error:  "database connection failed",
		})
		return
	}
	writeJSON(w, http.StatusOK, domain.HealthStatus{Status: "ok"})
}

func writeJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, e *errs.Error) {
	writeJSON(w, e.HTTP, e)
}
