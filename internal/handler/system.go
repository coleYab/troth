package handler

import (
	"net/http"

	errs "github.com/coleYab/troth/internal/errors"
	"github.com/coleYab/troth/internal/telemetry"
)

type SystemHandler struct {
	health *telemetry.HealthDetailService
}

func NewSystemHandler(health *telemetry.HealthDetailService) *SystemHandler {
	return &SystemHandler{health: health}
}

func (h *SystemHandler) HealthDetail(w http.ResponseWriter, r *http.Request) {
	detail, err := h.health.Probe(r.Context())
	if err != nil {
		writeError(w, errs.NewWithMsg(errs.ErrServerError, "health probe failed"))
		return
	}

	writeJSON(w, http.StatusOK, detail)
}
