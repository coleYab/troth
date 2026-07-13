package handler

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"

	dashsvc "github.com/coleYab/troth/internal/service/dashboard"

	errs "github.com/coleYab/troth/internal/errors"
)

type DashboardHandler struct {
	svc *dashsvc.Service
}

func NewDashboardHandler(svc *dashsvc.Service) *DashboardHandler {
	return &DashboardHandler{svc: svc}
}

func (h *DashboardHandler) LinkedApps(w http.ResponseWriter, r *http.Request) {
	userID := r.URL.Query().Get("user_id")
	if userID == "" {
		writeError(w, errs.NewWithMsg(errs.ErrInvalidRequest, "user_id is required"))
		return
	}

	apps, err := h.svc.LinkedApps(r.Context(), userID)
	if err != nil {
		writeError(w, errs.NewWithMsg(errs.ErrServerError, "failed to list linked apps"))
		return
	}

	if apps == nil {
		apps = []*dashsvc.LinkedApp{}
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{"apps": apps})
}

func (h *DashboardHandler) AuditHistory(w http.ResponseWriter, r *http.Request) {
	userID := r.URL.Query().Get("user_id")
	if userID == "" {
		writeError(w, errs.NewWithMsg(errs.ErrInvalidRequest, "user_id is required"))
		return
	}

	cursor := r.URL.Query().Get("cursor")
	limitStr := r.URL.Query().Get("limit")
	limit := 20
	if limitStr != "" {
		if v, err := strconv.Atoi(limitStr); err == nil && v > 0 {
			limit = v
		}
	}

	entries, nextCursor, err := h.svc.AuditHistory(r.Context(), userID, cursor, limit)
	if err != nil {
		writeError(w, errs.NewWithMsg(errs.ErrServerError, "failed to list audit history"))
		return
	}

	if entries == nil {
		entries = []*dashsvc.AuditEntry{}
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"entries":     entries,
		"next_cursor": nextCursor,
	})
}

type revokeAppRequest struct {
	UserID string `json:"user_id"`
}

func (h *DashboardHandler) RevokeApp(w http.ResponseWriter, r *http.Request) {
	merchantID := r.PathValue("merchantId")
	if merchantID == "" {
		writeError(w, errs.NewWithMsg(errs.ErrInvalidRequest, "merchantId is required"))
		return
	}

	var req revokeAppRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, errs.NewWithMsg(errs.ErrInvalidRequest, "invalid request body"))
		return
	}
	if req.UserID == "" {
		writeError(w, errs.NewWithMsg(errs.ErrInvalidRequest, "user_id is required"))
		return
	}

	err := h.svc.RevokeApp(r.Context(), req.UserID, merchantID)
	if err != nil {
		switch {
		case errors.Is(err, dashsvc.ErrUserNotFound):
			writeError(w, errs.New(errs.ErrUserNotFound))
		case errors.Is(err, dashsvc.ErrMerchantNotFound):
			writeError(w, errs.New(errs.ErrMerchantNotFound))
		case errors.Is(err, dashsvc.ErrConsentNotFound):
			writeError(w, errs.NewWithMsg(errs.ErrInvalidRequest, "no active consent for this merchant"))
		default:
			writeError(w, errs.NewWithMsg(errs.ErrServerError, err.Error()))
		}
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "revoked"})
}

type deleteAccountRequest struct {
	UserID string `json:"user_id"`
}

func (h *DashboardHandler) DeleteAccount(w http.ResponseWriter, r *http.Request) {
	var req deleteAccountRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, errs.NewWithMsg(errs.ErrInvalidRequest, "invalid request body"))
		return
	}
	if req.UserID == "" {
		writeError(w, errs.NewWithMsg(errs.ErrInvalidRequest, "user_id is required"))
		return
	}

	err := h.svc.DeleteAccount(r.Context(), req.UserID)
	if err != nil {
		if errors.Is(err, dashsvc.ErrUserNotFound) {
			writeError(w, errs.New(errs.ErrUserNotFound))
			return
		}
		writeError(w, errs.NewWithMsg(errs.ErrServerError, err.Error()))
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}
