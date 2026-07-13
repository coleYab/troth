package handler

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	consentsvc "github.com/coleYab/troth/internal/service/consent"

	errs "github.com/coleYab/troth/internal/errors"
)

type ConsentHandler struct {
	svc *consentsvc.Service
}

func NewConsentHandler(svc *consentsvc.Service) *ConsentHandler {
	return &ConsentHandler{svc: svc}
}

type consentPreviewRequest struct {
	MerchantID string `json:"merchant_id"`
	Scope      string `json:"scope"`
}

type consentActionRequest struct {
	UserID     string   `json:"user_id"`
	MerchantID string   `json:"merchant_id"`
	Scopes     []string `json:"scopes,omitempty"`
}

type consentPreviewResponse struct {
	MerchantName    string   `json:"merchant_name"`
	MerchantID      string   `json:"merchant_id"`
	RequestedScopes []string `json:"requested_scopes"`
	DOBNotIncluded  bool     `json:"dob_not_included"`
	FINNotIncluded  bool     `json:"fin_not_included"`
}

type consentActionResponse struct {
	Success   bool   `json:"success"`
	ConsentID string `json:"consent_id,omitempty"`
	Error     string `json:"error,omitempty"`
}

func (h *ConsentHandler) Preview(w http.ResponseWriter, r *http.Request) {
	merchantID := r.URL.Query().Get("merchant_id")
	scope := r.URL.Query().Get("scope")

	if merchantID == "" {
		writeError(w, errs.NewWithMsg(errs.ErrInvalidRequest, "merchant_id is required"))
		return
	}

	scopes := parseScopes(scope)

	preview, err := h.svc.Preview(r.Context(), merchantID, scopes)
	if err != nil {
		if errors.Is(err, consentsvc.ErrMerchantNotFound) {
			writeError(w, errs.New(errs.ErrMerchantNotFound))
			return
		}
		writeError(w, errs.NewWithMsg(errs.ErrServerError, "internal error"))
		return
	}

	cleaned := consentsvc.StripPIIFromConsent(preview)

	resp := consentPreviewResponse{
		MerchantName:    cleaned.MerchantName,
		MerchantID:      cleaned.MerchantID,
		RequestedScopes: cleaned.RequestedScopes,
		DOBNotIncluded:  true,
		FINNotIncluded:  true,
	}

	writeJSON(w, http.StatusOK, resp)
}

func (h *ConsentHandler) Approve(w http.ResponseWriter, r *http.Request) {
	var req consentActionRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, errs.NewWithMsg(errs.ErrInvalidRequest, "invalid request body"))
		return
	}

	if req.UserID == "" || req.MerchantID == "" {
		writeError(w, errs.NewWithMsg(errs.ErrInvalidRequest, "user_id and merchant_id are required"))
		return
	}

	consent, err := h.svc.Approve(r.Context(), req.UserID, req.MerchantID, req.Scopes)
	if err != nil {
		if errors.Is(err, consentsvc.ErrMerchantNotFound) {
			writeError(w, errs.New(errs.ErrMerchantNotFound))
			return
		}
		writeError(w, errs.NewWithMsg(errs.ErrServerError, "failed to approve consent"))
		return
	}

	writeJSON(w, http.StatusOK, consentActionResponse{
		Success:   true,
		ConsentID: consent.ID,
	})
}

func (h *ConsentHandler) Deny(w http.ResponseWriter, r *http.Request) {
	var req consentActionRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, errs.NewWithMsg(errs.ErrInvalidRequest, "invalid request body"))
		return
	}

	if req.UserID == "" || req.MerchantID == "" {
		writeError(w, errs.NewWithMsg(errs.ErrInvalidRequest, "user_id and merchant_id are required"))
		return
	}

	if err := h.svc.Deny(r.Context(), req.UserID, req.MerchantID); err != nil {
		if errors.Is(err, consentsvc.ErrMerchantNotFound) {
			writeError(w, errs.New(errs.ErrMerchantNotFound))
			return
		}
		writeError(w, errs.NewWithMsg(errs.ErrServerError, "failed to deny consent"))
		return
	}

	writeJSON(w, http.StatusOK, consentActionResponse{
		Success: true,
	})
}

func parseScopes(scope string) []string {
	if scope == "" {
		return nil
	}
	return strings.Fields(scope)
}
