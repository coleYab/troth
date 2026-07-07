package auth

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
)

type MethodHandler struct {
	svc *MethodService
}

func NewMethodHandler(svc *MethodService) *MethodHandler {
	return &MethodHandler{svc: svc}
}

type setupPINRequest struct {
	UserID string `json:"user_id"`
	PIN    string `json:"pin"`
}

type setupPasskeyBeginRequest struct {
	UserID      string `json:"user_id"`
	DisplayName string `json:"display_name"`
}

type setupPasskeyFinishRequest struct {
	ChallengeID       string `json:"challenge_id"`
	CredentialID      string `json:"credential_id"`
	AttestationObject string `json:"attestation_object"`
	ClientDataJSON    string `json:"client_data_json"`
	RawID             string `json:"raw_id"`
}

type verifyPINRequest struct {
	UserID string `json:"user_id"`
	PIN    string `json:"pin"`
}

type verifyPasskeyBeginRequest struct {
	UserID string `json:"user_id"`
}

type verifyPasskeyFinishRequest struct {
	ChallengeID       string `json:"challenge_id"`
	CredentialID      string `json:"credential_id"`
	AuthenticatorData string `json:"authenticator_data"`
	Signature         string `json:"signature"`
	ClientDataJSON    string `json:"client_data_json"`
	UserHandle        string `json:"user_handle"`
}

type verifyPasskeyFinishRequestCompat struct {
	ChallengeID       string `json:"challenge_id"`
	CredentialID      string `json:"credential_id"`
	AuthenticatorData string `json:"authenticator_data"`
	Signature         string `json:"signature"`
	ClientDataJSON    string `json:"client_data_json"`
	UserHandle        string `json:"user_handle"`
}

type apiResponse struct {
	Success bool        `json:"success"`
	Data    interface{} `json:"data,omitempty"`
	Error   string      `json:"error,omitempty"`
}

func writeAPIResponse(w http.ResponseWriter, status int, resp apiResponse) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(resp)
}

func (h *MethodHandler) SetupPIN(w http.ResponseWriter, r *http.Request) {
	var req setupPINRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeAPIResponse(w, http.StatusBadRequest, apiResponse{Error: "invalid request body"})
		return
	}

	if req.UserID == "" || req.PIN == "" {
		writeAPIResponse(w, http.StatusBadRequest, apiResponse{Error: "user_id and pin are required"})
		return
	}

	if err := h.svc.SetupPIN(r.Context(), req.UserID, req.PIN); err != nil {
		writeAPIResponse(w, http.StatusBadRequest, apiResponse{Error: err.Error()})
		return
	}

	writeAPIResponse(w, http.StatusOK, apiResponse{Success: true})
}

func (h *MethodHandler) VerifyPIN(w http.ResponseWriter, r *http.Request) {
	var req verifyPINRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeAPIResponse(w, http.StatusBadRequest, apiResponse{Error: "invalid request body"})
		return
	}

	if req.UserID == "" || req.PIN == "" {
		writeAPIResponse(w, http.StatusBadRequest, apiResponse{Error: "user_id and pin are required"})
		return
	}

	token, err := h.svc.VerifyPIN(r.Context(), req.UserID, req.PIN)
	if err != nil {
		if errors.Is(err, ErrAccountLocked) {
			lockedUntil := h.svc.LockedUntil(req.UserID)
			resp := apiResponse{
				Success: false,
				Error:   "account locked",
			}
			if lockedUntil != nil {
				resp.Data = map[string]interface{}{
					"locked_until": lockedUntil.Unix(),
				}
			}
			writeAPIResponse(w, http.StatusForbidden, resp)
			return
		}
		if errors.Is(err, ErrInvalidPIN) || errors.Is(err, ErrAuthMethodNotFound) {
			remaining := h.svc.RemainingPINAttempts(req.UserID)
			writeAPIResponse(w, http.StatusUnauthorized, apiResponse{
				Success: false,
				Error:   err.Error(),
				Data: map[string]interface{}{
					"remaining_attempts": remaining,
				},
			})
			return
		}
		writeAPIResponse(w, http.StatusInternalServerError, apiResponse{Error: "internal error"})
		return
	}

	writeAPIResponse(w, http.StatusOK, apiResponse{
		Success: true,
		Data: map[string]interface{}{
			"token":      token.Token,
			"expires_at": token.ExpiresAt,
		},
	})
}

func (h *MethodHandler) SetupPasskeyBegin(w http.ResponseWriter, r *http.Request) {
	var req setupPasskeyBeginRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeAPIResponse(w, http.StatusBadRequest, apiResponse{Error: "invalid request body"})
		return
	}

	if req.UserID == "" {
		writeAPIResponse(w, http.StatusBadRequest, apiResponse{Error: "user_id is required"})
		return
	}

	displayName := req.DisplayName
	if displayName == "" {
		displayName = req.UserID
	}

	opts, challengeID, err := h.svc.BeginPasskeySetup(r.Context(), req.UserID, displayName)
	if err != nil {
		writeAPIResponse(w, http.StatusInternalServerError, apiResponse{Error: err.Error()})
		return
	}

	challengeStr := fmt.Sprintf("%x", opts.Challenge)

	writeAPIResponse(w, http.StatusOK, apiResponse{
		Success: true,
		Data: map[string]interface{}{
			"challenge_id":  challengeID,
			"challenge":     challengeStr,
			"relying_party": opts.RelyingParty,
			"user_id":       opts.UserID,
			"display_name":  opts.UserDisplayName,
			"attestation":   opts.Attestation,
		},
	})
}

func (h *MethodHandler) SetupPasskeyFinish(w http.ResponseWriter, r *http.Request) {
	var req setupPasskeyFinishRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeAPIResponse(w, http.StatusBadRequest, apiResponse{Error: "invalid request body"})
		return
	}

	if req.ChallengeID == "" || req.CredentialID == "" {
		writeAPIResponse(w, http.StatusBadRequest, apiResponse{Error: "challenge_id and credential_id are required"})
		return
	}

	regReq := &RegistrationRequest{
		CredentialID:      req.CredentialID,
		AttestationObject: req.AttestationObject,
		ClientDataJSON:    req.ClientDataJSON,
		RawID:             req.RawID,
	}

	if err := h.svc.FinishPasskeySetup(r.Context(), req.ChallengeID, regReq); err != nil {
		writeAPIResponse(w, http.StatusBadRequest, apiResponse{Error: err.Error()})
		return
	}

	writeAPIResponse(w, http.StatusOK, apiResponse{Success: true})
}

func (h *MethodHandler) VerifyPasskeyBegin(w http.ResponseWriter, r *http.Request) {
	var req verifyPasskeyBeginRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeAPIResponse(w, http.StatusBadRequest, apiResponse{Error: "invalid request body"})
		return
	}

	if req.UserID == "" {
		writeAPIResponse(w, http.StatusBadRequest, apiResponse{Error: "user_id is required"})
		return
	}

	opts, challengeID, err := h.svc.BeginPasskeyVerify(r.Context(), req.UserID)
	if err != nil {
		if errors.Is(err, ErrAuthMethodNotFound) {
			writeAPIResponse(w, http.StatusNotFound, apiResponse{Error: "passkey not configured"})
			return
		}
		writeAPIResponse(w, http.StatusInternalServerError, apiResponse{Error: err.Error()})
		return
	}

	challengeStr := fmt.Sprintf("%x", opts.Challenge)

	writeAPIResponse(w, http.StatusOK, apiResponse{
		Success: true,
		Data: map[string]interface{}{
			"challenge_id":  challengeID,
			"challenge":     challengeStr,
			"relying_party": opts.RelyingParty,
			"timeout":       opts.Timeout,
		},
	})
}

func (h *MethodHandler) VerifyPasskeyFinish(w http.ResponseWriter, r *http.Request) {
	var req verifyPasskeyFinishRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeAPIResponse(w, http.StatusBadRequest, apiResponse{Error: "invalid request body"})
		return
	}

	if req.ChallengeID == "" || req.CredentialID == "" || req.UserHandle == "" {
		writeAPIResponse(w, http.StatusBadRequest, apiResponse{Error: "challenge_id, credential_id, and user_handle are required"})
		return
	}

	assertionReq := &AssertionRequest{
		CredentialID:      req.CredentialID,
		AuthenticatorData: req.AuthenticatorData,
		Signature:         req.Signature,
		ClientDataJSON:    req.ClientDataJSON,
		UserHandle:        req.UserHandle,
	}

	token, err := h.svc.FinishPasskeyVerify(r.Context(), req.ChallengeID, assertionReq)
	if err != nil {
		if errors.Is(err, ErrAccountLocked) {
			writeAPIResponse(w, http.StatusForbidden, apiResponse{Error: "account locked"})
			return
		}
		if errors.Is(err, ErrInvalidAssertion) || errors.Is(err, ErrAuthMethodNotFound) {
			writeAPIResponse(w, http.StatusUnauthorized, apiResponse{Error: err.Error()})
			return
		}
		writeAPIResponse(w, http.StatusInternalServerError, apiResponse{Error: "internal error"})
		return
	}

	writeAPIResponse(w, http.StatusOK, apiResponse{
		Success: true,
		Data: map[string]interface{}{
			"token":      token.Token,
			"expires_at": token.ExpiresAt,
		},
	})
}
