package handler

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"

	devsvc "github.com/coleYab/troth/internal/service/developer"
	oauthsvc "github.com/coleYab/troth/internal/service/oauth"

	errs "github.com/coleYab/troth/internal/errors"
)

type DeveloperHandler struct {
	devSvc   *devsvc.Service
	oauthSvc *oauthsvc.Service
}

func NewDeveloperHandler(devSvc *devsvc.Service, oauthSvc *oauthsvc.Service) *DeveloperHandler {
	return &DeveloperHandler{devSvc: devSvc, oauthSvc: oauthSvc}
}

type registerAppRequest struct {
	Name         string   `json:"name"`
	RedirectURIs []string `json:"redirect_uris"`
}

type updateAppRequest struct {
	Name         string   `json:"name"`
	RedirectURIs []string `json:"redirect_uris"`
}

type sandboxProfileRequest struct {
	Profile string `json:"profile"`
}

type sandboxProfileResponse struct {
	AppID   string `json:"app_id"`
	Profile string `json:"profile"`
}

func (h *DeveloperHandler) RegisterApp(w http.ResponseWriter, r *http.Request) {
	var req registerAppRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, errs.NewWithMsg(errs.ErrInvalidRequest, "invalid request body"))
		return
	}

	result, err := h.devSvc.Register(r.Context(), &devsvc.RegisterParams{
		Name:         req.Name,
		RedirectURIs: req.RedirectURIs,
	})
	if err != nil {
		writeError(w, errs.NewWithMsg(errs.ErrInvalidRequest, err.Error()))
		return
	}

	writeJSON(w, http.StatusCreated, map[string]interface{}{
		"app":           result.App,
		"client_id":     result.ClientID,
		"client_secret": result.ClientSecret,
	})
}

func (h *DeveloperHandler) GetApp(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		writeError(w, errs.NewWithMsg(errs.ErrInvalidRequest, "app id is required"))
		return
	}

	app, err := h.devSvc.Get(r.Context(), id)
	if err != nil {
		if errors.Is(err, devsvc.ErrAppNotFound) {
			writeError(w, errs.New(errs.ErrAppNotFound))
			return
		}
		writeError(w, errs.NewWithMsg(errs.ErrServerError, "internal error"))
		return
	}

	writeJSON(w, http.StatusOK, app)
}

func (h *DeveloperHandler) UpdateApp(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		writeError(w, errs.NewWithMsg(errs.ErrInvalidRequest, "app id is required"))
		return
	}

	var req updateAppRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, errs.NewWithMsg(errs.ErrInvalidRequest, "invalid request body"))
		return
	}

	err := h.devSvc.Update(r.Context(), id, &devsvc.UpdateParams{
		Name:         req.Name,
		RedirectURIs: req.RedirectURIs,
	})
	if err != nil {
		if errors.Is(err, devsvc.ErrAppNotFound) {
			writeError(w, errs.New(errs.ErrAppNotFound))
			return
		}
		writeError(w, errs.NewWithMsg(errs.ErrInvalidRequest, err.Error()))
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "updated"})
}

func (h *DeveloperHandler) SetSandboxProfile(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")

	var req sandboxProfileRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, errs.NewWithMsg(errs.ErrInvalidRequest, "invalid request body"))
		return
	}

	err := h.devSvc.SetSandboxProfile(r.Context(), id, req.Profile)
	if err != nil {
		if errors.Is(err, devsvc.ErrAppNotFound) {
			writeError(w, errs.New(errs.ErrAppNotFound))
			return
		}
		if errors.Is(err, devsvc.ErrInvalidProfile) {
			writeError(w, errs.New(errs.ErrInvalidProfile))
			return
		}
		writeError(w, errs.NewWithMsg(errs.ErrServerError, "internal error"))
		return
	}

	writeJSON(w, http.StatusOK, sandboxProfileResponse{
		AppID:   id,
		Profile: req.Profile,
	})
}

func sha256Hash(data []byte) []byte {
	h := sha256.Sum256(data)
	return h[:]
}

func base64url(data []byte) string {
	return base64.RawURLEncoding.EncodeToString(data)
}

func respondWithAuthorizeError(w http.ResponseWriter, err error) {
	if errors.Is(err, oauthsvc.ErrClientNotFound) || errors.Is(err, oauthsvc.ErrClientNotApproved) {
		writeError(w, errs.New(errs.ErrInvalidClient))
		return
	}
	if errors.Is(err, oauthsvc.ErrInvalidRedirectURI) {
		writeError(w, errs.New(errs.ErrInvalidRequest))
		return
	}
	if errors.Is(err, oauthsvc.ErrConsentDenied) {
		writeError(w, errs.New(errs.ErrConsentDenied))
		return
	}
	writeError(w, errs.NewWithMsg(errs.ErrServerError, "authorization_failed"))
}

type sandboxLoginRequest struct {
	RedirectURI string `json:"redirect_uri"`
	Scope       string `json:"scope"`
}

type sandboxLoginResponse struct {
	Code         string `json:"code"`
	State        string `json:"state,omitempty"`
	CodeVerifier string `json:"code_verifier,omitempty"`
	ClientSecret string `json:"client_secret,omitempty"`
}

func (h *DeveloperHandler) SandboxLogin(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")

	app, err := h.devSvc.Get(r.Context(), id)
	if err != nil {
		if errors.Is(err, devsvc.ErrAppNotFound) {
			writeError(w, errs.New(errs.ErrAppNotFound))
			return
		}
		writeError(w, errs.NewWithMsg(errs.ErrServerError, "internal error"))
		return
	}

	if app.SandboxProfile == "" {
		writeError(w, errs.New(errs.ErrSandboxNotSet))
		return
	}

	var req sandboxLoginRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, errs.NewWithMsg(errs.ErrInvalidRequest, "invalid request body"))
		return
	}

	redirectURI := req.RedirectURI
	if redirectURI == "" {
		if len(app.RedirectURIs) > 0 {
			redirectURI = app.RedirectURIs[0]
		} else {
			writeError(w, errs.NewWithMsg(errs.ErrInvalidRequest, "redirect_uri is required"))
			return
		}
	}

	scope := req.Scope
	if scope == "" {
		scope = "openid"
	}

	sandboxUser, err := h.devSvc.ProvisionSandboxUser(r.Context(), app.ClientID, app.SandboxProfile)
	if err != nil {
		writeError(w, errs.NewWithMsg(errs.ErrServerError, "failed to provision sandbox user: "+err.Error()))
		return
	}

	codeVerifier := "sandbox-verifier-" + app.ClientID
	hashBytes := sha256Hash([]byte(codeVerifier))
	codeChallenge := base64url(hashBytes)

	authzResult, err := h.oauthSvc.Authorize(r.Context(), &oauthsvc.AuthorizeParams{
		ClientID:            app.ClientID,
		RedirectURI:         redirectURI,
		ResponseType:        "code",
		Scope:               scope,
		State:               "sandbox",
		CodeChallenge:       codeChallenge,
		CodeChallengeMethod: "S256",
		UserID:              sandboxUser.UserID,
	})
	if err != nil {
		respondWithAuthorizeError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, sandboxLoginResponse{
		Code:         authzResult.Code,
		State:        authzResult.State,
		CodeVerifier: codeVerifier,
	})
}
