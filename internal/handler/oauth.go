package handler

import (
	"errors"
	"log/slog"
	"net/http"

	oauthsvc "github.com/coleYab/troth/internal/service/oauth"

	errs "github.com/coleYab/troth/internal/errors"
)

type OAuthHandler struct {
	svc *oauthsvc.Service
}

func NewOAuthHandler(svc *oauthsvc.Service) *OAuthHandler {
	return &OAuthHandler{svc: svc}
}

func (h *OAuthHandler) Authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()

	clientID := q.Get("client_id")
	redirectURI := q.Get("redirect_uri")
	responseType := q.Get("response_type")
	scope := q.Get("scope")
	state := q.Get("state")
	codeChallenge := q.Get("code_challenge")
	codeChallengeMethod := q.Get("code_challenge_method")
	userID := q.Get("user_id")

	if clientID == "" || redirectURI == "" {
		errURL := oauthsvc.BuildRedirectError(
			redirectURI, state,
			"invalid_request",
			"client_id and redirect_uri are required",
		)
		if redirectURI == "" {
			http.Error(w, "client_id and redirect_uri are required", http.StatusBadRequest)
			return
		}
		http.Redirect(w, r, errURL, http.StatusFound)
		return
	}

	result, err := h.svc.Authorize(r.Context(), &oauthsvc.AuthorizeParams{
		ClientID:           clientID,
		RedirectURI:        redirectURI,
		ResponseType:       responseType,
		Scope:              scope,
		State:              state,
		CodeChallenge:      codeChallenge,
		CodeChallengeMethod: codeChallengeMethod,
		UserID:             userID,
	})
	if err != nil {
		slog.Warn("authorize failed", "client_id", clientID, "error", err)

		oauthErr := errs.ErrServerError
		oauthDesc := "authorization failed"

		switch {
		case errors.Is(err, oauthsvc.ErrClientNotFound), errors.Is(err, oauthsvc.ErrClientNotApproved):
			oauthErr = errs.ErrUnauthorizedClient
			oauthDesc = "client not found or not approved"
		case errors.Is(err, oauthsvc.ErrInvalidRedirectURI):
			oauthErr = errs.ErrInvalidRequest
			oauthDesc = "redirect_uri mismatch"
		case errors.Is(err, oauthsvc.ErrUnsupportedResponseType):
			oauthErr = errs.ErrUnsupportedResponseType
			oauthDesc = "response_type must be code"
		case errors.Is(err, oauthsvc.ErrMissingCodeChallenge):
			oauthErr = errs.ErrInvalidRequest
			oauthDesc = "code_challenge required"
		case errors.Is(err, oauthsvc.ErrInvalidCodeChallengeMethod):
			oauthErr = errs.ErrInvalidRequest
			oauthDesc = "code_challenge_method must be S256"
		case errors.Is(err, oauthsvc.ErrInvalidScope):
			oauthErr = errs.ErrInvalidScope
			oauthDesc = "invalid or empty scope"
		case errors.Is(err, oauthsvc.ErrConsentDenied):
			oauthErr = errs.ErrAccessDenied
			oauthDesc = "consent not granted"
		}

		errURL := oauthsvc.BuildRedirectError(redirectURI, state, string(oauthErr), oauthDesc)
		http.Redirect(w, r, errURL, http.StatusFound)
		return
	}

	redirectTo := result.Code
	if result.State != "" {
		redirectTo += "&state=" + result.State
	}
	location := redirectURI + "?code=" + redirectTo

	slog.Info("authorize success",
		"client_id", clientID,
		"user_id", userID,
	)

	http.Redirect(w, r, location, http.StatusFound)
}

func (h *OAuthHandler) Token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeError(w, errs.NewWithMsg(errs.ErrInvalidRequest, "invalid form"))
		return
	}

	grantType := r.Form.Get("grant_type")
	if grantType != "authorization_code" {
		writeError(w, errs.New(errs.ErrUnsupportedGrantType))
		return
	}

	result, err := h.svc.Token(r.Context(), &oauthsvc.TokenParams{
		ClientID:     r.Form.Get("client_id"),
		ClientSecret: r.Form.Get("client_secret"),
		Code:         r.Form.Get("code"),
		RedirectURI:  r.Form.Get("redirect_uri"),
		CodeVerifier: r.Form.Get("code_verifier"),
	})
	if err != nil {
		slog.Warn("token exchange failed", "error", err)

		switch {
		case errors.Is(err, oauthsvc.ErrInvalidClient):
			writeError(w, errs.New(errs.ErrInvalidClient))
		case errors.Is(err, oauthsvc.ErrUnderageUser):
			writeError(w, errs.New(errs.ErrUnderageUser))
		case errors.Is(err, oauthsvc.ErrCodeReuseDetected), errors.Is(err, oauthsvc.ErrCodeExpired):
			writeError(w, errs.New(errs.ErrInvalidGrant))
		default:
			writeError(w, errs.New(errs.ErrInvalidGrant))
		}
		return
	}

	writeJSON(w, http.StatusOK, result)
}

func (h *OAuthHandler) Introspect(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeError(w, errs.New(errs.ErrInvalidRequest))
		return
	}

	token := r.Form.Get("token")
	if token == "" {
		token = r.Form.Get("access_token")
	}
	if token == "" {
		writeError(w, errs.NewWithMsg(errs.ErrInvalidRequest, "token is required"))
		return
	}

	result, err := h.svc.Introspect(r.Context(), &oauthsvc.IntrospectParams{
		Token:    token,
		ClientID: r.Form.Get("client_id"),
	})
	if err != nil {
		slog.Warn("introspect failed", "error", err)
		errBody := errs.New(errs.ErrServerError)
		writeJSON(w, http.StatusOK, map[string]interface{}{"active": false, "error": string(errBody.Code)})
		return
	}

	if !result.Active {
		errCode := result.Error
		if errCode == "" {
			errCode = "invalid_token"
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"active": false, "error": errCode})
		return
	}

	writeJSON(w, http.StatusOK, result)
}

func (h *OAuthHandler) VerifyStatus(w http.ResponseWriter, r *http.Request) {
	token := r.URL.Query().Get("token")
	if token == "" {
		authHdr := r.Header.Get("Authorization")
		if len(authHdr) > 7 && authHdr[:7] == "Bearer " {
			token = authHdr[7:]
		}
	}
	if token == "" {
		writeError(w, errs.NewWithMsg(errs.ErrInvalidRequest, "token is required"))
		return
	}

	result, err := h.svc.VerifyStatus(r.Context(), token)
	if err != nil {
		slog.Warn("verify status failed", "error", err)
		errBody := errs.New(errs.ErrServerError)
		writeJSON(w, http.StatusOK, map[string]interface{}{"valid": false, "error": string(errBody.Code)})
		return
	}

	if !result.Valid {
		writeJSON(w, http.StatusOK, result)
		return
	}

	writeJSON(w, http.StatusOK, result)
}

func (h *OAuthHandler) JWKS(w http.ResponseWriter, r *http.Request) {
	jwks := h.svc.JWKS()
	writeJSON(w, http.StatusOK, jwks)
}
