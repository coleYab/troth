package auth

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"time"

	"github.com/coleYab/troth/internal/notification"
	"github.com/coleYab/troth/internal/repository"
)

type AuthHandler struct {
	cfg       *Config
	oidc      *OIDCClient
	store     *Store
	repos     *repository.Repositories
	notifSvc  *notification.Service
}

func NewAuthHandler(cfg *Config, oidc *OIDCClient, store *Store, repos *repository.Repositories) *AuthHandler {
	return &AuthHandler{
		cfg:   cfg,
		oidc:  oidc,
		store: store,
		repos: repos,
	}
}

func NewAuthHandlerWithNotifier(cfg *Config, oidc *OIDCClient, store *Store, repos *repository.Repositories, notifSvc *notification.Service) *AuthHandler {
	return &AuthHandler{
		cfg:      cfg,
		oidc:     oidc,
		store:    store,
		repos:    repos,
		notifSvc: notifSvc,
	}
}

func (h *AuthHandler) Login(w http.ResponseWriter, r *http.Request) {
	state, nonce := h.store.GenerateState()

	authURL := h.oidc.AuthorizeURL(state, nonce)

	http.Redirect(w, r, authURL, http.StatusFound)
}

type CallbackResponse struct {
	Success      bool   `json:"success"`
	UserID       string `json:"user_id,omitempty"`
	AgeAssertion string `json:"age_assertion_id,omitempty"`
	Is18Plus     *bool  `json:"is_18_plus,omitempty"`
	Error        string `json:"error,omitempty"`
}

func (h *AuthHandler) Callback(w http.ResponseWriter, r *http.Request) {
	resp := func(code int, cr CallbackResponse) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		json.NewEncoder(w).Encode(cr)
	}

	q := r.URL.Query()
	code := q.Get("code")
	state := q.Get("state")
	errorParam := q.Get("error")

	if errorParam != "" {
		slog.Warn("esignet returned error", "error", errorParam, "desc", q.Get("error_description"))
		resp(http.StatusBadRequest, CallbackResponse{
			Success: false,
			Error:   "authorization denied: " + errorParam,
		})
		return
	}

	if code == "" {
		resp(http.StatusBadRequest, CallbackResponse{
			Success: false,
			Error:   "missing authorization code",
		})
		return
	}

	nonce, ok := h.store.ConsumeState(state)
	if !ok {
		resp(http.StatusBadRequest, CallbackResponse{
			Success: false,
			Error:   "invalid or expired state parameter",
		})
		return
	}

	tokenResp, err := h.oidc.ExchangeCode(r.Context(), code)
	if err != nil {
		slog.Error("token exchange failed", "error", err)
		resp(http.StatusBadGateway, CallbackResponse{
			Success: false,
			Error:   "token exchange failed",
		})
		return
	}

	verifiedToken, err := h.oidc.VerifyIDToken(r.Context(), tokenResp.IDToken, nonce)
	if err != nil {
		slog.Error("id token verification failed", "error", err)
		resp(http.StatusBadGateway, CallbackResponse{
			Success: false,
			Error:   "id token verification failed",
		})
		return
	}

	if err := h.store.ConsumeNonce(nonce); err == false {
		nonceAlreadyUsed := true
		_ = nonceAlreadyUsed
	}

	user, err := h.repos.Users.GetByPairwiseSubjectID(r.Context(), verifiedToken.Subject)
	if err != nil {
		user, err = h.repos.Users.Create(r.Context(), verifiedToken.Subject, verifiedToken.Subject, []string{"esignet"})
		if err != nil {
			slog.Error("failed to create user", "error", err)
			resp(http.StatusInternalServerError, CallbackResponse{
				Success: false,
				Error:   "failed to create user",
			})
			return
		}
	}

	ageAssertionTTL := 24 * time.Hour
	if verifiedToken.Is18Plus != nil {
		expiresAt := time.Now().Add(ageAssertionTTL)
		ageAssertion, err := h.repos.AgeAssertions.Create(r.Context(), user.ID, *verifiedToken.Is18Plus, "esignet_id_token", expiresAt)
		if err != nil {
			slog.Error("failed to create age assertion", "error", err)
			resp(http.StatusInternalServerError, CallbackResponse{
				Success: false,
				Error:   "failed to create age assertion",
			})
			return
		}

		if h.notifSvc != nil {
			pushRecipient := ""
			smsRecipient := ""
			isNew, _ := h.notifSvc.HasExistingJob(r.Context(), user.ID, "", "age_assertion")
			if !isNew {
				for _, m := range user.AuthMethods {
					if m == "push" {
						pushRecipient = user.ID
					}
					if m == "sms" {
						smsRecipient = user.ID
					}
				}
				h.notifSvc.EnqueueJobs(r.Context(), user.ID, "", "age_assertion", pushRecipient, smsRecipient)
			}
		}

		resp(http.StatusOK, CallbackResponse{
			Success:      true,
			UserID:       user.ID,
			AgeAssertion: ageAssertion.ID,
			Is18Plus:     verifiedToken.Is18Plus,
		})
		return
	}

	resp(http.StatusOK, CallbackResponse{
		Success:  true,
		UserID:   user.ID,
		Is18Plus: nil,
		Error:    "no age claim present in ID token",
	})
}
