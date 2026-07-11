package errors

import "net/http"

type ErrorCode string

const (
	ErrInvalidClient        ErrorCode = "invalid_client"
	ErrInvalidGrant         ErrorCode = "invalid_grant"
	ErrInvalidRequest       ErrorCode = "invalid_request"
	ErrInvalidScope         ErrorCode = "invalid_scope"
	ErrUnauthorizedClient   ErrorCode = "unauthorized_client"
	ErrAccessDenied         ErrorCode = "access_denied"
	ErrUnsupportedGrantType ErrorCode = "unsupported_grant_type"
	ErrUnsupportedResponseType ErrorCode = "unsupported_response_type"

	ErrSessionRevoked   ErrorCode = "session_revoked"
	ErrUnderageUser     ErrorCode = "underage_user"
	ErrTokenExpired     ErrorCode = "token_expired"
	ErrInvalidToken     ErrorCode = "invalid_token"
	ErrServerError      ErrorCode = "server_error"
	ErrConsentDenied    ErrorCode = "consent_denied"
	ErrRateLimited      ErrorCode = "rate_limited"

	ErrAppNotFound       ErrorCode = "app_not_found"
	ErrInvalidProfile    ErrorCode = "invalid_profile"
	ErrMerchantNotFound  ErrorCode = "merchant_not_found"
	ErrUserNotFound      ErrorCode = "user_not_found"
	ErrSandboxNotSet     ErrorCode = "sandbox_profile_not_set"
	ErrConflict          ErrorCode = "conflict"
)

type Error struct {
	Code    ErrorCode `json:"error"`
	Message string    `json:"error_description,omitempty"`
	HTTP    int       `json:"-"`
}

func (e *Error) Error() string { return string(e.Code) + ": " + e.Message }

var catalog = map[ErrorCode]*Error{
	ErrInvalidClient:        {Code: ErrInvalidClient, Message: "invalid client credentials", HTTP: http.StatusUnauthorized},
	ErrInvalidGrant:         {Code: ErrInvalidGrant, Message: "invalid authorization grant", HTTP: http.StatusBadRequest},
	ErrInvalidRequest:       {Code: ErrInvalidRequest, Message: "invalid request", HTTP: http.StatusBadRequest},
	ErrInvalidScope:         {Code: ErrInvalidScope, Message: "invalid or empty scope", HTTP: http.StatusBadRequest},
	ErrUnauthorizedClient:   {Code: ErrUnauthorizedClient, Message: "client not authorized", HTTP: http.StatusBadRequest},
	ErrAccessDenied:         {Code: ErrAccessDenied, Message: "access denied by user", HTTP: http.StatusForbidden},
	ErrUnsupportedGrantType: {Code: ErrUnsupportedGrantType, Message: "unsupported grant type", HTTP: http.StatusBadRequest},
	ErrUnsupportedResponseType: {Code: ErrUnsupportedResponseType, Message: "unsupported response type", HTTP: http.StatusBadRequest},

	ErrSessionRevoked: {Code: ErrSessionRevoked, Message: "session has been revoked", HTTP: http.StatusOK},
	ErrUnderageUser:   {Code: ErrUnderageUser, Message: "user is underage", HTTP: http.StatusForbidden},
	ErrTokenExpired:   {Code: ErrTokenExpired, Message: "token has expired", HTTP: http.StatusOK},
	ErrInvalidToken:   {Code: ErrInvalidToken, Message: "token is invalid", HTTP: http.StatusOK},
	ErrServerError:    {Code: ErrServerError, Message: "server error", HTTP: http.StatusInternalServerError},
	ErrConsentDenied:  {Code: ErrConsentDenied, Message: "consent not granted", HTTP: http.StatusForbidden},
	ErrRateLimited:    {Code: ErrRateLimited, Message: "rate limit exceeded", HTTP: http.StatusTooManyRequests},

	ErrAppNotFound:      {Code: ErrAppNotFound, Message: "developer app not found", HTTP: http.StatusNotFound},
	ErrInvalidProfile:   {Code: ErrInvalidProfile, Message: "invalid sandbox profile", HTTP: http.StatusBadRequest},
	ErrMerchantNotFound: {Code: ErrMerchantNotFound, Message: "merchant not found", HTTP: http.StatusNotFound},
	ErrUserNotFound:     {Code: ErrUserNotFound, Message: "user not found", HTTP: http.StatusNotFound},
	ErrSandboxNotSet:    {Code: ErrSandboxNotSet, Message: "sandbox profile not set", HTTP: http.StatusBadRequest},
	ErrConflict:         {Code: ErrConflict, Message: "resource conflict", HTTP: http.StatusConflict},
}

func New(code ErrorCode) *Error {
	if e, ok := catalog[code]; ok {
		cp := *e
		return &cp
	}
	return &Error{Code: code, Message: "unknown error", HTTP: http.StatusInternalServerError}
}

func NewWithMsg(code ErrorCode, msg string) *Error {
	e := New(code)
	e.Message = msg
	return e
}

func StatusCode(code ErrorCode) int {
	if e, ok := catalog[code]; ok {
		return e.HTTP
	}
	return http.StatusInternalServerError
}
