package handler

import (
	_ "embed"
	"net/http"
)

//go:embed verify-button.js
var verifyButtonJS string

type SDKHandler struct{}

func NewSDKHandler() *SDKHandler {
	return &SDKHandler{}
}

func (h *SDKHandler) VerifyButtonJS(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/javascript")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Write([]byte(verifyButtonJS))
}
