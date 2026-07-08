package auth

import (
	"context"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/coleYab/troth/internal/telemetry"
)

type OIDCConfig struct {
	Issuer       string
	ClientID     string
	ClientSecret string
	RedirectURI  string
	Scopes       []string
	HTTPClient   *http.Client
	Leeway       time.Duration
	Now          func() time.Time
}

type OIDCClient struct {
	cfg     OIDCConfig
	metrics *telemetry.Metrics
}

func NewOIDCClient(cfg OIDCConfig) *OIDCClient {
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = http.DefaultClient
	}
	if cfg.Leeway == 0 {
		cfg.Leeway = 30 * time.Second
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &OIDCClient{cfg: cfg}
}

func NewOIDCClientWithMetrics(cfg OIDCConfig, m *telemetry.Metrics) *OIDCClient {
	c := NewOIDCClient(cfg)
	c.metrics = m
	return c
}

func (c *OIDCClient) AuthorizeURL(state, nonce string) string {
	v := url.Values{}
	v.Set("response_type", "code")
	v.Set("client_id", c.cfg.ClientID)
	v.Set("redirect_uri", c.cfg.RedirectURI)
	v.Set("scope", strings.Join(c.cfg.Scopes, " "))
	v.Set("state", state)
	v.Set("nonce", nonce)

	authURL := strings.TrimSuffix(c.cfg.Issuer, "/") + "/authorize?" + v.Encode()
	return authURL
}

type TokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
	IDToken      string `json:"id_token"`
}

type OIDCJWKS struct {
	Keys []JWK `json:"keys"`
}

func (c *OIDCClient) FetchJWKS(ctx context.Context) (*JWKS, error) {
	jwksURL := strings.TrimSuffix(c.cfg.Issuer, "/") + "/jwks"

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURL, nil)
	if err != nil {
		return nil, fmt.Errorf("create jwks request: %w", err)
	}

	start := time.Now()
	resp, err := c.cfg.HTTPClient.Do(req)
	duration := time.Since(start)
	if err != nil {
		if c.metrics != nil {
			c.metrics.EsignetErrors.WithLabelValues("fetch_jwks").Inc()
			c.metrics.EsignetLatency.WithLabelValues("fetch_jwks", "error").Observe(duration.Seconds())
		}
		return nil, fmt.Errorf("fetch jwks: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		if c.metrics != nil {
			c.metrics.EsignetErrors.WithLabelValues("fetch_jwks").Inc()
			c.metrics.EsignetLatency.WithLabelValues("fetch_jwks", "error").Observe(duration.Seconds())
		}
		return nil, fmt.Errorf("jwks endpoint returned %d", resp.StatusCode)
	}

	if c.metrics != nil {
		c.metrics.EsignetLatency.WithLabelValues("fetch_jwks", "ok").Observe(duration.Seconds())
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read jwks body: %w", err)
	}

	var jwks JWKS
	if err := json.Unmarshal(body, &jwks); err != nil {
		return nil, fmt.Errorf("unmarshal jwks: %w", err)
	}

	return &jwks, nil
}

func (c *OIDCClient) ExchangeCode(ctx context.Context, code string) (*TokenResponse, error) {
	tokenURL := strings.TrimSuffix(c.cfg.Issuer, "/") + "/token"

	v := url.Values{}
	v.Set("grant_type", "authorization_code")
	v.Set("code", code)
	v.Set("redirect_uri", c.cfg.RedirectURI)
	v.Set("client_id", c.cfg.ClientID)
	v.Set("client_secret", c.cfg.ClientSecret)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(v.Encode()))
	if err != nil {
		return nil, fmt.Errorf("create token request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	start := time.Now()
	resp, err := c.cfg.HTTPClient.Do(req)
	duration := time.Since(start)
	if err != nil {
		if c.metrics != nil {
			c.metrics.EsignetErrors.WithLabelValues("exchange_code").Inc()
			c.metrics.EsignetLatency.WithLabelValues("exchange_code", "error").Observe(duration.Seconds())
		}
		return nil, fmt.Errorf("token request: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read token response: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		if c.metrics != nil {
			c.metrics.EsignetErrors.WithLabelValues("exchange_code").Inc()
			c.metrics.EsignetLatency.WithLabelValues("exchange_code", "error").Observe(duration.Seconds())
		}
		return nil, fmt.Errorf("token endpoint returned %d: %s", resp.StatusCode, string(body))
	}

	if c.metrics != nil {
		c.metrics.EsignetLatency.WithLabelValues("exchange_code", "ok").Observe(duration.Seconds())
	}

	var tr TokenResponse
	if err := json.Unmarshal(body, &tr); err != nil {
		return nil, fmt.Errorf("unmarshal token response: %w", err)
	}

	return &tr, nil
}

func (c *OIDCClient) VerifyIDToken(ctx context.Context, rawIDToken string, expectedNonce string) (*VerifiedIDToken, error) {
	header, payload, signature, err := ParseJWT(rawIDToken)
	if err != nil {
		return nil, fmt.Errorf("parse id token: %w", err)
	}

	if header.Alg != "RS256" {
		return nil, fmt.Errorf("unsupported alg: %s (expected RS256)", header.Alg)
	}

	jwks, err := c.FetchJWKS(ctx)
	if err != nil {
		return nil, fmt.Errorf("fetch jwks: %w", err)
	}

	var matchedKey *JWK
	for _, key := range jwks.Keys {
		if header.Kid == "" || key.Kid == header.Kid {
			matchedKey = &key
			break
		}
	}
	if matchedKey == nil {
		return nil, fmt.Errorf("no matching JWK found for kid %q", header.Kid)
	}

	publicKey, err := JWKToPublicKey(*matchedKey)
	if err != nil {
		return nil, fmt.Errorf("convert JWK to public key: %w", err)
	}

	rsaKey, ok := publicKey.(*rsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("expected RSA public key from JWK")
	}

	signingInput := rawIDToken[:strings.LastIndex(rawIDToken, ".")]
	if err := VerifyRS256(rsaKey, []byte(signingInput), signature); err != nil {
		return nil, fmt.Errorf("signature verification failed: %w", err)
	}

	claims, err := ParseIDTokenClaims(payload)
	if err != nil {
		return nil, fmt.Errorf("parse claims: %w", err)
	}

	if err := ValidateIDToken(claims, c.cfg.Issuer, c.cfg.ClientID, expectedNonce, c.cfg.Leeway); err != nil {
		return nil, fmt.Errorf("validate id token: %w", err)
	}

	is18Plus, discardedDOB, discardedFIN := ExtractAgeFromToken(claims)

	if discardedDOB || discardedFIN {
		slog.Warn("PII claim discarded from ID token",
			"discarded_dob", discardedDOB,
			"discarded_fin", discardedFIN,
			"subject", claims.Subject,
		)
	}

	return &VerifiedIDToken{
		Claims:       claims,
		Subject:      claims.Subject,
		Is18Plus:     is18Plus,
		DiscardedDOB: discardedDOB,
		DiscardedFIN: discardedFIN,
	}, nil
}
