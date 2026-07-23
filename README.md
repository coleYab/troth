# Troth

OIDC relying-party for Fayda eSignet — consent management, fast re-auth,
developer sandbox, and admin dashboard.

### Data flow

1. **User** registers via eSignet OIDC → age assertion stored (no DOB/FIN).
2. **Developer** registers an app → receives `client_id` + `client_secret`.
3. **User** previews/approves consent for a merchant.
4. **OAuth** Authorize (PKCE S256) → code → Token (RS256/ES256 JWT with `is_18_plus`).
5. **RP** introspects (`/oauth/introspect`) or verifies locally via `/.well-known/jwks.json`.
6. **Dashboard** lists linked apps, audit history, revoke consent cascade.
7. **Admin** manages merchants (approve/suspend/rate-limit).
8. **Account deletion** cascades through all records; legal hold anonymizes PII.

## Quick start

```bash
make run

make test

make test-integration
```

## Environment variables

| Variable                     | Default      | Description                                      |
|------------------------------|--------------|--------------------------------------------------|
| `SERVER_PORT`                | `8080`       | HTTP listen port                                 |
| `DATABASE_DSN`               | `""`         | PostgreSQL DSN (empty = in-memory mocks)         |
| `LOG_LEVEL`                  | `info`       | Log level (debug, info, warn, error)             |
| `ENVIRONMENT`                | `development` | Runtime environment                             |
| `ADMIN_API_KEY`              | `""`         | Static API key for admin endpoints               |
| `JWT_SECRET_KEY`             | `""`         | HMAC secret (not used — RSA/ECDSA keys generated)|
| `LEGAL_HOLD_RETENTION_DAYS` | `90`         | Days to retain PII under legal hold              |
| `ENCRYPTION_KEY`             | `""`         | 32-byte base64 key for field-level encryption    |

## Sandbox mode

Developers can test their integration without real user data:

1. Register an app → `POST /developer/apps`
2. Set a sandbox profile → `POST /developer/apps/{id}/sandbox-profile`
   - `adult`: creates an 18+ test user
   - `underage`: creates a minor (token issuance denied)
   - `error`: eSignet connection fails
3. Run sandbox login → `POST /developer/apps/{id}/sandbox-login`
   - Provisions a mock user, runs OAuth Authorize
   - Returns `code` + `code_verifier`
4. Exchange code → `POST /oauth/token` (use provided `code_verifier`)
5. Introspect → `POST /oauth/introspect` with the access token

All sandbox operations use the in-memory mock store — no external IdP needed.

## Endpoints by persona

### System
| Method | Path                 | Description              |
|--------|----------------------|--------------------------|
| GET    | `/healthz`           | Liveness probe           |
| GET    | `/readyz`            | Readiness probe (DB)     |
| GET    | `/metrics`           | Prometheus metrics       |

### End-User Auth
| Method | Path                               | Description                      |
|--------|------------------------------------|----------------------------------|
| POST   | `/auth/register`                   | Register user (PIN + WebAuthn)   |
| POST   | `/auth/login`                      | Authenticate with PIN            |
| POST   | `/auth/webauthn/register/begin`    | Start WebAuthn registration      |
| POST   | `/auth/webauthn/register/complete` | Complete WebAuthn registration   |
| POST   | `/auth/webauthn/login/begin`       | Start WebAuthn assertion         |
| POST   | `/auth/webauthn/login/complete`    | Complete WebAuthn assertion      |
| GET    | `/auth/lockout-status`            | Check lockout status             |

### End-User Consent
| Method | Path               | Description          |
|--------|--------------------|----------------------|
| GET    | `/consent/preview` | Preview consent      |
| POST   | `/consent/approve` | Approve consent      |
| POST   | `/consent/deny`    | Deny consent         |

### OAuth (used by Relying Parties)
| Method | Path                     | Description                     |
|--------|--------------------------|---------------------------------|
| GET    | `/oauth/authorize`        | OAuth authorize (PKCE S256)     |
| POST   | `/oauth/token`            | Token exchange                  |
| POST   | `/oauth/introspect`       | Token introspection (RFC 7662)  |
| GET    | `/verify-status`          | Lightweight token check         |
| GET    | `/.well-known/jwks.json`  | JWKS for signature verification |

### Developer
| Method | Path                                      | Description               |
|--------|-------------------------------------------|---------------------------|
| POST   | `/developer/apps`                         | Register app              |
| GET    | `/developer/apps/{id}`                    | Get app details           |
| PUT    | `/developer/apps/{id}`                    | Update app                |
| POST   | `/developer/apps/{id}/sandbox-profile`    | Set sandbox profile       |
| POST   | `/developer/apps/{id}/sandbox-login`      | Run sandbox OAuth flow    |
| GET    | `/sdk/verify-button.js`                   | Embeddable verify button  |

### Dashboard (End-User Account Management)
| Method | Path                                      | Description                   |
|--------|-------------------------------------------|-------------------------------|
| GET    | `/dashboard/linked-apps`                  | List linked merchant apps     |
| GET    | `/dashboard/audit-history`                | Audit history (cursor paged)  |
| POST   | `/dashboard/apps/{merchantId}/revoke`     | Revoke consent + tokens      |
| DELETE | `/dashboard/account`                      | Delete account (legal hold)   |

### Admin
| Method | Path                                      | Description               |
|--------|-------------------------------------------|---------------------------|
| GET    | `/admin/merchants`                        | List merchants            |
| POST   | `/admin/merchants/{id}/approve`           | Approve merchant          |
| POST   | `/admin/merchants/{id}/suspend`           | Suspend merchant          |
| POST   | `/admin/merchants/{id}/rate-limit`        | Set rate-limit tier       |
| GET    | `/admin/system/health-detail`             | Detailed system health    |

## Standard error codes

All endpoints return structured errors with `error` and `error_description` fields.

| Code                     | HTTP Status  | Description               |
|--------------------------|-------------|---------------------------|
| `invalid_client`         | 401         | Invalid client credentials|
| `invalid_grant`          | 400         | Invalid auth grant        |
| `invalid_request`        | 400         | Malformed request         |
| `invalid_scope`          | 400         | Invalid scope             |
| `unauthorized_client`    | 400         | Client not authorized     |
| `access_denied`          | 403         | User denied consent       |
| `unsupported_grant_type` | 400         | Unsupported grant type    |
| `session_revoked`        | 200         | Session was revoked       |
| `underage_user`          | 403         | User is under 18          |
| `token_expired`          | 200         | Token has expired         |
| `invalid_token`          | 200         | Token is invalid          |
| `server_error`           | 500         | Internal server error     |
| `consent_denied`         | 403         | Consent not granted       |
| `rate_limited`           | 429         | Rate limit exceeded       |
| `app_not_found`          | 404         | Developer app not found   |
| `merchant_not_found`     | 404         | Merchant not found        |
| `user_not_found`         | 404         | User not found            |

## Security design

- **No PII stored**: DOB and FIN are read during eSignet OIDC exchange, used
  only for the `is_18_plus` assertion, then discarded. Enforced at the service
  layer via `StripPII`.
- **No plaintext DOB/FIN columns**: verified by compile-time reflection tests
  (`internal/domain/schema_test.go`).
- **PKCE S256 only**: plain code challenge method rejected.
- **RS256/ES256 only**: HS256 and `none` algorithms rejected at every
  signing/verification call site. Verified by `validateAlg` guard and unit tests.
- **Code family revocation**: reusing an authorization code revokes the entire
  code family (OAuth Security BCP).
- **Field-level encryption**: sensitive stored references (e.g., eSignet subject
  ref) encrypted with AES-GCM; key managed via `KeyManager` interface.
- **Legal hold cascade**: accounts under legal hold are anonymized (PII cleared)
  instead of deleted.
- **Rate limiting**: per-client-ID sliding window rate limiter.
- **Correlation IDs**: every request gets a unique request ID logged with all
  log lines.
