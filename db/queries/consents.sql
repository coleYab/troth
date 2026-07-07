-- name: GetConsent :one
SELECT id, user_id, merchant_id, scopes_granted, granted_at, revoked_at
FROM consents
WHERE id = $1;

-- name: GetActiveConsent :one
SELECT id, user_id, merchant_id, scopes_granted, granted_at, revoked_at
FROM consents
WHERE user_id = $1 AND merchant_id = $2 AND revoked_at IS NULL;

-- name: ListConsentsByUser :many
SELECT id, user_id, merchant_id, scopes_granted, granted_at, revoked_at
FROM consents
WHERE user_id = $1
ORDER BY granted_at DESC;

-- name: ListActiveConsentsByUser :many
SELECT id, user_id, merchant_id, scopes_granted, granted_at, revoked_at
FROM consents
WHERE user_id = $1 AND revoked_at IS NULL
ORDER BY granted_at DESC;

-- name: ListConsentsByMerchant :many
SELECT id, user_id, merchant_id, scopes_granted, granted_at, revoked_at
FROM consents
WHERE merchant_id = $1
ORDER BY granted_at DESC;

-- name: CreateConsent :one
INSERT INTO consents (user_id, merchant_id, scopes_granted)
VALUES ($1, $2, $3)
ON CONFLICT (user_id, merchant_id)
DO UPDATE SET scopes_granted = EXCLUDED.scopes_granted, revoked_at = NULL, granted_at = NOW()
RETURNING id, user_id, merchant_id, scopes_granted, granted_at, revoked_at;

-- name: RevokeConsent :exec
UPDATE consents
SET revoked_at = NOW()
WHERE user_id = $1 AND merchant_id = $2 AND revoked_at IS NULL;

-- name: DeleteConsent :exec
DELETE FROM consents WHERE id = $1;
