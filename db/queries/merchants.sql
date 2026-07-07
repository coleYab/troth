-- name: GetMerchant :one
SELECT client_id, client_secret_hash, name, status, redirect_uris, rate_limit_tier, created_at, updated_at
FROM merchants
WHERE client_id = $1;

-- name: ListMerchantsByStatus :many
SELECT client_id, client_secret_hash, name, status, redirect_uris, rate_limit_tier, created_at, updated_at
FROM merchants
WHERE status = $1
ORDER BY created_at DESC;

-- name: ListMerchantsByUser :many
SELECT DISTINCT m.client_id, m.client_secret_hash, m.name, m.status, m.redirect_uris, m.rate_limit_tier, m.created_at, m.updated_at
FROM merchants m
JOIN consents c ON c.merchant_id = m.client_id
WHERE c.user_id = $1
ORDER BY m.created_at DESC;

-- name: CreateMerchant :one
INSERT INTO merchants (client_id, client_secret_hash, name, redirect_uris, rate_limit_tier)
VALUES ($1, $2, $3, $4, $5)
RETURNING client_id, client_secret_hash, name, status, redirect_uris, rate_limit_tier, created_at, updated_at;

-- name: UpdateMerchantStatus :exec
UPDATE merchants
SET status = $2, updated_at = NOW()
WHERE client_id = $1;

-- name: UpdateMerchant :exec
UPDATE merchants
SET name = $2, redirect_uris = $3, rate_limit_tier = $4, updated_at = NOW()
WHERE client_id = $1;

-- name: DeleteMerchant :exec
DELETE FROM merchants WHERE client_id = $1;
