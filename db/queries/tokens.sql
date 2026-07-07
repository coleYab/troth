-- name: GetToken :one
SELECT token_id, jti, merchant_id, user_pairwise_id, issued_at, expires_at, revoked_at
FROM tokens
WHERE token_id = $1;

-- name: GetTokenByJTI :one
SELECT token_id, jti, merchant_id, user_pairwise_id, issued_at, expires_at, revoked_at
FROM tokens
WHERE jti = $1;

-- name: ListTokensByMerchant :many
SELECT token_id, jti, merchant_id, user_pairwise_id, issued_at, expires_at, revoked_at
FROM tokens
WHERE merchant_id = $1
ORDER BY issued_at DESC;

-- name: ListTokensByUser :many
SELECT token_id, jti, merchant_id, user_pairwise_id, issued_at, expires_at, revoked_at
FROM tokens
WHERE user_pairwise_id = $1
ORDER BY issued_at DESC;

-- name: ListActiveTokensByUser :many
SELECT token_id, jti, merchant_id, user_pairwise_id, issued_at, expires_at, revoked_at
FROM tokens
WHERE user_pairwise_id = $1 AND revoked_at IS NULL AND expires_at > NOW()
ORDER BY issued_at DESC;

-- name: CreateToken :one
INSERT INTO tokens (jti, merchant_id, user_pairwise_id, expires_at)
VALUES ($1, $2, $3, $4)
RETURNING token_id, jti, merchant_id, user_pairwise_id, issued_at, expires_at, revoked_at;

-- name: RevokeToken :exec
UPDATE tokens
SET revoked_at = NOW()
WHERE jti = $1 AND revoked_at IS NULL;

-- name: RevokeAllUserTokensForMerchant :exec
UPDATE tokens
SET revoked_at = NOW()
WHERE user_pairwise_id = $1 AND merchant_id = $2 AND revoked_at IS NULL;

-- name: DeleteExpiredTokens :exec
DELETE FROM tokens WHERE expires_at <= NOW();
