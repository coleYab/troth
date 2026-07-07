-- name: GetAuthorizationCode :one
SELECT code, client_id, user_id, scope, expires_at, used, created_at
FROM authorization_codes
WHERE code = $1;

-- name: CreateAuthorizationCode :one
INSERT INTO authorization_codes (code, client_id, user_id, scope, expires_at)
VALUES ($1, $2, $3, $4, $5)
RETURNING code, client_id, user_id, scope, expires_at, used, created_at;

-- name: MarkAuthorizationCodeUsed :exec
UPDATE authorization_codes
SET used = TRUE
WHERE code = $1;

-- name: ListAuthorizationCodesByClient :many
SELECT code, client_id, user_id, scope, expires_at, used, created_at
FROM authorization_codes
WHERE client_id = $1
ORDER BY created_at DESC;

-- name: ListAuthorizationCodesByUser :many
SELECT code, client_id, user_id, scope, expires_at, used, created_at
FROM authorization_codes
WHERE user_id = $1
ORDER BY created_at DESC;

-- name: DeleteExpiredAuthorizationCodes :exec
DELETE FROM authorization_codes WHERE expires_at <= NOW();

-- name: DeleteAuthorizationCode :exec
DELETE FROM authorization_codes WHERE code = $1;
