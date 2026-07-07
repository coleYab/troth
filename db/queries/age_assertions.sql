-- name: GetAgeAssertion :one
SELECT id, user_id, is_18_plus, source_claim_ref, issued_at, expires_at
FROM age_assertions
WHERE id = $1;

-- name: GetActiveAgeAssertionByUser :one
SELECT id, user_id, is_18_plus, source_claim_ref, issued_at, expires_at
FROM age_assertions
WHERE user_id = $1 AND expires_at > NOW()
ORDER BY issued_at DESC
LIMIT 1;

-- name: ListAgeAssertionsByUser :many
SELECT id, user_id, is_18_plus, source_claim_ref, issued_at, expires_at
FROM age_assertions
WHERE user_id = $1
ORDER BY issued_at DESC;

-- name: CreateAgeAssertion :one
INSERT INTO age_assertions (user_id, is_18_plus, source_claim_ref, expires_at)
VALUES ($1, $2, $3, $4)
RETURNING id, user_id, is_18_plus, source_claim_ref, issued_at, expires_at;

-- name: DeleteExpiredAgeAssertions :exec
DELETE FROM age_assertions WHERE expires_at <= NOW();
