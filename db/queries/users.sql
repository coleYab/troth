-- name: GetUser :one
SELECT id, pairwise_subject_id, esignet_subject_ref, auth_methods, created_at, updated_at
FROM users
WHERE id = $1;

-- name: GetUserByPairwiseSubjectID :one
SELECT id, pairwise_subject_id, esignet_subject_ref, auth_methods, created_at, updated_at
FROM users
WHERE pairwise_subject_id = $1;

-- name: ListUsers :many
SELECT id, pairwise_subject_id, esignet_subject_ref, auth_methods, created_at, updated_at
FROM users
ORDER BY created_at DESC;

-- name: CreateUser :one
INSERT INTO users (pairwise_subject_id, esignet_subject_ref, auth_methods)
VALUES ($1, $2, $3)
RETURNING id, pairwise_subject_id, esignet_subject_ref, auth_methods, created_at, updated_at;

-- name: UpdateUserAuthMethods :exec
UPDATE users
SET auth_methods = $2, updated_at = NOW()
WHERE id = $1;

-- name: DeleteUser :exec
DELETE FROM users WHERE id = $1;
