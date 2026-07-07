-- name: GetAuditLog :one
SELECT id, actor, action, target, merchant_id, user_id, metadata, occurred_at
FROM audit_logs
WHERE id = $1;

-- name: ListAuditLogsByActor :many
SELECT id, actor, action, target, merchant_id, user_id, metadata, occurred_at
FROM audit_logs
WHERE actor = $1
ORDER BY occurred_at DESC;

-- name: ListAuditLogsByUser :many
SELECT id, actor, action, target, merchant_id, user_id, metadata, occurred_at
FROM audit_logs
WHERE user_id = $1
ORDER BY occurred_at DESC;

-- name: ListAuditLogsByMerchant :many
SELECT id, actor, action, target, merchant_id, user_id, metadata, occurred_at
FROM audit_logs
WHERE merchant_id = $1
ORDER BY occurred_at DESC;

-- name: ListAuditLogsByAction :many
SELECT id, actor, action, target, merchant_id, user_id, metadata, occurred_at
FROM audit_logs
WHERE action = $1
ORDER BY occurred_at DESC;

-- name: ListAuditLogsByTimeRange :many
SELECT id, actor, action, target, merchant_id, user_id, metadata, occurred_at
FROM audit_logs
WHERE occurred_at >= $1 AND occurred_at <= $2
ORDER BY occurred_at DESC;

-- name: CreateAuditLog :one
INSERT INTO audit_logs (actor, action, target, merchant_id, user_id, metadata)
VALUES ($1, $2, $3, $4, $5, $6)
RETURNING id, actor, action, target, merchant_id, user_id, metadata, occurred_at;
