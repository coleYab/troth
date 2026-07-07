-- name: GetNotification :one
SELECT id, user_id, type, payload, channel, sent_at, read_at
FROM notifications
WHERE id = $1;

-- name: ListNotificationsByUser :many
SELECT id, user_id, type, payload, channel, sent_at, read_at
FROM notifications
WHERE user_id = $1
ORDER BY sent_at DESC;

-- name: ListUnreadNotificationsByUser :many
SELECT id, user_id, type, payload, channel, sent_at, read_at
FROM notifications
WHERE user_id = $1 AND read_at IS NULL
ORDER BY sent_at DESC;

-- name: ListNotificationsByType :many
SELECT id, user_id, type, payload, channel, sent_at, read_at
FROM notifications
WHERE type = $1
ORDER BY sent_at DESC;

-- name: CreateNotification :one
INSERT INTO notifications (user_id, type, payload, channel)
VALUES ($1, $2, $3, $4)
RETURNING id, user_id, type, payload, channel, sent_at, read_at;

-- name: MarkNotificationRead :exec
UPDATE notifications
SET read_at = NOW()
WHERE id = $1 AND read_at IS NULL;

-- name: DeleteNotification :exec
DELETE FROM notifications WHERE id = $1;

-- name: DeleteOldNotifications :exec
DELETE FROM notifications WHERE sent_at < NOW() - INTERVAL '90 days';
