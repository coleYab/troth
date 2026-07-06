-- name: GetAdminUser :one
SELECT id, email, password_hash, created_at
FROM admin_users
WHERE id = $1;

-- name: GetAdminUserByEmail :one
SELECT id, email, password_hash, created_at
FROM admin_users
WHERE email = $1;

-- name: ListAdminUsers :many
SELECT id, email, password_hash, created_at
FROM admin_users
ORDER BY created_at DESC;

-- name: CreateAdminUser :one
INSERT INTO admin_users (email, password_hash)
VALUES ($1, $2)
RETURNING id, email, password_hash, created_at;

-- name: DeleteAdminUser :exec
DELETE FROM admin_users WHERE id = $1;

-- name: GetRole :one
SELECT id, name, description, created_at
FROM roles
WHERE id = $1;

-- name: GetRoleByName :one
SELECT id, name, description, created_at
FROM roles
WHERE name = $1;

-- name: ListRoles :many
SELECT id, name, description, created_at
FROM roles
ORDER BY name;

-- name: CreateRole :one
INSERT INTO roles (name, description)
VALUES ($1, $2)
RETURNING id, name, description, created_at;

-- name: DeleteRole :exec
DELETE FROM roles WHERE id = $1;

-- name: AssignRoleToAdmin :exec
INSERT INTO admin_user_roles (admin_user_id, role_id)
VALUES ($1, $2)
ON CONFLICT DO NOTHING;

-- name: RemoveRoleFromAdmin :exec
DELETE FROM admin_user_roles
WHERE admin_user_id = $1 AND role_id = $2;

-- name: ListRolesByAdmin :many
SELECT r.id, r.name, r.description, r.created_at
FROM roles r
JOIN admin_user_roles aur ON aur.role_id = r.id
WHERE aur.admin_user_id = $1
ORDER BY r.name;

-- name: ListAdminsByRole :many
SELECT au.id, au.email, au.password_hash, au.created_at
FROM admin_users au
JOIN admin_user_roles aur ON aur.admin_user_id = au.id
WHERE aur.role_id = $1
ORDER BY au.email;
