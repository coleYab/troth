# Notification Queue: Postgres-Backed Polling

## Why Postgres instead of Redis / asynq / river?

| Approach       | Pros                                          | Cons                                        |
|----------------|-----------------------------------------------|---------------------------------------------|
| **Postgres (this)** | Zero new infra — pgx already in go.mod. Transactional consistency with the rest of the system. Simple `jobs` table with status + `scheduled_at` for backoff. FIFO semantics are good enough. | Polling adds latency (~1 s). Not suitable for >100 K concurrent jobs. No built-in dead-letter. |
| Redis + asynq  | Sub-millisecond latency, built-in retry/dead-letter, scheduling, unique-by-key. | Requires running Redis. Adds DS dependency. Network unavailable blocked `go get` of asynq. |
| river (Postgres) | Genuine Postgres queue with advisory locks, retry, cron, callback hooks. | Requires external Go module not in cache. SQLC schema not compatible. |

### Decision

**Postgres-backed polling** wins because:

1. **No additional infrastructure** — the project already depends on `pgx/v5`. No Redis to manage, no new binaries.
2. **Transactional safety** — job creation, status updates, and delivery-attempt logging happen inside the same DB transaction context as the rest of the domain operations.
3. **Simple to test** — the mock `JobRepository` is an in-memory map, allowing fast unit tests without Docker.
4. **Good enough** — the notification volume for an age-verification IdP is modest (one job per consent grant, plus one per age-assertion issuance). A poll interval of 1 s and batch size of 10 is ample.

### Schema (conceptual)

```sql
CREATE TABLE notification_jobs (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id      UUID NOT NULL REFERENCES users(id),
    merchant_id  TEXT NOT NULL,
    provider     TEXT NOT NULL CHECK (provider IN ('push', 'sms')),
    payload      JSONB,
    status       TEXT NOT NULL DEFAULT 'queued' CHECK (status IN ('queued','processing','sent','failed')),
    retry_count  INT NOT NULL DEFAULT 0,
    max_retries  INT NOT NULL DEFAULT 3,
    last_error   TEXT,
    scheduled_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE delivery_attempts (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    job_id        UUID NOT NULL REFERENCES notification_jobs(id),
    provider      TEXT NOT NULL,
    status        TEXT NOT NULL,
    error_message TEXT,
    attempted_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
```
