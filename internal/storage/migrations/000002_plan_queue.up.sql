-- Fila de campanhas sugeridas manualmente (POST /api/v1/plan/enqueue).
-- O planner apenas SUGERE; nada aqui dispara execução.
CREATE TABLE plan_queue (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    inject_id    TEXT NOT NULL,
    priority     INTEGER NOT NULL DEFAULT 5 CHECK (priority BETWEEN 1 AND 10),
    reason       TEXT NOT NULL,
    requested_by TEXT NOT NULL,
    status       TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','consumed','cancelled')),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_plan_queue_status ON plan_queue(status);
CREATE INDEX idx_plan_queue_inject ON plan_queue(inject_id);
