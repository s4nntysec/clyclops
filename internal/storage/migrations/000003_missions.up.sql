-- Missões autônomas: um objetivo + orçamento. O agente encadeia campanhas
-- (injects aprovados do catálogo) até cumprir o objetivo ou esgotar o orçamento.
CREATE TABLE missions (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    goal          TEXT NOT NULL,
    target_host   TEXT NOT NULL,
    mode          TEXT NOT NULL CHECK (mode IN ('measure','execute')),
    dry_run       BOOLEAN NOT NULL DEFAULT false,
    planner       TEXT NOT NULL,
    status        TEXT NOT NULL CHECK (status IN ('running','completed','exhausted','aborted','error')),
    stop_reason   TEXT,
    budget        JSONB NOT NULL,
    usage         JSONB NOT NULL DEFAULT '{}',
    initiated_by  TEXT NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_missions_status ON missions(status);

CREATE TABLE mission_steps (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    mission_id   UUID NOT NULL REFERENCES missions(id),
    seq          INTEGER NOT NULL,
    action       TEXT NOT NULL CHECK (action IN ('run','stop')),
    inject_id    TEXT,
    rationale    TEXT NOT NULL DEFAULT '',
    campaign_id  UUID REFERENCES campaigns(id),
    outcome      TEXT,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (mission_id, seq)
);
