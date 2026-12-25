-- Uso real de LLM por chamada do planner: base para cota diária, custo e
-- auditoria operacional. Guarda só metadados/contagens, nunca prompt nem chave.
CREATE TABLE llm_usage (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    mission_id  UUID REFERENCES missions(id) ON DELETE SET NULL,
    profile     TEXT NOT NULL DEFAULT '',
    model       TEXT NOT NULL DEFAULT '',
    tokens_in   INTEGER NOT NULL DEFAULT 0 CHECK (tokens_in >= 0),
    tokens_out  INTEGER NOT NULL DEFAULT 0 CHECK (tokens_out >= 0),
    cost_usd    NUMERIC(12, 6) NOT NULL DEFAULT 0 CHECK (cost_usd >= 0),
    ok          BOOLEAN NOT NULL DEFAULT true,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_llm_usage_created ON llm_usage (created_at);
CREATE INDEX idx_llm_usage_mission ON llm_usage (mission_id);
