-- Lições entre missões: fatos determinísticos derivados só de vereditos,
-- tipos de lacuna e IDs calculados pelo CyclOps (nunca texto bruto de SIEM).
-- O texto é rastreável à missão de origem, tem confiança e evidência estruturada.
CREATE TABLE lessons (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    host         TEXT NOT NULL,
    technique_id TEXT NOT NULL DEFAULT '',
    inject_id    TEXT NOT NULL DEFAULT '',
    kind         TEXT NOT NULL,
    text         TEXT NOT NULL,
    confidence   INTEGER NOT NULL DEFAULT 50 CHECK (confidence BETWEEN 0 AND 100),
    observations INTEGER NOT NULL DEFAULT 1 CHECK (observations >= 1),
    source_type  TEXT NOT NULL DEFAULT 'mission',
    source_id    UUID,
    evidence     JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (host, technique_id, inject_id, kind)
);
CREATE INDEX idx_lessons_host ON lessons (lower(host), updated_at DESC);
