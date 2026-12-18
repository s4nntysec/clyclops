-- Injects criados em runtime (via API/UI). Nascem não aprovados; o catálogo em
-- YAML continua sendo a fonte dos injects "de arquivo".
CREATE TABLE catalog_injects (
    id          TEXT PRIMARY KEY,
    spec        JSONB NOT NULL,
    created_by  TEXT NOT NULL,
    approved_by TEXT,
    approved    BOOLEAN NOT NULL DEFAULT false,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (NOT approved OR approved_by IS NOT NULL),
    CHECK (approved_by IS NULL OR approved_by <> created_by)
);
