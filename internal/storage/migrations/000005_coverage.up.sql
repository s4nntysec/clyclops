-- Fronteira de cobertura: o que já foi testado, em qual host, contra qual técnica e
-- fonte de dados. Só linhas já tocadas existem; célula ausente = "untested" (o
-- conjunto esperado vem do catálogo aprovado, calculado em código).
-- "stale" não é gravado: é derivado de next_due na leitura.
CREATE TABLE assets (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name       TEXT NOT NULL,
    platform   TEXT NOT NULL DEFAULT '',
    source     TEXT NOT NULL DEFAULT 'scope',
    last_seen  TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX ux_assets_name ON assets (lower(name));

CREATE TABLE coverage_cells (
    id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    asset_id         UUID NOT NULL REFERENCES assets(id),
    technique_id     TEXT NOT NULL,
    data_source      TEXT NOT NULL,
    state            TEXT NOT NULL DEFAULT 'untested'
                     CHECK (state IN ('untested','tested_detected','tested_gap','fixed')),
    last_verdict     TEXT CHECK (last_verdict IN ('detected','partial','miss')),
    last_campaign_id UUID REFERENCES campaigns(id),
    last_tested      TIMESTAMPTZ,
    next_due         TIMESTAMPTZ,
    attempts         INTEGER NOT NULL DEFAULT 0,
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (asset_id, technique_id, data_source)
);
CREATE INDEX idx_coverage_cells_state ON coverage_cells(state);
