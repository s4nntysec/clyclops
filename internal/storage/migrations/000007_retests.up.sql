-- Reteste de lacunas: depois que uma regra Sigma é promovida, o mesmo inject é
-- remedido no mesmo host. O baseline (campanha que gerou a lacuna) é o controle:
-- "fixed" só vale se a lacuna existia (veredito partial/miss) e a remedição, feita
-- depois da promoção, é um veredito "detected" de execução real.
CREATE TABLE retests (
    id                    UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    sigma_rule_id         UUID NOT NULL REFERENCES sigma_rules(id),
    gap_id                UUID NOT NULL REFERENCES gaps(id),
    baseline_campaign_id  UUID NOT NULL REFERENCES campaigns(id),
    inject_id             TEXT NOT NULL,
    technique_id          TEXT NOT NULL,
    target_host           TEXT NOT NULL,
    mode                  TEXT NOT NULL CHECK (mode IN ('measure','execute')),
    status                TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending','running','fixed','still_gap','inconclusive','cancelled','error')),
    last_result           TEXT CHECK (last_result IN ('fixed','still_gap','inconclusive')),
    attempts              INTEGER NOT NULL DEFAULT 0,
    not_before            TIMESTAMPTZ NOT NULL,
    campaign_id           UUID REFERENCES campaigns(id),
    note                  TEXT NOT NULL DEFAULT '',
    created_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at            TIMESTAMPTZ,
    finished_at           TIMESTAMPTZ,
    UNIQUE (gap_id, sigma_rule_id)
);
CREATE INDEX idx_retests_due ON retests (not_before) WHERE status = 'pending';
CREATE INDEX idx_retests_running ON retests (started_at) WHERE status = 'running';
