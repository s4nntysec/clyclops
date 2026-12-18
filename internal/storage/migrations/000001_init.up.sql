CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- users (operadores com acesso à UI)
CREATE TABLE users (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    username     TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role         TEXT NOT NULL DEFAULT 'operator' CHECK (role IN ('operator','reviewer','admin')),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- campaigns
CREATE TABLE campaigns (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    technique_id    TEXT NOT NULL,
    inject_id       TEXT NOT NULL,
    target_host     TEXT NOT NULL,
    target_user     TEXT,
    status          TEXT NOT NULL CHECK (status IN ('planned','running','completed','aborted','error')),
    mode            TEXT NOT NULL CHECK (mode IN ('measure','execute')),
    initiated_by    TEXT NOT NULL,
    authorized_by   TEXT,
    t0              TIMESTAMPTZ,
    t_expected_end  TIMESTAMPTZ,
    verdict         TEXT CHECK (verdict IN ('detected','partial','miss','inconclusive')),
    mttd_seconds    INTEGER,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    metadata        JSONB NOT NULL DEFAULT '{}'
);

-- injects (espelho do catálogo YAML)
CREATE TABLE injects (
    id                       TEXT PRIMARY KEY,
    technique_id             TEXT NOT NULL,
    technique_name           TEXT NOT NULL,
    tactic                   TEXT NOT NULL,
    description              TEXT NOT NULL,
    data_sources             TEXT[] NOT NULL DEFAULT '{}',
    expected_event_ids       TEXT[] NOT NULL DEFAULT '{}',
    detection_window_seconds INTEGER NOT NULL DEFAULT 300,
    blast_radius             TEXT NOT NULL CHECK (blast_radius IN ('low','medium','high')),
    approved                 BOOLEAN NOT NULL DEFAULT false,
    cost_estimate            TEXT NOT NULL CHECK (cost_estimate IN ('low','medium','high')),
    sigma_template           TEXT,
    created_at               TIMESTAMPTZ NOT NULL DEFAULT now(),
    metadata                 JSONB NOT NULL DEFAULT '{}'
);

-- verdicts
CREATE TABLE verdicts (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    campaign_id     UUID NOT NULL REFERENCES campaigns(id),
    technique_id    TEXT NOT NULL,
    inject_id       TEXT NOT NULL,
    target_host     TEXT NOT NULL,
    t0              TIMESTAMPTZ NOT NULL,
    t_queried       TIMESTAMPTZ NOT NULL,
    events_found    JSONB NOT NULL DEFAULT '[]',
    events_expected JSONB NOT NULL DEFAULT '{}',
    verdict         TEXT NOT NULL,
    mttd_seconds    INTEGER,
    siem_query      TEXT NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- sigma_rules
CREATE TABLE sigma_rules (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    technique_id    TEXT NOT NULL,
    title           TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'draft'
                    CHECK (status IN ('draft','pending_review','approved','promoted','rejected')),
    sigma_yaml      TEXT NOT NULL,
    generated_by    TEXT NOT NULL DEFAULT 'cyclops',
    reviewed_by     TEXT,
    promoted_by     TEXT,
    pr_url          TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- gaps
CREATE TABLE gaps (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    campaign_id     UUID NOT NULL REFERENCES campaigns(id),
    verdict_id      UUID NOT NULL REFERENCES verdicts(id),
    technique_id    TEXT NOT NULL,
    gap_type        TEXT NOT NULL
                    CHECK (gap_type IN ('telemetry_gap','rule_gap','rule_silent','tuning_gap')),
    description     TEXT NOT NULL,
    sigma_rule_id   UUID REFERENCES sigma_rules(id),
    resolved        BOOLEAN NOT NULL DEFAULT false,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- audit_log (append-only, hash chain)
CREATE TABLE audit_log (
    seq             BIGSERIAL PRIMARY KEY,
    event_id        UUID NOT NULL DEFAULT gen_random_uuid(),
    prev_hash       TEXT NOT NULL,
    event_hash      TEXT NOT NULL,
    entity_type     TEXT NOT NULL,
    entity_id       TEXT NOT NULL,
    action          TEXT NOT NULL,
    actor           TEXT NOT NULL,
    payload         JSONB NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- approvals
CREATE TABLE approvals (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    entity_type     TEXT NOT NULL,
    entity_id       UUID NOT NULL,
    requested_by    TEXT NOT NULL,
    requested_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    status          TEXT NOT NULL DEFAULT 'pending'
                    CHECK (status IN ('pending','approved','rejected','expired')),
    decided_by      TEXT,
    decided_at      TIMESTAMPTZ,
    reason          TEXT,
    expires_at      TIMESTAMPTZ NOT NULL
);

-- índices
CREATE INDEX idx_campaigns_technique  ON campaigns(technique_id);
CREATE INDEX idx_campaigns_status     ON campaigns(status);
CREATE INDEX idx_campaigns_t0         ON campaigns(t0);
CREATE INDEX idx_verdicts_campaign    ON verdicts(campaign_id);
CREATE INDEX idx_gaps_campaign        ON gaps(campaign_id);
CREATE INDEX idx_gaps_type            ON gaps(gap_type);
CREATE INDEX idx_gaps_resolved        ON gaps(resolved);
CREATE INDEX idx_sigma_rules_status   ON sigma_rules(status);
CREATE INDEX idx_audit_entity         ON audit_log(entity_type, entity_id);
CREATE INDEX idx_approvals_entity     ON approvals(entity_type, entity_id);
CREATE INDEX idx_approvals_status     ON approvals(status);

-- audit_log é append-only: bloqueia UPDATE/DELETE no nível do banco.
CREATE FUNCTION audit_log_immutable() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'audit_log is append-only';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER audit_log_no_update_delete
    BEFORE UPDATE OR DELETE ON audit_log
    FOR EACH ROW EXECUTE FUNCTION audit_log_immutable();
