-- Livro-razão de intents das missões: cada decisão "rodar X no host Y" vira uma
-- linha antes de qualquer campanha existir. Serve para (1) deduplicar: nunca dois
-- intents ativos para o mesmo (host, inject), mesmo entre missões; (2) reivindicar
-- sem corrida (FOR UPDATE SKIP LOCKED); (3) reconciliar após uma queda: um intent
-- ativo de missão morta nunca é reexecutado, só encerrado.
CREATE TABLE mission_intents (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    mission_id  UUID NOT NULL REFERENCES missions(id),
    seq         INTEGER NOT NULL,
    inject_id   TEXT NOT NULL,
    technique_id TEXT NOT NULL DEFAULT '',
    target_host TEXT NOT NULL,
    priority    INTEGER NOT NULL DEFAULT 5 CHECK (priority BETWEEN 1 AND 10),
    rationale   TEXT NOT NULL DEFAULT '',
    status      TEXT NOT NULL DEFAULT 'queued' CHECK (status IN ('queued','claimed','done','failed','cancelled')),
    campaign_id UUID REFERENCES campaigns(id),
    outcome     TEXT,
    claimed_by  TEXT,
    claimed_at  TIMESTAMPTZ,
    finished_at TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (mission_id, seq)
);
CREATE UNIQUE INDEX ux_intents_active ON mission_intents (lower(target_host), inject_id)
    WHERE status IN ('queued','claimed');
CREATE INDEX idx_intents_queue ON mission_intents (mission_id, priority DESC, created_at)
    WHERE status = 'queued';
