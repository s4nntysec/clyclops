-- Fila global de intents: o pool de workers reivindica o próximo intent
-- queued de qualquer missão (prioridade, depois antiguidade) com SKIP LOCKED.
CREATE INDEX idx_intents_global_queue ON mission_intents (priority DESC, created_at, seq)
    WHERE status = 'queued';
