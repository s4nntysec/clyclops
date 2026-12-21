-- CountExecutions (SOC governor) and the newest-first campaign list both scan by creation time.
CREATE INDEX IF NOT EXISTS idx_campaigns_created_at ON campaigns (created_at DESC);
