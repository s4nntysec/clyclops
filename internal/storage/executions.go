package storage

import (
	"context"
	"time"
)

// CountExecutions counts real (non dry-run) execute-mode campaigns created since
// `since`, ignoring those aborted before they started (they made no noise).
// host "" counts every host.
func (s *Store) CountExecutions(ctx context.Context, since time.Time, host string) (int, error) {
	var n int
	err := s.pool.QueryRow(ctx, `
		SELECT count(*) FROM campaigns
		WHERE mode='execute' AND COALESCE(metadata->>'dry_run','false') <> 'true'
		  AND created_at >= $1 AND ($2 = '' OR lower(target_host) = lower($2))
		  AND NOT (status='aborted' AND t0 IS NULL)`, since, host).Scan(&n)
	return n, mapErr("storage.CountExecutions", err)
}
