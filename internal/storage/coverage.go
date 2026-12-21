package storage

import (
	"context"
	"fmt"
	"strings"

	"github.com/google/uuid"
)

// UpsertAsset creates the asset or refreshes platform/last_seen. An empty
// platform never overwrites a known one. Names are unique case-insensitively.
func (s *Store) UpsertAsset(ctx context.Context, name, platform, source string) (*Asset, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, fmt.Errorf("storage.UpsertAsset: empty name")
	}
	if source == "" {
		source = "scope"
	}
	var a Asset
	err := s.pool.QueryRow(ctx, `
		INSERT INTO assets (name, platform, source) VALUES ($1,$2,$3)
		ON CONFLICT (lower(name)) DO UPDATE
		   SET platform = CASE WHEN EXCLUDED.platform <> '' THEN EXCLUDED.platform ELSE assets.platform END,
		       last_seen = now()
		RETURNING id, name, platform, source, last_seen, created_at`,
		name, platform, source).Scan(&a.ID, &a.Name, &a.Platform, &a.Source, &a.LastSeen, &a.CreatedAt)
	if err != nil {
		return nil, mapErr("storage.UpsertAsset", err)
	}
	return &a, nil
}

// ListAssets returns every asset by name.
func (s *Store) ListAssets(ctx context.Context) ([]Asset, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, name, platform, source, last_seen, created_at FROM assets ORDER BY lower(name)`)
	if err != nil {
		return nil, mapErr("storage.ListAssets", err)
	}
	defer rows.Close()
	out := []Asset{}
	for rows.Next() {
		var a Asset
		if err := rows.Scan(&a.ID, &a.Name, &a.Platform, &a.Source, &a.LastSeen, &a.CreatedAt); err != nil {
			return nil, mapErr("storage.ListAssets", err)
		}
		out = append(out, a)
	}
	return out, mapErr("storage.ListAssets", rows.Err())
}

const cellCols = `c.id, c.asset_id, a.name, c.technique_id, c.data_source, c.state, c.last_verdict,
	c.last_campaign_id, c.last_tested, c.next_due, c.attempts, c.updated_at`

// ListCoverageCells returns the stored cells of one asset (by name,
// case-insensitive) or, when host is empty, of every asset.
func (s *Store) ListCoverageCells(ctx context.Context, host string) ([]CoverageCell, error) {
	q := `SELECT ` + cellCols + ` FROM coverage_cells c JOIN assets a ON a.id = c.asset_id`
	args := []any{}
	if host = strings.TrimSpace(host); host != "" {
		q += ` WHERE lower(a.name) = lower($1)`
		args = append(args, host)
	}
	rows, err := s.pool.Query(ctx, q+` ORDER BY lower(a.name), c.technique_id, c.data_source`, args...)
	if err != nil {
		return nil, mapErr("storage.ListCoverageCells", err)
	}
	defer rows.Close()
	out := []CoverageCell{}
	for rows.Next() {
		var c CoverageCell
		if err := rows.Scan(&c.ID, &c.AssetID, &c.AssetName, &c.TechniqueID, &c.DataSource, &c.State, &c.LastVerdict,
			&c.LastCampaignID, &c.LastTested, &c.NextDue, &c.Attempts, &c.UpdatedAt); err != nil {
			return nil, mapErr("storage.ListCoverageCells", err)
		}
		out = append(out, c)
	}
	return out, mapErr("storage.ListCoverageCells", rows.Err())
}

// ApplyCoverage atomically read-modify-writes one cell. fn receives the current
// cell (a zero "untested" cell with Attempts 0 when none is stored yet) and
// returns the cell to store; the (asset, technique, data source) key is fixed
// by the arguments. The row is locked for the duration of fn, so two verdicts
// for the same cell can never lose an update. fn must not call the Store.
func (s *Store) ApplyCoverage(ctx context.Context, assetID uuid.UUID, technique, dataSource string,
	fn func(cur CoverageCell) CoverageCell) (*CoverageCell, error) {
	const op = "storage.ApplyCoverage"
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, mapErr(op, err)
	}
	defer func() { _ = tx.Rollback(ctx) }() // no-op after Commit

	if _, err := tx.Exec(ctx, `INSERT INTO coverage_cells (asset_id, technique_id, data_source)
		VALUES ($1,$2,$3) ON CONFLICT (asset_id, technique_id, data_source) DO NOTHING`,
		assetID, technique, dataSource); err != nil {
		return nil, mapErr(op, err)
	}
	var cur CoverageCell
	err = tx.QueryRow(ctx, `SELECT `+cellCols+` FROM coverage_cells c JOIN assets a ON a.id = c.asset_id
		WHERE c.asset_id=$1 AND c.technique_id=$2 AND c.data_source=$3 FOR UPDATE OF c`,
		assetID, technique, dataSource).
		Scan(&cur.ID, &cur.AssetID, &cur.AssetName, &cur.TechniqueID, &cur.DataSource, &cur.State, &cur.LastVerdict,
			&cur.LastCampaignID, &cur.LastTested, &cur.NextDue, &cur.Attempts, &cur.UpdatedAt)
	if err != nil {
		return nil, mapErr(op, err)
	}
	next := fn(cur)
	err = tx.QueryRow(ctx, `UPDATE coverage_cells SET state=$2, last_verdict=$3, last_campaign_id=$4,
		last_tested=$5, next_due=$6, attempts=$7, updated_at=now() WHERE id=$1 RETURNING updated_at`,
		cur.ID, next.State, next.LastVerdict, next.LastCampaignID, next.LastTested, next.NextDue, next.Attempts).
		Scan(&next.UpdatedAt)
	if err != nil {
		return nil, mapErr(op, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, mapErr(op, err)
	}
	next.ID, next.AssetID, next.AssetName, next.TechniqueID, next.DataSource = cur.ID, cur.AssetID, cur.AssetName, technique, dataSource
	return &next, nil
}
