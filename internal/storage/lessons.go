package storage

import (
	"context"
	"errors"
	"strings"
	"time"
)

// RecordLLMUsage appends one planner call's token/cost accounting.
func (s *Store) RecordLLMUsage(ctx context.Context, u *LLMUsage) error {
	err := s.pool.QueryRow(ctx, `
		INSERT INTO llm_usage (mission_id, profile, model, tokens_in, tokens_out, cost_usd, ok)
		VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id, created_at`,
		u.MissionID, u.Profile, u.Model, max(u.TokensIn, 0), max(u.TokensOut, 0), max(u.CostUSD, 0), u.OK,
	).Scan(&u.ID, &u.CreatedAt)
	return mapErr("storage.RecordLLMUsage", err)
}

// SumLLMUsageSince aggregates calls, tokens and cost at or after since.
func (s *Store) SumLLMUsageSince(ctx context.Context, since time.Time) (LLMUsageSummary, error) {
	var out LLMUsageSummary
	err := s.pool.QueryRow(ctx, `
		SELECT count(*), COALESCE(sum(tokens_in),0)::bigint, COALESCE(sum(tokens_out),0)::bigint,
		       COALESCE(sum(cost_usd),0)::float8
		FROM llm_usage WHERE created_at >= $1`, since,
	).Scan(&out.Calls, &out.TokensIn, &out.TokensOut, &out.CostUSD)
	if err != nil {
		return out, mapErr("storage.SumLLMUsageSince", err)
	}
	return out, nil
}

// ListLLMUsage returns the most recent planner calls, newest first.
func (s *Store) ListLLMUsage(ctx context.Context, limit int) ([]LLMUsage, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.pool.Query(ctx, `
		SELECT id, mission_id, profile, model, tokens_in, tokens_out, cost_usd::float8, ok, created_at
		FROM llm_usage ORDER BY created_at DESC, id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, mapErr("storage.ListLLMUsage", err)
	}
	defer rows.Close()
	out := []LLMUsage{}
	for rows.Next() {
		var u LLMUsage
		if err := rows.Scan(&u.ID, &u.MissionID, &u.Profile, &u.Model, &u.TokensIn, &u.TokensOut, &u.CostUSD, &u.OK, &u.CreatedAt); err != nil {
			return nil, mapErr("storage.ListLLMUsage", err)
		}
		out = append(out, u)
	}
	return out, mapErr("storage.ListLLMUsage", rows.Err())
}

// UpsertLesson records or reinforces one deterministic lesson. The identity is
// (host, technique, inject, kind): a repeat observation increments Observations
// and refreshes confidence, text, evidence and source.
func (s *Store) UpsertLesson(ctx context.Context, l *Lesson) error {
	l.Host = strings.ToLower(strings.TrimSpace(l.Host))
	l.Kind = strings.TrimSpace(l.Kind)
	l.Text = strings.TrimSpace(l.Text)
	if l.Host == "" || l.Kind == "" || l.Text == "" {
		return errors.New("storage.UpsertLesson: host, kind and text are required")
	}
	if len(l.Host) > 253 || len(l.Kind) > 40 || len(l.Text) > 1000 {
		return errors.New("storage.UpsertLesson: field too long")
	}
	if l.SourceType == "" {
		l.SourceType = "mission"
	}
	if l.Confidence < 0 {
		l.Confidence = 0
	}
	if l.Confidence > 100 {
		l.Confidence = 100
	}
	if l.Evidence == nil {
		l.Evidence = map[string]any{}
	}
	err := s.pool.QueryRow(ctx, `
		INSERT INTO lessons (host, technique_id, inject_id, kind, text, confidence, source_type, source_id, evidence)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
		ON CONFLICT (host, technique_id, inject_id, kind) DO UPDATE SET
			text = EXCLUDED.text,
			confidence = EXCLUDED.confidence,
			observations = lessons.observations + 1,
			source_type = EXCLUDED.source_type,
			source_id = EXCLUDED.source_id,
			evidence = EXCLUDED.evidence,
			updated_at = now()
		RETURNING id, observations, created_at, updated_at`,
		l.Host, l.TechniqueID, l.InjectID, l.Kind, l.Text, l.Confidence, l.SourceType, l.SourceID, l.Evidence,
	).Scan(&l.ID, &l.Observations, &l.CreatedAt, &l.UpdatedAt)
	return mapErr("storage.UpsertLesson", err)
}

// ListLessons returns recorded lessons, optionally filtered by host, most
// trustworthy/frequent first.
func (s *Store) ListLessons(ctx context.Context, host string, limit int) ([]Lesson, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.pool.Query(ctx, `
		SELECT id, host, technique_id, inject_id, kind, text, confidence, observations,
		       source_type, source_id, evidence, created_at, updated_at
		FROM lessons WHERE ($1 = '' OR host = lower($1))
		ORDER BY confidence DESC, observations DESC, updated_at DESC, id LIMIT $2`, host, limit)
	if err != nil {
		return nil, mapErr("storage.ListLessons", err)
	}
	defer rows.Close()
	out := []Lesson{}
	for rows.Next() {
		var l Lesson
		if err := rows.Scan(&l.ID, &l.Host, &l.TechniqueID, &l.InjectID, &l.Kind, &l.Text, &l.Confidence,
			&l.Observations, &l.SourceType, &l.SourceID, &l.Evidence, &l.CreatedAt, &l.UpdatedAt); err != nil {
			return nil, mapErr("storage.ListLessons", err)
		}
		out = append(out, l)
	}
	return out, mapErr("storage.ListLessons", rows.Err())
}
