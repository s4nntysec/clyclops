package main

import (
	"context"
	"log"
	"time"

	"github.com/google/uuid"

	"github.com/soow-sigma/cyclops/internal/storage"
)

type expirer interface {
	ExpireStale(ctx context.Context) (int, error)
}

type decisionHandler interface {
	HandleDecision(ctx context.Context, a *storage.Approval) error
}

type plannedStore interface {
	ListCampaigns(ctx context.Context, status, techniqueID string, limit, offset int) ([]storage.Campaign, int, error)
	LatestApprovalForEntity(ctx context.Context, entityType string, id uuid.UUID) (*storage.Approval, error)
}

// runJanitor periodically expires stale approvals and aborts the campaigns
// that were waiting on an approval that expired or was rejected, so nothing
// stays "planned" forever.
func runJanitor(ctx context.Context, every time.Duration, ex expirer, dh decisionHandler, st plannedStore) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		janitorOnce(ctx, ex, dh, st)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func janitorOnce(ctx context.Context, ex expirer, dh decisionHandler, st plannedStore) {
	if n, err := ex.ExpireStale(ctx); err != nil {
		log.Printf("janitor: expire approvals: %v", err)
	} else if n > 0 {
		log.Printf("janitor: expired %d approval(s)", n)
	}
	planned, _, err := st.ListCampaigns(ctx, "planned", "", 200, 0)
	if err != nil {
		log.Printf("janitor: list planned: %v", err)
		return
	}
	for _, c := range planned {
		a, err := st.LatestApprovalForEntity(ctx, "campaign", c.ID)
		if err != nil || (a.Status != "expired" && a.Status != "rejected") {
			continue // no approval needed yet, still pending, or approved (the run owns it)
		}
		if err := dh.HandleDecision(ctx, a); err != nil {
			log.Printf("janitor: abort campaign %s: %v", c.ID, err)
		}
	}
}
