package main

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/soow-sigma/cyclops/internal/storage"
)

type fakeEx struct {
	n   int
	err error
}

func (f *fakeEx) ExpireStale(context.Context) (int, error) { return f.n, f.err }

type fakeDH struct {
	got []string
	err error
}

func (f *fakeDH) HandleDecision(_ context.Context, a *storage.Approval) error {
	f.got = append(f.got, a.Status)
	return f.err
}

type fakeSt struct {
	camps []storage.Campaign
	appr  map[uuid.UUID]*storage.Approval
	err   error
}

func (f *fakeSt) ListCampaigns(context.Context, string, string, int, int) ([]storage.Campaign, int, error) {
	return f.camps, len(f.camps), f.err
}
func (f *fakeSt) LatestApprovalForEntity(_ context.Context, _ string, id uuid.UUID) (*storage.Approval, error) {
	if a, ok := f.appr[id]; ok {
		return a, nil
	}
	return nil, storage.ErrNotFound
}

func TestJanitorAbortsOnlyCampaignsWhoseApprovalDied(t *testing.T) {
	ids := []uuid.UUID{uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()}
	st := &fakeSt{appr: map[uuid.UUID]*storage.Approval{
		ids[0]: {Status: "expired"}, ids[1]: {Status: "rejected"}, ids[2]: {Status: "pending"}, ids[3]: {Status: "approved"}}}
	for _, id := range ids { // ids[4] has no approval at all
		st.camps = append(st.camps, storage.Campaign{ID: id})
	}
	dh := &fakeDH{}
	janitorOnce(context.Background(), &fakeEx{n: 2}, dh, st)
	if len(dh.got) != 2 || dh.got[0] != "expired" || dh.got[1] != "rejected" {
		t.Errorf("handled = %v", dh.got)
	}
}

func TestJanitorSurvivesErrors(t *testing.T) {
	dh := &fakeDH{err: errors.New("x")}
	st := &fakeSt{camps: []storage.Campaign{{ID: uuid.New()}}}
	st.appr = map[uuid.UUID]*storage.Approval{st.camps[0].ID: {Status: "expired"}}
	janitorOnce(context.Background(), &fakeEx{err: errors.New("db")}, dh, st) // handler error logged
	st.err = errors.New("db")
	janitorOnce(context.Background(), &fakeEx{}, dh, st) // list error logged
}

func TestRunJanitorStopsOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { runJanitor(ctx, 5*1e6, &fakeEx{}, &fakeDH{}, &fakeSt{}); close(done) }()
	cancel()
	<-done
}

func TestEnvDefault(t *testing.T) {
	t.Setenv("CYCLOPS_X_TEST", "  v ")
	if env("CYCLOPS_X_TEST", "d") != "v" || env("CYCLOPS_UNSET_TEST", "d") != "d" {
		t.Error("env")
	}
}
