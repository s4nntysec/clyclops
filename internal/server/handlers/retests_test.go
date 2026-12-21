package handlers

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/soow-sigma/cyclops/internal/storage"
)

type fakeRetests struct {
	items  []storage.Retest
	nowErr error
	nowFor []uuid.UUID
}

func (f *fakeRetests) ListRetests(context.Context, int) ([]storage.Retest, error) {
	return f.items, nil
}
func (f *fakeRetests) RetestMetrics(context.Context) (*storage.RetestMetrics, error) {
	mean := 3600.0
	return &storage.RetestMetrics{Fixed: 1, StillGap: 2, MeanSecondsToClose: &mean, Regressions: 1}, nil
}
func (f *fakeRetests) RetestNow(_ context.Context, id uuid.UUID) error {
	f.nowFor = append(f.nowFor, id)
	return f.nowErr
}

func TestRetestsListAndMetrics(t *testing.T) {
	r := newRig(t)
	res := "fixed"
	r.rt.items = []storage.Retest{{ID: uuid.New(), InjectID: "psh", TechniqueID: "T1059.001", TargetHost: "canary-01", Status: "fixed",
		LastResult: &res, Attempts: 1, NotBefore: time.Now(), Note: "ok"}}
	want(t, r.do("", "GET", "/api/v1/retests", ""), 401)
	for _, who := range []string{"rev", "op", "adm"} {
		rec := r.do(who, "GET", "/api/v1/retests", "")
		want(t, rec, 200)
		d := decode(t, rec)
		it := d["items"].([]any)
		m := d["metrics"].(map[string]any)
		if len(it) != 1 || it[0].(map[string]any)["status"] != "fixed" || m["fixed"].(float64) != 1 ||
			m["mean_seconds_to_close"].(float64) != 3600 || m["regressions"].(float64) != 1 {
			t.Errorf("%s: %v", who, d)
		}
	}
}

func TestRetestNowNeedsOperatorAndIsAudited(t *testing.T) {
	r := newRig(t)
	id := uuid.New()
	path := fmt.Sprintf("/api/v1/retests/%s/start", id)
	want(t, r.do("", "POST", path, ""), 401)
	want(t, r.do("rev", "POST", path, ""), 403)
	if len(r.rt.nowFor) != 0 {
		t.Fatal("a reviewer reached the store")
	}
	want(t, r.do("op", "POST", path, ""), 200)
	if len(r.rt.nowFor) != 1 || !containsEntry(r.au.entries, "retest:retest_requested_now") {
		t.Errorf("now=%v audit=%v", r.rt.nowFor, r.au.entries)
	}
	r.rt.nowErr = storage.ErrNotPending
	want(t, r.do("op", "POST", path, ""), 409)
	r.rt.nowErr = storage.ErrNotFound
	want(t, r.do("op", "POST", path, ""), 404)
	r.rt.nowErr = errors.New("db password=SECRET")
	rec := r.do("op", "POST", path, "")
	want(t, rec, 500)
	if strings.Contains(rec.Body.String(), "SECRET") {
		t.Error("internal error leaked")
	}
	want(t, r.do("op", "POST", "/api/v1/retests/not-a-uuid/start", ""), 400)
}

func containsEntry(es []string, prefix string) bool {
	for _, e := range es {
		if strings.HasPrefix(e, prefix) {
			return true
		}
	}
	return false
}
