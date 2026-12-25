package handlers

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/soow-sigma/cyclops/internal/storage"
)

type fakeUsage struct {
	summary  storage.LLMUsageSummary
	rows     []storage.LLMUsage
	gotSince time.Time
	gotLimit int
	err      error
}

func (f *fakeUsage) SumLLMUsageSince(_ context.Context, since time.Time) (storage.LLMUsageSummary, error) {
	f.gotSince = since
	if f.err != nil {
		return storage.LLMUsageSummary{}, f.err
	}
	return f.summary, nil
}
func (f *fakeUsage) ListLLMUsage(_ context.Context, limit int) ([]storage.LLMUsage, error) {
	f.gotLimit = limit
	if f.err != nil {
		return nil, f.err
	}
	return f.rows, nil
}

type fakeLessons struct {
	rows     []storage.Lesson
	gotHost  string
	gotLimit int
	err      error
}

func (f *fakeLessons) ListLessons(_ context.Context, host string, limit int) ([]storage.Lesson, error) {
	f.gotHost, f.gotLimit = host, limit
	if f.err != nil {
		return nil, f.err
	}
	return f.rows, nil
}

func TestLLMUsageEndpointSummarisesAndValidates(t *testing.T) {
	r := newRig(t)
	mid := uuid.New()
	now := time.Now().UTC()
	r.usage.summary = storage.LLMUsageSummary{Calls: 3, TokensIn: 300, TokensOut: 90, CostUSD: 0.012}
	r.usage.rows = []storage.LLMUsage{{ID: uuid.New(), MissionID: &mid, Profile: "primary", Model: "m", TokensIn: 100, TokensOut: 30, CostUSD: 0.004, OK: true, CreatedAt: now}}
	for _, who := range []string{"rev", "op", "adm"} {
		rec := r.do(who, "GET", "/api/v1/llm/usage?days=7&limit=10", "")
		want(t, rec, 200)
		d := decode(t, rec)
		if d["days"].(float64) != 7 || r.usage.gotLimit != 10 {
			t.Errorf("%s: d=%v limit=%d", who, d, r.usage.gotLimit)
		}
		if r.usage.gotSince.Before(now.Add(-8*24*time.Hour)) || r.usage.gotSince.After(now.Add(-6*24*time.Hour)) {
			t.Errorf("since = %v", r.usage.gotSince)
		}
		sum := d["summary"].(map[string]any)
		if sum["calls"].(float64) != 3 || sum["tokens_total"].(float64) != 390 || sum["cost_usd"].(float64) != 0.012 {
			t.Errorf("%s: summary = %v", who, sum)
		}
		items := d["items"].([]any)
		if len(items) != 1 {
			t.Fatalf("items = %v", items)
		}
		it := items[0].(map[string]any)
		if it["profile"] != "primary" || it["mission_id"] != mid.String() || it["tokens_in"].(float64) != 100 || it["ok"] != true {
			t.Errorf("item = %v", it)
		}
	}
	want(t, r.do("", "GET", "/api/v1/llm/usage", ""), 401)
	want(t, r.do("rev", "GET", "/api/v1/llm/usage?days=0", ""), 200) // >=1 normalised
	want(t, r.do("rev", "GET", "/api/v1/llm/usage?days=91", ""), 400)
	want(t, r.do("rev", "GET", "/api/v1/llm/usage?limit=501", ""), 400)
	want(t, r.do("rev", "POST", "/api/v1/llm/usage", "{}"), 405)
	r.usage.err = errors.New("db password=SECRET")
	rec := r.do("rev", "GET", "/api/v1/llm/usage", "")
	want(t, rec, 500)
	if strings.Contains(rec.Body.String(), "SECRET") {
		t.Error("internal error leaked")
	}
}

func TestLessonsEndpointReadsAndValidates(t *testing.T) {
	r := newRig(t)
	host := "canary-01"
	src := uuid.New()
	r.lessons.rows = []storage.Lesson{{ID: uuid.New(), Host: host, TechniqueID: "T1059.001", InjectID: "psh", Kind: "gap",
		Text: "Inject psh left a gap", Confidence: 70, Observations: 2, SourceType: "mission", SourceID: &src,
		Evidence: map[string]any{"outcomes": map[string]any{"miss": 2}}, CreatedAt: time.Now(), UpdatedAt: time.Now()}}
	for _, who := range []string{"rev", "op", "adm"} {
		rec := r.do(who, "GET", "/api/v1/lessons?host=canary-01&limit=5", "")
		want(t, rec, 200)
		if r.lessons.gotHost != "canary-01" || r.lessons.gotLimit != 5 {
			t.Errorf("%s: host=%q limit=%d", who, r.lessons.gotHost, r.lessons.gotLimit)
		}
		items := decode(t, rec)["items"].([]any)
		if len(items) != 1 {
			t.Fatalf("items = %v", items)
		}
		it := items[0].(map[string]any)
		if it["kind"] != "gap" || it["inject_id"] != "psh" || it["confidence"].(float64) != 70 ||
			it["observations"].(float64) != 2 || it["source_id"] != src.String() || it["evidence"] == nil {
			t.Errorf("item = %v", it)
		}
	}
	want(t, r.do("", "GET", "/api/v1/lessons", ""), 401)
	want(t, r.do("rev", "GET", "/api/v1/lessons?limit=201", ""), 400)
	want(t, r.do("rev", "GET", "/api/v1/lessons?host="+strings.Repeat("a", 300), ""), 400)
	want(t, r.do("rev", "DELETE", "/api/v1/lessons", ""), 405)
	r.lessons.err = errors.New("db password=SECRET")
	rec := r.do("rev", "GET", "/api/v1/lessons", "")
	want(t, rec, 500)
	if strings.Contains(rec.Body.String(), "SECRET") {
		t.Error("internal error leaked")
	}
}
