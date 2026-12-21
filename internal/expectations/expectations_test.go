package expectations

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/soow-sigma/cyclops/internal/openaev"
	"github.com/soow-sigma/cyclops/internal/storage"
)

type fakeClient struct {
	pending    []openaev.Expectation
	pendErr    error
	failOn     string
	pendingFor string
	answers    []answer
}
type answer struct {
	id      string
	success bool
	meta    map[string]string
}

func (f *fakeClient) PendingExpectations(_ context.Context, _ openaev.CollectorSpec, injectID string) ([]openaev.Expectation, error) {
	f.pendingFor = injectID
	return f.pending, f.pendErr
}
func (f *fakeClient) AnswerExpectation(_ context.Context, _ openaev.CollectorSpec, id string, ok bool, m map[string]string) error {
	if id == f.failOn {
		return errors.New("HTTP 500")
	}
	f.answers = append(f.answers, answer{id, ok, m})
	return nil
}

var spec = openaev.CollectorSpec{ID: "6027c0a6-b6aa-5b8c-8d3d-acbb26a13b95", Name: "CyclOps", Type: "cyclops", Answers: []string{"LOGGING"}}

func verdict(v string) *storage.Verdict {
	mt := 42
	return &storage.Verdict{CampaignID: uuid.New(), Verdict: v, TargetHost: "canary-01", InjectID: "win-whoami", TechniqueID: "T1033", MTTDSeconds: &mt,
		EventsFound: []any{map[string]any{"raw": "SECRET-RAW"}},
		EventsExpected: map[string]any{"found_ids": []string{"1"}, "missing_ids": []any{"4688"}, "attribution": "marker", "marker_events": 2,
			"marker": "oaev-implant-x-agent-"}}
}

func TestSuccessMapping(t *testing.T) {
	for v, want := range map[string][2]bool{"detected": {true, true}, "partial": {false, true}, "miss": {false, true}, "inconclusive": {false, false}, "": {false, false}} {
		if s, ok := Success(v); s != want[0] || ok != want[1] {
			t.Errorf("Success(%q) = %v,%v", v, s, ok)
		}
	}
}

func TestReportAnswersEveryPendingExpectationOnce(t *testing.T) {
	f := &fakeClient{pending: []openaev.Expectation{{ID: "e1"}, {ID: "e2"}}}
	r, err := New(f, spec)
	if err != nil {
		t.Fatal(err)
	}
	n, err := r.Report(context.Background(), "atomic-1", verdict("detected"))
	if err != nil || n != 2 || f.pendingFor != "atomic-1" {
		t.Fatalf("n=%d err=%v for=%s", n, err, f.pendingFor)
	}
	for _, a := range f.answers {
		if !a.success || a.meta["cyclops_verdict"] != "detected" || a.meta["cyclops_attribution"] != "marker" ||
			a.meta["cyclops_mttd_seconds"] != "42" || a.meta["cyclops_found_ids"] != "1" || a.meta["cyclops_missing_ids"] != "4688" {
			t.Errorf("answer = %+v", a)
		}
		for k, v := range a.meta {
			if strings.Contains(v, "SECRET-RAW") || strings.Contains(v, "oaev-implant") || k == "cyclops_marker" {
				t.Errorf("metadata leaks %s=%s", k, v)
			}
		}
	}
	// miss => failure answer
	f.answers = nil
	if n, _ := r.Report(context.Background(), "atomic-1", verdict("miss")); n != 2 || f.answers[0].success {
		t.Errorf("miss answers = %+v", f.answers)
	}
}

func TestInconclusiveAndEmptyInputsSendNothing(t *testing.T) {
	f := &fakeClient{pending: []openaev.Expectation{{ID: "e1"}}}
	r, _ := New(f, spec)
	for _, c := range []struct {
		id string
		v  *storage.Verdict
	}{{"a", verdict("inconclusive")}, {"", verdict("detected")}, {"a", nil}} {
		if n, err := r.Report(context.Background(), c.id, c.v); n != 0 || err != nil {
			t.Errorf("%+v: %d %v", c, n, err)
		}
	}
	if len(f.answers) != 0 || f.pendingFor != "" {
		t.Error("something was sent")
	}
}

func TestOneFailureDoesNotStopTheRest(t *testing.T) {
	f := &fakeClient{pending: []openaev.Expectation{{ID: "e1"}, {ID: "bad"}, {ID: "e3"}}, failOn: "bad"}
	r, _ := New(f, spec)
	n, err := r.Report(context.Background(), "a", verdict("detected"))
	if n != 2 || err == nil || !strings.Contains(err.Error(), "bad") {
		t.Errorf("n=%d err=%v", n, err)
	}
	f2 := &fakeClient{pendErr: errors.New("HTTP 403")}
	r2, _ := New(f2, spec)
	if n, err := r2.Report(context.Background(), "a", verdict("detected")); n != 0 || err == nil {
		t.Errorf("list failure must surface: %d %v", n, err)
	}
}

func TestNewRejectsInvalidSpec(t *testing.T) {
	bad := spec
	bad.ID = "not-a-uuid"
	if _, err := New(&fakeClient{}, bad); err == nil {
		t.Error("invalid spec accepted")
	}
}
