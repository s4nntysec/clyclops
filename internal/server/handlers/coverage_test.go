package handlers

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/soow-sigma/cyclops/internal/coverage"
)

type fakeCoverage struct{}

func (fakeCoverage) Matrix(_ context.Context, host string) ([]coverage.HostCoverage, error) {
	if host == "boom" {
		return nil, errors.New("db password=SECRET")
	}
	h := coverage.HostCoverage{Host: "canary-01", Platform: "windows",
		Cells:   []coverage.Cell{{Host: "canary-01", TechniqueID: "T1033", Tactic: "discovery", DataSource: "process_creation", State: coverage.Untested, Open: true, InjectIDs: []string{"win-whoami"}}},
		Summary: coverage.Summary{Total: 1, Untested: 1, Open: 1}}
	if host != "" && !strings.EqualFold(host, h.Host) {
		return []coverage.HostCoverage{}, nil
	}
	return []coverage.HostCoverage{h}, nil
}

func TestCoverageIsReadOnlyForEveryRoleAndRequiresLogin(t *testing.T) {
	r := newRig(t)
	want(t, r.do("", "GET", "/api/v1/coverage", ""), 401)
	for _, who := range []string{"rev", "op", "adm"} {
		rec := r.do(who, "GET", "/api/v1/coverage", "")
		want(t, rec, 200)
		d := decode(t, rec)
		hosts := d["hosts"].([]any)
		if len(hosts) != 1 || hosts[0].(map[string]any)["summary"].(map[string]any)["open"].(float64) != 1 {
			t.Errorf("%s: %v", who, d)
		}
		if tac := d["tactics"].([]any); len(tac) == 0 || tac[0] != "initial_access" {
			t.Errorf("tactics = %v", tac)
		}
	}
	for _, m := range []string{"POST", "PUT", "DELETE"} {
		if code := r.do("adm", m, "/api/v1/coverage", `{}`).Code; code != 405 && code != 404 {
			t.Errorf("%s must not be routable, got %d", m, code)
		}
	}
}

func TestCoverageHostFilterValidationAndErrorsDontLeak(t *testing.T) {
	r := newRig(t)
	rec := r.do("rev", "GET", "/api/v1/coverage?host=other", "")
	want(t, rec, 200)
	if h := decode(t, rec)["hosts"].([]any); len(h) != 0 {
		t.Errorf("filter ignored: %v", h)
	}
	want(t, r.do("rev", "GET", "/api/v1/coverage?host="+strings.Repeat("a", 300), ""), 400)
	rec = r.do("rev", "GET", "/api/v1/coverage?host=boom", "")
	want(t, rec, 500)
	if strings.Contains(rec.Body.String(), "SECRET") {
		t.Error("internal error leaked")
	}
}
