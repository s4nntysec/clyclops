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

func TestCoverageSTIXExportIsPortableAndReadOnly(t *testing.T) {
	r := newRig(t)
	for _, who := range []string{"rev", "op", "adm"} {
		rec := r.do(who, "GET", "/api/v1/coverage/export", "")
		want(t, rec, 200)
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/stix+json") {
			t.Errorf("content-type = %q", ct)
		}
		if cd := rec.Header().Get("Content-Disposition"); !strings.Contains(cd, "cyclops-coverage-stix.json") {
			t.Errorf("content-disposition = %q", cd)
		}
		d := decode(t, rec)
		if d["type"] != "bundle" || !strings.HasPrefix(d["id"].(string), "bundle--") {
			t.Errorf("bundle = %v", d)
		}
		types := map[string]int{}
		for _, o := range d["objects"].([]any) {
			types[o.(map[string]any)["type"].(string)]++
		}
		if types["identity"] != 1 || types["attack-pattern"] != 1 || types["note"] != 1 || types["report"] != 1 {
			t.Errorf("object types = %v", types)
		}
	}
	rec := r.do("rev", "GET", "/api/v1/coverage/export?host=other", "")
	want(t, rec, 200)
	if objs := decode(t, rec)["objects"].([]any); len(objs) != 2 { // identity + empty report
		t.Errorf("filtered objects = %v", objs)
	}
	want(t, r.do("rev", "GET", "/api/v1/coverage/export?host="+strings.Repeat("a", 300), ""), 400)
	rec = r.do("rev", "GET", "/api/v1/coverage/export?host=boom", "")
	want(t, rec, 500)
	if strings.Contains(rec.Body.String(), "SECRET") {
		t.Error("internal error leaked")
	}
	want(t, r.do("rev", "POST", "/api/v1/coverage/export", "{}"), 405)
}
