package correlator

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/soow-sigma/cyclops/internal/auditlog"
	"github.com/soow-sigma/cyclops/internal/catalog"
	"github.com/soow-sigma/cyclops/internal/siem"
	"github.com/soow-sigma/cyclops/internal/storage"
)

var t0 = time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)

// ---- fakes ----

type fakeSIEM struct {
	res            *siem.QueryResult
	err            error
	calls          int
	gotHost        string
	gotIDs         []string
	gotFrom, gotTo time.Time
	gotMax         int
}

func (f *fakeSIEM) QueryEvents(_ context.Context, host string, ids []string, from, to time.Time, max int) (*siem.QueryResult, error) {
	f.calls++
	f.gotHost, f.gotIDs, f.gotFrom, f.gotTo, f.gotMax = host, ids, from, to, max
	return f.res, f.err
}
func (f *fakeSIEM) CheckConnectivity(context.Context) error                    { return nil }
func (f *fakeSIEM) GetRuleInventory(context.Context) ([]map[string]any, error) { return nil, nil }

type fakeStore struct {
	got []*storage.Verdict
	err error
}

func (f *fakeStore) InsertVerdict(_ context.Context, v *storage.Verdict) error {
	if f.err != nil {
		return f.err
	}
	v.ID = uuid.New()
	f.got = append(f.got, v)
	return nil
}

type fakeAudit struct {
	entries []map[string]any
	err     error
}

func (f *fakeAudit) Log(_ context.Context, et, eid, action, actor string, p map[string]any) (*auditlog.Entry, error) {
	if f.err != nil {
		return nil, f.err
	}
	f.entries = append(f.entries, map[string]any{"et": et, "eid": eid, "action": action, "actor": actor, "p": p})
	return &auditlog.Entry{}, nil
}

// ---- helpers ----

func spec() catalog.InjectSpec {
	return catalog.InjectSpec{ID: "psh-encodedcmd", TechniqueID: "T1059.001",
		ExpectedEventIDs: []string{"4104", "4688"}, DetectionWindowSeconds: 300}
}

func ev(id string, after time.Duration) siem.Event {
	return siem.Event{EventID: id, Host: "canary-01", Timestamp: t0.Add(after), Raw: map[string]any{"k": "v"}}
}

func req() Request {
	return Request{CampaignID: uuid.New(), Inject: spec(), TargetHost: "canary-01", T0: t0}
}

type rig struct {
	c  *Correlator
	s  *fakeSIEM
	st *fakeStore
	au *fakeAudit
}

// newRig builds a correlator whose clock is `now` after T0.
func newRig(res *siem.QueryResult, sinceT0 time.Duration) *rig {
	r := &rig{s: &fakeSIEM{res: res}, st: &fakeStore{}, au: &fakeAudit{}}
	r.c = New(r.s, r.st, r.au, Options{Now: func() time.Time { return t0.Add(sinceT0) }})
	return r
}

const closed = 10 * time.Minute // window (5m) + grace (30s) long elapsed

func qr(evs ...siem.Event) *siem.QueryResult {
	return &siem.QueryResult{Query: "Q", Events: evs, TotalFound: len(evs)}
}

// ---- verdict classification ----

func TestDetectedWhenAllExpectedSeen(t *testing.T) {
	r := newRig(qr(ev("4688", 90*time.Second), ev("4104", 87*time.Second)), closed)
	v, err := r.c.Correlate(context.Background(), req())
	if err != nil {
		t.Fatal(err)
	}
	if v.Verdict != VerdictDetected || v.MTTDSeconds == nil || *v.MTTDSeconds != 87 {
		t.Errorf("verdict=%s mttd=%v, want detected/87", v.Verdict, v.MTTDSeconds)
	}
	if len(v.EventsFound) != 2 || v.SIEMQuery != "Q" {
		t.Errorf("found=%d query=%q", len(v.EventsFound), v.SIEMQuery)
	}
}

func TestPartialWhenSomeMissingAfterWindowClosed(t *testing.T) {
	r := newRig(qr(ev("4104", 30*time.Second)), closed)
	v, _ := r.c.Correlate(context.Background(), req())
	if v.Verdict != VerdictPartial || *v.MTTDSeconds != 30 {
		t.Errorf("verdict=%s mttd=%v", v.Verdict, v.MTTDSeconds)
	}
	exp := v.EventsExpected
	if got := exp["missing_ids"].([]string); len(got) != 1 || got[0] != "4688" {
		t.Errorf("missing = %v", got)
	}
}

func TestMissWhenNothingSeenAfterWindowClosed(t *testing.T) {
	r := newRig(qr(), closed)
	v, _ := r.c.Correlate(context.Background(), req())
	if v.Verdict != VerdictMiss || v.MTTDSeconds != nil {
		t.Errorf("verdict=%s mttd=%v, want miss/nil", v.Verdict, v.MTTDSeconds)
	}
}

func TestInconclusiveWhileWindowStillOpen(t *testing.T) {
	// 5m window + 30s grace: at +4m nothing may be concluded as a miss.
	for _, since := range []time.Duration{time.Minute, 4 * time.Minute, 5*time.Minute + 29*time.Second} {
		r := newRig(qr(), since)
		v, _ := r.c.Correlate(context.Background(), req())
		if v.Verdict != VerdictInconclusive {
			t.Errorf("at +%v verdict=%s, want inconclusive", since, v.Verdict)
		}
	}
	// Partial evidence while open is also inconclusive, not partial.
	r := newRig(qr(ev("4104", 10*time.Second)), 2*time.Minute)
	if v, _ := r.c.Correlate(context.Background(), req()); v.Verdict != VerdictInconclusive {
		t.Errorf("partial-while-open = %s", v.Verdict)
	}
	// Once the grace elapses the same data is a miss.
	r = newRig(qr(), 5*time.Minute+30*time.Second)
	if v, _ := r.c.Correlate(context.Background(), req()); v.Verdict != VerdictMiss {
		t.Errorf("after grace = %s, want miss", v.Verdict)
	}
}

func TestDetectedEarlyEvenIfWindowOpen(t *testing.T) {
	r := newRig(qr(ev("4104", 5*time.Second), ev("4688", 6*time.Second)), 30*time.Second)
	if v, _ := r.c.Correlate(context.Background(), req()); v.Verdict != VerdictDetected {
		t.Errorf("verdict = %s, want detected (positive evidence needs no waiting)", v.Verdict)
	}
}

func TestTruncatedResultIsInconclusiveUnlessAllFound(t *testing.T) {
	res := qr(ev("4104", time.Second))
	res.Truncated, res.TotalFound = true, 900
	r := newRig(res, closed)
	if v, _ := r.c.Correlate(context.Background(), req()); v.Verdict != VerdictInconclusive {
		t.Errorf("truncated partial = %s, want inconclusive", v.Verdict)
	}
	res = qr(ev("4104", time.Second), ev("4688", 2*time.Second))
	res.Truncated = true
	r = newRig(res, closed)
	if v, _ := r.c.Correlate(context.Background(), req()); v.Verdict != VerdictDetected {
		t.Errorf("truncated but complete = %s, want detected", v.Verdict)
	}
}

func TestExecutionFailedIsInconclusiveAndSkipsSIEM(t *testing.T) {
	r := newRig(qr(), closed)
	rq := req()
	rq.ExecutionFailed = true
	v, err := r.c.Correlate(context.Background(), rq)
	if err != nil || v.Verdict != VerdictInconclusive || r.s.calls != 0 {
		t.Errorf("verdict=%v err=%v siemCalls=%d", v, err, r.s.calls)
	}
	if len(r.st.got) != 1 {
		t.Error("inconclusive verdict not persisted")
	}
}

// ---- evidence strictness ----

func TestEventsBeforeT0DoNotCount(t *testing.T) {
	r := newRig(qr(ev("4104", -time.Second), ev("4688", -time.Hour)), closed)
	v, _ := r.c.Correlate(context.Background(), req())
	if v.Verdict != VerdictMiss || len(v.EventsFound) != 0 {
		t.Errorf("pre-T0 events counted: verdict=%s found=%d", v.Verdict, len(v.EventsFound))
	}
}

func TestEventsAfterWindowDoNotCount(t *testing.T) {
	r := newRig(qr(ev("4104", 301*time.Second), ev("4688", time.Hour)), closed)
	if v, _ := r.c.Correlate(context.Background(), req()); v.Verdict != VerdictMiss {
		t.Errorf("post-window events counted: %s", v.Verdict)
	}
	// Boundary is inclusive.
	r = newRig(qr(ev("4104", 300*time.Second), ev("4688", 300*time.Second)), closed)
	v, _ := r.c.Correlate(context.Background(), req())
	if v.Verdict != VerdictDetected || *v.MTTDSeconds != 300 {
		t.Errorf("boundary: %s %v", v.Verdict, v.MTTDSeconds)
	}
}

func TestUnexpectedEventIDsAndOtherHostsIgnored(t *testing.T) {
	other := ev("4104", time.Second)
	other.Host = "prod-db-01"
	r := newRig(qr(ev("9999", time.Second), other), closed)
	if v, _ := r.c.Correlate(context.Background(), req()); v.Verdict != VerdictMiss {
		t.Errorf("verdict = %s, want miss", v.Verdict)
	}
}

func TestHostMatching(t *testing.T) {
	cases := []struct {
		ev, target string
		want       bool
	}{
		{"canary-01", "canary-01", true},
		{"CANARY-01", "canary-01", true},
		{"canary-01.corp.local", "canary-01", true},
		{"canary-01", "canary-01.corp.local", true},
		{"", "canary-01", true}, // server already filtered by host
		{"canary-02", "canary-01", false},
		{"canary-011", "canary-01", false},
		{"10.0.0.5", "10.0.0.5", true},
		{"10.0.0.5", "10.0.0.6", false},
		{"10.1.2.3", "10.9.9.9", false}, // IPs never short-name matched
		{"canary-01", "", false},
	}
	for _, c := range cases {
		if got := sameHost(c.ev, c.target); got != c.want {
			t.Errorf("sameHost(%q,%q) = %v, want %v", c.ev, c.target, got, c.want)
		}
	}
}

func TestMTTDIsEarliestMatchAndDuplicatesCollapse(t *testing.T) {
	r := newRig(qr(ev("4688", 120*time.Second), ev("4688", 40*time.Second), ev("4104", 200*time.Second)), closed)
	v, _ := r.c.Correlate(context.Background(), req())
	if *v.MTTDSeconds != 40 || v.Verdict != VerdictDetected {
		t.Errorf("mttd=%d verdict=%s", *v.MTTDSeconds, v.Verdict)
	}
	// Matched events are time-ordered.
	first := v.EventsFound[0].(map[string]any)["timestamp"].(string)
	if first != t0.Add(40*time.Second).Format(time.RFC3339) {
		t.Errorf("events not sorted: first=%s", first)
	}
}

func TestSkewToleranceWidensWindowAndClampsMTTD(t *testing.T) {
	r := newRig(qr(ev("4104", -3*time.Second), ev("4688", 10*time.Second)), closed)
	r.c.opt.SkewTolerance = 5 * time.Second
	v, _ := r.c.Correlate(context.Background(), req())
	if v.Verdict != VerdictDetected || *v.MTTDSeconds != 0 {
		t.Errorf("verdict=%s mttd=%v, want detected/0 (clamped)", v.Verdict, v.MTTDSeconds)
	}
	if !r.s.gotFrom.Equal(t0.Add(-5 * time.Second)) {
		t.Errorf("query from = %v, want T0-5s", r.s.gotFrom)
	}
	// Outside tolerance still excluded.
	r = newRig(qr(ev("4104", -6*time.Second)), closed)
	r.c.opt.SkewTolerance = 5 * time.Second
	if v, _ := r.c.Correlate(context.Background(), req()); v.Verdict != VerdictMiss {
		t.Errorf("beyond skew counted: %s", v.Verdict)
	}
}

// ---- query construction ----

func TestQueryParameters(t *testing.T) {
	rq := req()
	rq.Inject.ExpectedEventIDs = []string{"4104", "4688", "4104"} // duplicate
	r := newRig(qr(), closed)
	r.c.opt.MaxResults = 77
	if _, err := r.c.Correlate(context.Background(), rq); err != nil {
		t.Fatal(err)
	}
	if r.s.gotHost != "canary-01" || len(r.s.gotIDs) != 2 || r.s.gotMax != 77 ||
		!r.s.gotFrom.Equal(t0) || !r.s.gotTo.Equal(t0.Add(5*time.Minute)) {
		t.Errorf("query = host %s ids %v max %d [%v,%v]", r.s.gotHost, r.s.gotIDs, r.s.gotMax, r.s.gotFrom, r.s.gotTo)
	}
}

// ---- errors & persistence ----

func TestSIEMErrorRecordsNoVerdict(t *testing.T) {
	r := newRig(nil, closed)
	r.s.err = errors.New("siem down")
	_, err := r.c.Correlate(context.Background(), req())
	if err == nil || !strings.Contains(err.Error(), "siem down") {
		t.Fatalf("err = %v", err)
	}
	if len(r.st.got) != 0 || len(r.au.entries) != 0 {
		t.Error("verdict/audit recorded despite SIEM failure")
	}
}

func TestStoreErrorPropagates(t *testing.T) {
	r := newRig(qr(), closed)
	r.st.err = errors.New("db down")
	if _, err := r.c.Correlate(context.Background(), req()); err == nil {
		t.Fatal("expected error")
	}
	if len(r.au.entries) != 0 {
		t.Error("audit written for a verdict that was not stored")
	}
}

func TestAuditEntryWrittenAndAuditFailureKeepsVerdict(t *testing.T) {
	r := newRig(qr(ev("4104", time.Second), ev("4688", time.Second)), closed)
	rq := req()
	v, err := r.c.Correlate(context.Background(), rq)
	if err != nil || len(r.au.entries) != 1 {
		t.Fatalf("err=%v entries=%d", err, len(r.au.entries))
	}
	e := r.au.entries[0]
	if e["et"] != "campaign" || e["eid"] != rq.CampaignID.String() || e["action"] != "verdict_recorded" || e["actor"] != auditActor {
		t.Errorf("audit entry = %v", e)
	}
	if e["p"].(map[string]any)["verdict"] != VerdictDetected || v.ID == uuid.Nil {
		t.Errorf("payload/verdict wrong: %v", e["p"])
	}

	r = newRig(qr(), closed)
	r.au.err = errors.New("audit down")
	v, err = r.c.Correlate(context.Background(), req())
	if err == nil || v == nil || len(r.st.got) != 1 {
		t.Errorf("audit failure: v=%v err=%v stored=%d; verdict must be returned with the error", v, err, len(r.st.got))
	}
}

func TestValidation(t *testing.T) {
	r := newRig(qr(), closed)
	mut := map[string]func(*Request){
		"no campaign id": func(q *Request) { q.CampaignID = uuid.Nil },
		"no T0":          func(q *Request) { q.T0 = time.Time{} },
		"future T0":      func(q *Request) { q.T0 = t0.Add(24 * time.Hour) },
		"no window":      func(q *Request) { q.Inject.DetectionWindowSeconds = 0 },
		"no expected":    func(q *Request) { q.Inject.ExpectedEventIDs = nil },
		"no host":        func(q *Request) { q.TargetHost = "  " },
	}
	for name, f := range mut {
		q := req()
		f(&q)
		if _, err := r.c.Correlate(context.Background(), q); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if r.s.calls != 0 {
		t.Error("SIEM queried for an invalid request")
	}
}

func TestDefaultsApplied(t *testing.T) {
	c := New(&fakeSIEM{}, &fakeStore{}, &fakeAudit{}, Options{})
	if c.opt.IngestionGrace != defaultGrace || c.opt.MaxResults != defaultMaxResults || c.opt.Now == nil {
		t.Errorf("defaults not applied: %+v", c.opt)
	}
	if time.Since(c.opt.Now()) > time.Second {
		t.Error("default clock wrong")
	}
}

// ---- implant marker attribution ----

const testMarker = "oaev-implant-6027c0a6-b6aa-5b8c-8d3d-acbb26a13b95-agent-"

func evRaw(id string, after time.Duration, raw map[string]any) siem.Event {
	e := ev(id, after)
	e.Raw = raw
	return e
}

func TestMarkerAttributesEvidenceWithoutChangingTheVerdict(t *testing.T) {
	q := qr(
		evRaw("4688", 10*time.Second, map[string]any{"rawEventMsg": "Creator Process: C:\\x\\" + testMarker + "9f3.exe -> whoami"}),
		evRaw("4104", 12*time.Second, map[string]any{"rawEventMsg": "script block with no lineage"}),
	)
	r := newRig(q, closed)
	rq := req()
	rq.Marker = testMarker
	v, err := r.c.Correlate(context.Background(), rq)
	if err != nil {
		t.Fatal(err)
	}
	if v.Verdict != VerdictDetected {
		t.Fatalf("verdict = %s", v.Verdict)
	}
	if v.EventsExpected["attribution"] != AttributionMarker || v.EventsExpected["marker_events"] != 1 || v.EventsExpected["marker"] != testMarker {
		t.Errorf("expected = %v", v.EventsExpected)
	}
	marked := 0
	for _, e := range v.EventsFound {
		if e.(map[string]any)["marker"] == true {
			marked++
		}
	}
	if marked != 1 {
		t.Errorf("marked events = %d", marked)
	}
}

// With no event carrying the marker the verdict is unchanged (the SIEM may not
// record process lineage at all) and the evidence says so.
func TestNoMarkerEventKeepsWindowAttributionAndVerdict(t *testing.T) {
	r := newRig(qr(ev("4688", 10*time.Second), ev("4104", 12*time.Second)), closed)
	rq := req()
	rq.Marker = testMarker
	v, _ := r.c.Correlate(context.Background(), rq)
	if v.Verdict != VerdictDetected || v.EventsExpected["attribution"] != AttributionWindow || v.EventsExpected["marker_events"] != 0 {
		t.Errorf("%s %v", v.Verdict, v.EventsExpected)
	}
	// A miss stays a miss with a marker present in the request.
	r = newRig(qr(), closed)
	v, _ = r.c.Correlate(context.Background(), rq)
	if v.Verdict != VerdictMiss || v.EventsExpected["attribution"] != AttributionWindow {
		t.Errorf("%s %v", v.Verdict, v.EventsExpected)
	}
}

func TestMarkerMatchIsCaseInsensitiveAndIgnoresNonText(t *testing.T) {
	e := siem.Event{Raw: map[string]any{"n": 42, "msg": "X " + strings.ToUpper(testMarker) + "abc"}}
	if !HasMarker(e, testMarker) {
		t.Error("case-insensitive match failed")
	}
	if HasMarker(e, "") || HasMarker(siem.Event{Raw: map[string]any{"n": 1}}, testMarker) || HasMarker(siem.Event{}, testMarker) {
		t.Error("false positive")
	}
	// A different inject's marker must not match.
	if HasMarker(e, "oaev-implant-00000000-0000-0000-0000-000000000000-agent-") {
		t.Error("another run's marker matched")
	}
}

func TestEventOutsideTheWindowNeverGainsMarkerAttribution(t *testing.T) {
	late := evRaw("4688", 20*time.Minute, map[string]any{"rawEventMsg": testMarker})
	r := newRig(qr(late), closed)
	rq := req()
	rq.Marker = testMarker
	v, _ := r.c.Correlate(context.Background(), rq)
	if v.Verdict != VerdictMiss || v.EventsExpected["marker_events"] != 0 {
		t.Errorf("%s %v", v.Verdict, v.EventsExpected)
	}
}

// ---- strict marker mode (Sysmon "1" / 4688 carry parent-process lineage) ----

func sysmonSpec() catalog.InjectSpec {
	return catalog.InjectSpec{ID: "win-whoami", TechniqueID: "T1033", ExpectedEventIDs: []string{"1", "4688"}, DetectionWindowSeconds: 300}
}

func strictRig(res *siem.QueryResult, ids ...string) *rig {
	r := &rig{s: &fakeSIEM{res: res}, st: &fakeStore{}, au: &fakeAudit{}}
	r.c = New(r.s, r.st, r.au, Options{Now: func() time.Time { return t0.Add(closed) }, MarkerRequiredIDs: ids})
	return r
}

func TestStrictModeIgnoresAmbientProcessCreation(t *testing.T) {
	ambient := evRaw("1", 20*time.Second, map[string]any{"rawEventMsg": "ParentImage: C:\\Windows\\explorer.exe"})
	ambient2 := evRaw("4688", 21*time.Second, map[string]any{"rawEventMsg": "Creator Process Name: C:\\Windows\\System32\\svchost.exe"})
	rq := Request{CampaignID: uuid.New(), Inject: sysmonSpec(), TargetHost: "canary-01", T0: t0, Marker: testMarker}

	// Without strict mode, ambient events pass as detection (status quo, host + window).
	v, _ := strictRig(qr(ambient, ambient2)).c.Correlate(context.Background(), rq)
	if v.Verdict != VerdictDetected {
		t.Fatalf("default mode changed: %s", v.Verdict)
	}
	// Strict: neither event carries the marker, so nothing was proven.
	v, _ = strictRig(qr(ambient, ambient2), "1", "4688").c.Correlate(context.Background(), rq)
	if v.Verdict != VerdictMiss || v.EventsExpected["marker_events"] != 0 {
		t.Errorf("strict verdict = %s %v", v.Verdict, v.EventsExpected)
	}
}

func TestStrictModeAcceptsTheRunsOwnLineage(t *testing.T) {
	own := evRaw("1", 5*time.Second, map[string]any{"rawEventMsg": "ParentImage: C:\\Temp\\" + testMarker + "42.exe"})
	noise := evRaw("1", 6*time.Second, map[string]any{"rawEventMsg": "ParentImage: explorer.exe"})
	rq := Request{CampaignID: uuid.New(), Inject: sysmonSpec(), TargetHost: "canary-01", T0: t0, Marker: testMarker}
	// Only id "1" is lineage-bearing here: 4688 stays host + window.
	v, _ := strictRig(qr(noise, own, ev("4688", 7*time.Second)), "1").c.Correlate(context.Background(), rq)
	if v.Verdict != VerdictDetected || len(v.EventsFound) != 2 || *v.MTTDSeconds != 5 {
		t.Errorf("verdict=%s found=%d mttd=%v", v.Verdict, len(v.EventsFound), v.MTTDSeconds)
	}
	// One lineage id proven, the other absent: partial, as always.
	v, _ = strictRig(qr(own), "1").c.Correlate(context.Background(), rq)
	if v.Verdict != VerdictPartial {
		t.Errorf("verdict = %s", v.Verdict)
	}
}

func TestStrictModeNeedsAMarker(t *testing.T) {
	rq := Request{CampaignID: uuid.New(), Inject: sysmonSpec(), TargetHost: "canary-01", T0: t0} // measure mode: no marker
	v, _ := strictRig(qr(ev("1", 5*time.Second), ev("4688", 6*time.Second)), "1", "4688").c.Correlate(context.Background(), rq)
	if v.Verdict != VerdictDetected {
		t.Errorf("without a marker strict mode must not apply: %s", v.Verdict)
	}
}
