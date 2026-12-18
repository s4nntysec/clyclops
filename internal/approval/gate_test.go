package approval

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/soow-sigma/cyclops/internal/auditlog"
	"github.com/soow-sigma/cyclops/internal/catalog"
	"github.com/soow-sigma/cyclops/internal/storage"
)

var t0 = time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time          { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) Advance(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

// fakeStore emulates the storage contract, including the atomic
// pending-only transition and the "not after expiry" rule.
type fakeStore struct {
	mu      sync.Mutex
	clk     *clock
	byID    map[uuid.UUID]*storage.Approval
	order   []uuid.UUID
	insErr  error
	getErr  error
	latErr  error
	updErr  error
	listErr error
	expErr  error
}

func newFake(clk *clock) *fakeStore {
	return &fakeStore{clk: clk, byID: map[uuid.UUID]*storage.Approval{}}
}

func (f *fakeStore) InsertApproval(_ context.Context, a *storage.Approval) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.insErr != nil {
		return f.insErr
	}
	a.ID, a.Status, a.RequestedAt = uuid.New(), "pending", f.clk.Now()
	cp := *a
	f.byID[a.ID] = &cp
	f.order = append(f.order, a.ID)
	return nil
}
func (f *fakeStore) GetApproval(_ context.Context, id uuid.UUID) (*storage.Approval, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.getErr != nil {
		return nil, f.getErr
	}
	a, ok := f.byID[id]
	if !ok {
		return nil, storage.ErrNotFound
	}
	cp := *a
	return &cp, nil
}
func (f *fakeStore) ListPendingApprovals(context.Context) ([]storage.Approval, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.listErr != nil {
		return nil, f.listErr
	}
	var out []storage.Approval
	for _, id := range f.order {
		if a := f.byID[id]; a.Status == "pending" && a.ExpiresAt.After(f.clk.Now()) {
			out = append(out, *a)
		}
	}
	return out, nil
}
func (f *fakeStore) ListExpiredPendingApprovals(context.Context) ([]storage.Approval, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.expErr != nil {
		return nil, f.expErr
	}
	var out []storage.Approval
	for _, id := range f.order {
		if a := f.byID[id]; a.Status == "pending" && !a.ExpiresAt.After(f.clk.Now()) {
			out = append(out, *a)
		}
	}
	return out, nil
}
func (f *fakeStore) LatestApprovalForEntity(_ context.Context, et string, eid uuid.UUID) (*storage.Approval, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.latErr != nil {
		return nil, f.latErr
	}
	for i := len(f.order) - 1; i >= 0; i-- {
		if a := f.byID[f.order[i]]; a.EntityType == et && a.EntityID == eid {
			cp := *a
			return &cp, nil
		}
	}
	return nil, storage.ErrNotFound
}
func (f *fakeStore) UpdateApprovalStatus(_ context.Context, id uuid.UUID, status, by string, reason *string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.updErr != nil {
		return f.updErr
	}
	a, ok := f.byID[id]
	if !ok {
		return storage.ErrNotFound
	}
	if a.Status != "pending" || (status != "expired" && !a.ExpiresAt.After(f.clk.Now())) {
		return storage.ErrNotPending
	}
	now := f.clk.Now()
	a.Status, a.DecidedBy, a.Reason, a.DecidedAt = status, &by, reason, &now
	return nil
}

type fakeAudit struct {
	mu      sync.Mutex
	entries []map[string]any
	err     error
}

func (f *fakeAudit) Log(_ context.Context, et, eid, action, actor string, p map[string]any) (*auditlog.Entry, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	p["_et"], p["_eid"], p["_action"], p["_actor"] = et, eid, action, actor
	f.entries = append(f.entries, p)
	return &auditlog.Entry{}, nil
}
func (f *fakeAudit) actions() []string {
	var a []string
	for _, e := range f.entries {
		a = append(a, e["_action"].(string))
	}
	return a
}

type rig struct {
	g   *Gate
	st  *fakeStore
	au  *fakeAudit
	clk *clock
}

func newRig(pol Policy) *rig {
	clk := &clock{t: t0}
	r := &rig{clk: clk, st: newFake(clk), au: &fakeAudit{}}
	r.g = New(r.st, r.au, Options{Policy: pol, Now: clk.Now})
	return r
}

var (
	alice  = Actor{Username: "alice", Role: "operator"}
	bob    = Actor{Username: "bob", Role: "reviewer"}
	admin  = Actor{Username: "root", Role: "admin"}
	campID = uuid.New()
)

func (r *rig) request(t *testing.T) *storage.Approval {
	t.Helper()
	a, created, err := r.g.Request(context.Background(), Request{EntityType: EntityCampaign, EntityID: campID, RequestedBy: "alice"})
	if err != nil || !created {
		t.Fatalf("request: created=%v err=%v", created, err)
	}
	return a
}

// ---- policy ----

func TestNeedsApproval(t *testing.T) {
	spec := func(b string) catalog.InjectSpec { return catalog.InjectSpec{BlastRadius: b} }
	g := newRig(Policy{}).g
	cases := []struct {
		blast, mode string
		dry, want   bool
	}{
		{"low", "execute", false, false},
		{"medium", "execute", false, true},
		{"high", "execute", false, true},
		{"HIGH", "execute", false, true},
		{"high", "execute", true, false},  // dry run executes nothing
		{"high", "measure", false, false}, // measure executes nothing
		{"medium", "measure", false, false},
	}
	for _, c := range cases {
		got, why := g.NeedsApproval(spec(c.blast), c.mode, c.dry)
		if got != c.want || why == "" {
			t.Errorf("%+v = %v (%q)", c, got, why)
		}
	}
}

func TestHighAlwaysRequiresEvenIfPolicyOmitsIt(t *testing.T) {
	g := newRig(Policy{RequireFor: []string{"low"}}).g
	if ok, _ := g.NeedsApproval(catalog.InjectSpec{BlastRadius: "high"}, "execute", false); !ok {
		t.Error("high must always require approval")
	}
	if ok, _ := g.NeedsApproval(catalog.InjectSpec{BlastRadius: "low"}, "execute", false); !ok {
		t.Error("custom policy requiring low ignored")
	}
	if ok, _ := g.NeedsApproval(catalog.InjectSpec{BlastRadius: "medium"}, "execute", false); ok {
		t.Error("medium required although omitted from the custom policy")
	}
}

func TestDefaults(t *testing.T) {
	g := New(newFake(&clock{t: t0}), &fakeAudit{}, Options{})
	if g.ttl != defaultTTL || g.window != defaultWindow || time.Since(g.now()) > time.Second {
		t.Errorf("defaults: ttl=%v window=%v", g.ttl, g.window)
	}
}

// ---- Request ----

func TestRequestCreatesPendingWithTTLAndAudit(t *testing.T) {
	r := newRig(Policy{TTL: 2 * time.Hour})
	a, created, err := r.g.Request(context.Background(), Request{EntityType: EntityCampaign, EntityID: campID,
		RequestedBy: "alice", Context: map[string]any{"inject_id": "psh", "entity_id": "spoofed"}})
	if err != nil || !created || a.Status != "pending" || !a.ExpiresAt.Equal(t0.Add(2*time.Hour)) {
		t.Fatalf("a=%+v created=%v err=%v", a, created, err)
	}
	e := r.au.entries[0]
	if e["_action"] != "approval_requested" || e["_actor"] != "alice" || e["_et"] != "approval" || e["_eid"] != a.ID.String() ||
		e["inject_id"] != "psh" || e["entity_id"] != campID.String() {
		t.Errorf("audit = %v (caller context must not override core fields)", e)
	}
}

func TestRequestIsIdempotentWhilePendingOrGranted(t *testing.T) {
	r := newRig(Policy{})
	first := r.request(t)
	again, created, err := r.g.Request(context.Background(), Request{EntityType: EntityCampaign, EntityID: campID, RequestedBy: "carol"})
	if err != nil || created || again.ID != first.ID {
		t.Errorf("pending duplicate: created=%v id=%v err=%v", created, again, err)
	}
	if _, err := r.g.Decide(context.Background(), first.ID, bob, true, ""); err != nil {
		t.Fatal(err)
	}
	again, created, _ = r.g.Request(context.Background(), Request{EntityType: EntityCampaign, EntityID: campID, RequestedBy: "alice"})
	if created || again.ID != first.ID {
		t.Error("fresh granted approval must be reused")
	}
	if len(r.st.order) != 1 {
		t.Errorf("%d approvals stored", len(r.st.order))
	}
}

func TestRequestCreatesNewAfterRejectedExpiredOrStale(t *testing.T) {
	for name, prep := range map[string]func(*rig, *storage.Approval){
		"rejected": func(r *rig, a *storage.Approval) {
			_, _ = r.g.Decide(context.Background(), a.ID, bob, false, "no")
		},
		"expired": func(r *rig, a *storage.Approval) { r.clk.Advance(25 * time.Hour) },
		"stale": func(r *rig, a *storage.Approval) {
			_, _ = r.g.Decide(context.Background(), a.ID, bob, true, "")
			r.clk.Advance(2 * time.Hour)
		},
	} {
		r := newRig(Policy{})
		a := r.request(t)
		prep(r, a)
		b, created, err := r.g.Request(context.Background(), Request{EntityType: EntityCampaign, EntityID: campID, RequestedBy: "alice"})
		if err != nil || !created || b.ID == a.ID {
			t.Errorf("%s: created=%v err=%v", name, created, err)
		}
	}
}

func TestRequestValidationAndErrors(t *testing.T) {
	r := newRig(Policy{})
	bad := []Request{
		{EntityType: "user", EntityID: campID, RequestedBy: "a"},
		{EntityType: EntityCampaign, EntityID: uuid.Nil, RequestedBy: "a"},
		{EntityType: EntityCampaign, EntityID: campID, RequestedBy: "  "},
	}
	for _, q := range bad {
		if _, _, err := r.g.Request(context.Background(), q); err == nil {
			t.Errorf("accepted %+v", q)
		}
	}
	good := Request{EntityType: EntitySigmaRule, EntityID: campID, RequestedBy: "a"}
	r.st.latErr = errors.New("db")
	if _, _, err := r.g.Request(context.Background(), good); err == nil {
		t.Error("lookup error swallowed")
	}
	r.st.latErr, r.st.insErr = nil, errors.New("db")
	if _, _, err := r.g.Request(context.Background(), good); err == nil {
		t.Error("insert error swallowed")
	}
	r.st.insErr, r.au.err = nil, errors.New("audit")
	a, created, err := r.g.Request(context.Background(), good)
	if err == nil || a == nil || !created {
		t.Errorf("audit failure must return the stored approval with the error: %v %v %v", a, created, err)
	}
}

// ---- Decide ----

func TestOnlyReviewerAndAdminMayDecide(t *testing.T) {
	r := newRig(Policy{})
	a := r.request(t)
	for _, role := range []string{"operator", "", "viewer", "ADMIN", "root"} {
		_, err := r.g.Decide(context.Background(), a.ID, Actor{Username: "mallory", Role: role}, true, "")
		if !errors.Is(err, ErrForbidden) {
			t.Errorf("role %q: err = %v", role, err)
		}
	}
	if _, err := r.g.Decide(context.Background(), a.ID, Actor{Username: " ", Role: "admin"}, true, ""); err == nil {
		t.Error("empty username accepted")
	}
	got, _ := r.st.GetApproval(context.Background(), a.ID)
	if got.Status != "pending" {
		t.Errorf("status = %s after forbidden attempts", got.Status)
	}
	for _, d := range []Actor{bob, admin} {
		r2 := newRig(Policy{})
		a2 := r2.request(t)
		if _, err := r2.g.Decide(context.Background(), a2.ID, d, true, ""); err != nil {
			t.Errorf("%s: %v", d.Role, err)
		}
	}
}

func TestRequesterCanNeverDecideOwnRequest(t *testing.T) {
	r := newRig(Policy{})
	a := r.request(t) // requested by "alice"
	for _, name := range []string{"alice", "ALICE", "  Alice "} {
		for _, role := range []string{"reviewer", "admin"} {
			for _, approve := range []bool{true, false} {
				_, err := r.g.Decide(context.Background(), a.ID, Actor{Username: name, Role: role}, approve, "because")
				if !errors.Is(err, ErrSelfApproval) {
					t.Errorf("%q/%s/approve=%v: err = %v", name, role, approve, err)
				}
			}
		}
	}
	if got, _ := r.st.GetApproval(context.Background(), a.ID); got.Status != "pending" {
		t.Errorf("status = %s", got.Status)
	}
}

func TestApproveAndRejectRecordDecisionAndAudit(t *testing.T) {
	r := newRig(Policy{})
	a := r.request(t)
	d, err := r.g.Decide(context.Background(), a.ID, bob, true, "looks\nfine\t ok")
	if err != nil || d.Status != "approved" || *d.DecidedBy != "bob" || d.DecidedAt == nil || *d.Reason != "looks fine ok" {
		t.Fatalf("d = %+v err=%v", d, err)
	}
	last := r.au.entries[len(r.au.entries)-1]
	if last["_action"] != "approval_approved" || last["_actor"] != "bob" || last["requested_by"] != "alice" {
		t.Errorf("audit = %v", last)
	}

	r2 := newRig(Policy{})
	a2 := r2.request(t)
	d2, err := r2.g.Decide(context.Background(), a2.ID, admin, false, "scope too broad")
	if err != nil || d2.Status != "rejected" || *d2.Reason != "scope too broad" {
		t.Fatalf("d2 = %+v err=%v", d2, err)
	}
	if r2.au.entries[1]["_action"] != "approval_rejected" {
		t.Errorf("audit = %v", r2.au.actions())
	}
}

func TestRejectRequiresReasonApproveDoesNot(t *testing.T) {
	r := newRig(Policy{})
	a := r.request(t)
	for _, reason := range []string{"", "   ", "\n\t"} {
		if _, err := r.g.Decide(context.Background(), a.ID, bob, false, reason); !errors.Is(err, ErrReasonRequired) {
			t.Errorf("reason %q: err = %v", reason, err)
		}
	}
	d, err := r.g.Decide(context.Background(), a.ID, bob, true, "")
	if err != nil || d.Reason != nil {
		t.Errorf("approve without reason: %+v %v", d, err)
	}
}

func TestLongReasonIsTruncated(t *testing.T) {
	r := newRig(Policy{})
	a := r.request(t)
	d, _ := r.g.Decide(context.Background(), a.ID, bob, false, strings.Repeat("é", 2000))
	if n := len([]rune(*d.Reason)); n != maxReasonRunes {
		t.Errorf("reason runes = %d", n)
	}
}

func TestDecisionIsFinal(t *testing.T) {
	r := newRig(Policy{})
	a := r.request(t)
	if _, err := r.g.Decide(context.Background(), a.ID, bob, true, ""); err != nil {
		t.Fatal(err)
	}
	for _, approve := range []bool{true, false} {
		if _, err := r.g.Decide(context.Background(), a.ID, admin, approve, "x"); !errors.Is(err, ErrNotPending) {
			t.Errorf("re-decide approve=%v: err = %v", approve, err)
		}
	}
	if got, _ := r.st.GetApproval(context.Background(), a.ID); got.Status != "approved" || *got.DecidedBy != "bob" {
		t.Errorf("decision overwritten: %+v", got)
	}
}

func TestCannotDecideAfterExpiry(t *testing.T) {
	r := newRig(Policy{TTL: time.Hour})
	a := r.request(t)
	r.clk.Advance(time.Hour) // exactly at expiry
	if _, err := r.g.Decide(context.Background(), a.ID, bob, true, ""); !errors.Is(err, ErrExpired) {
		t.Errorf("err = %v, want ErrExpired", err)
	}
	if got, _ := r.st.GetApproval(context.Background(), a.ID); got.Status != "pending" {
		t.Errorf("status = %s", got.Status)
	}
}

func TestConcurrentDecidersExactlyOneWins(t *testing.T) {
	r := newRig(Policy{})
	a := r.request(t)
	var wg sync.WaitGroup
	var mu sync.Mutex
	wins := 0
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, err := r.g.Decide(context.Background(), a.ID, Actor{Username: "rev" + string(rune('a'+i)), Role: "reviewer"}, i%2 == 0, "r")
			if err == nil {
				mu.Lock()
				wins++
				mu.Unlock()
			} else if !errors.Is(err, ErrNotPending) {
				t.Errorf("loser got %v, want ErrNotPending", err)
			}
		}(i)
	}
	wg.Wait()
	if wins != 1 {
		t.Errorf("%d deciders won; exactly one must", wins)
	}
}

func TestDecideErrors(t *testing.T) {
	r := newRig(Policy{})
	if _, err := r.g.Decide(context.Background(), uuid.New(), bob, true, ""); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown: %v", err)
	}
	a := r.request(t)
	r.st.updErr = errors.New("db")
	if _, err := r.g.Decide(context.Background(), a.ID, bob, true, ""); err == nil {
		t.Error("update error swallowed")
	}
	r.st.updErr, r.st.getErr = nil, errors.New("db")
	if _, err := r.g.Decide(context.Background(), a.ID, bob, true, ""); err == nil {
		t.Error("get error swallowed")
	}
	r.st.getErr = nil
	r.au.err = errors.New("audit")
	d, err := r.g.Decide(context.Background(), a.ID, bob, true, "")
	if err == nil || d == nil || d.Status != "approved" {
		t.Errorf("audit failure must return the decided approval with the error: %v %v", d, err)
	}
}

// ---- Check / Authorize ----

func TestCheckStatesAndExecuteWindow(t *testing.T) {
	r := newRig(Policy{TTL: time.Hour, ExecuteWindow: 10 * time.Minute})
	ctx := context.Background()
	state := func() string { s, _, err := r.g.Check(ctx, EntityCampaign, campID); mustNil(t, err); return s }

	if s := state(); s != StateNotRequested {
		t.Errorf("initial = %s", s)
	}
	a := r.request(t)
	if s := state(); s != StatePending {
		t.Errorf("after request = %s", s)
	}
	if _, err := r.g.Decide(ctx, a.ID, bob, true, ""); err != nil {
		t.Fatal(err)
	}
	if s := state(); s != StateApproved {
		t.Errorf("after approve = %s", s)
	}
	r.clk.Advance(10*time.Minute - time.Second)
	if s := state(); s != StateApproved {
		t.Errorf("just inside window = %s", s)
	}
	r.clk.Advance(time.Second) // exactly decided_at + window
	if s := state(); s != StateStale {
		t.Errorf("at window boundary = %s, want stale", s)
	}
}

func TestCheckRejectedExpiredAndPendingPastExpiry(t *testing.T) {
	r := newRig(Policy{TTL: time.Hour})
	a := r.request(t)
	r.clk.Advance(2 * time.Hour)
	if s, _, _ := r.g.Check(context.Background(), EntityCampaign, campID); s != StateExpired {
		t.Errorf("pending past expiry = %s", s)
	}
	if n, err := r.g.ExpireStale(context.Background()); err != nil || n != 1 {
		t.Fatalf("ExpireStale = %d, %v", n, err)
	}
	if s, _, _ := r.g.Check(context.Background(), EntityCampaign, campID); s != StateExpired {
		t.Errorf("marked expired = %s", s)
	}
	_ = a

	r2 := newRig(Policy{})
	a2 := r2.request(t)
	_, _ = r2.g.Decide(context.Background(), a2.ID, bob, false, "no")
	if s, _, _ := r2.g.Check(context.Background(), EntityCampaign, campID); s != StateRejected {
		t.Errorf("rejected = %s", s)
	}
}

func TestApprovedWithoutDecisionTimestampIsStale(t *testing.T) {
	r := newRig(Policy{})
	a := r.request(t)
	r.st.byID[a.ID].Status = "approved" // corrupt row: no decided_at
	if s, _, _ := r.g.Check(context.Background(), EntityCampaign, campID); s != StateStale {
		t.Errorf("state = %s, want stale (fail closed)", s)
	}
}

func TestAuthorizeOnlyWhenApprovedAndFresh(t *testing.T) {
	r := newRig(Policy{ExecuteWindow: time.Hour})
	ctx := context.Background()
	if err := r.g.Authorize(ctx, EntityCampaign, campID); !errors.Is(err, ErrNotGranted) || !strings.Contains(err.Error(), StateNotRequested) {
		t.Errorf("not requested: %v", err)
	}
	a := r.request(t)
	if err := r.g.Authorize(ctx, EntityCampaign, campID); !errors.Is(err, ErrNotGranted) || !strings.Contains(err.Error(), StatePending) {
		t.Errorf("pending: %v", err)
	}
	_, _ = r.g.Decide(ctx, a.ID, bob, true, "")
	if err := r.g.Authorize(ctx, EntityCampaign, campID); err != nil {
		t.Errorf("approved: %v", err)
	}
	r.clk.Advance(2 * time.Hour)
	if err := r.g.Authorize(ctx, EntityCampaign, campID); !errors.Is(err, ErrNotGranted) || !strings.Contains(err.Error(), StateStale) {
		t.Errorf("stale: %v", err)
	}
	// An approval for one campaign never authorizes another.
	if err := r.g.Authorize(ctx, EntityCampaign, uuid.New()); !errors.Is(err, ErrNotGranted) {
		t.Errorf("other entity: %v", err)
	}
	if err := r.g.Authorize(ctx, EntitySigmaRule, campID); !errors.Is(err, ErrNotGranted) {
		t.Errorf("other entity type: %v", err)
	}
	r.st.latErr = errors.New("db")
	if err := r.g.Authorize(ctx, EntityCampaign, campID); err == nil || errors.Is(err, ErrNotGranted) {
		t.Errorf("store error must surface as a real error: %v", err)
	}
}

// ---- janitor & listing ----

func TestExpireStale(t *testing.T) {
	r := newRig(Policy{TTL: time.Hour})
	ids := []uuid.UUID{uuid.New(), uuid.New()}
	for _, id := range ids {
		_, _, _ = r.g.Request(context.Background(), Request{EntityType: EntityCampaign, EntityID: id, RequestedBy: "alice"})
	}
	if n, _ := r.g.ExpireStale(context.Background()); n != 0 {
		t.Errorf("nothing expired yet, got %d", n)
	}
	r.clk.Advance(2 * time.Hour)
	n, err := r.g.ExpireStale(context.Background())
	if err != nil || n != 2 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	if n, _ := r.g.ExpireStale(context.Background()); n != 0 {
		t.Errorf("second run expired %d (must be idempotent)", n)
	}
	cnt := 0
	for _, a := range r.au.actions() {
		if a == "approval_expired" {
			cnt++
		}
	}
	if cnt != 2 || r.au.entries[len(r.au.entries)-1]["_actor"] != "system" {
		t.Errorf("audit = %v", r.au.actions())
	}
}

func TestExpireStaleToleratesRaceAndSurfacesErrors(t *testing.T) {
	r := newRig(Policy{TTL: time.Hour})
	a := r.request(t)
	r.clk.Advance(2 * time.Hour)
	r.st.byID[a.ID].Status = "rejected" // another instance decided in between listing and updating... emulate by listing first
	// listing now excludes it (not pending), so craft the race via updErr:
	r.st.byID[a.ID].Status = "pending"
	r.st.updErr = storage.ErrNotPending
	if n, err := r.g.ExpireStale(context.Background()); err != nil || n != 0 {
		t.Errorf("race: n=%d err=%v", n, err)
	}
	r.st.updErr = errors.New("db")
	if _, err := r.g.ExpireStale(context.Background()); err == nil {
		t.Error("update error swallowed")
	}
	r.st.updErr, r.st.expErr = nil, errors.New("db")
	if _, err := r.g.ExpireStale(context.Background()); err == nil {
		t.Error("list error swallowed")
	}
	r.st.expErr, r.au.err = nil, errors.New("audit")
	if n, err := r.g.ExpireStale(context.Background()); err == nil || n != 1 {
		t.Errorf("audit failure: n=%d err=%v", n, err)
	}
}

func TestListPending(t *testing.T) {
	r := newRig(Policy{TTL: time.Hour})
	r.request(t)
	l, err := r.g.ListPending(context.Background())
	if err != nil || len(l) != 1 {
		t.Fatalf("l=%v err=%v", l, err)
	}
	r.clk.Advance(2 * time.Hour)
	if l, _ := r.g.ListPending(context.Background()); len(l) != 0 {
		t.Error("expired approval listed as decidable")
	}
	r.st.listErr = errors.New("db")
	if _, err := r.g.ListPending(context.Background()); err == nil {
		t.Error("error swallowed")
	}
}

func mustNil(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
