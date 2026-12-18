package openaev

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/soow-sigma/cyclops/internal/config"
)

var testScope = config.ScopeConfig{
	CanaryHosts: []string{"canary-01", "Canary-02"},
	CanaryUsers: []string{"synthetic-01"},
}

type fake struct {
	mu                              sync.Mutex
	reqs                            []string
	bodies                          map[string]string
	endpoints                       []map[string]any
	statuses                        []any // successive inject_status.status_name; nil => no status object
	createCode, launchCode, getCode int
}

func (f *fake) with(fn func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn()
}

func (f *fake) calls(prefix string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, r := range f.reqs {
		if r == prefix {
			n++
		}
	}
	return n
}

func newFake(t *testing.T, retries int) (*fake, *Client) {
	t.Helper()
	f := &fake{bodies: map[string]string{}, endpoints: []map[string]any{
		{"asset_id": "A1", "asset_name": "canary-01", "endpoint_hostname": "canary-01"},
		{"asset_id": "A2", "asset_name": "Other", "endpoint_hostname": "other"},
		{"asset_id": "A3", "asset_name": "dc01", "endpoint_hostname": "dc01"},
	}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		key := r.Method + " " + r.URL.Path
		f.reqs = append(f.reqs, key)
		b, _ := io.ReadAll(r.Body)
		f.bodies[key] = string(b)
		if r.Header.Get("Authorization") != "Bearer secret-key" {
			w.WriteHeader(401)
			return
		}
		reply := func(code int, v any) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(code)
			_ = json.NewEncoder(w).Encode(v)
		}
		switch {
		case key == "GET "+pathContracts:
			reply(200, []map[string]any{{"injector_contract_id": "c1"}})
		case key == "GET "+pathEndpoints:
			reply(200, f.endpoints)
		case key == "POST "+pathAtomic:
			if f.createCode != 0 {
				reply(f.createCode, map[string]any{"message": "nope"})
				return
			}
			reply(200, map[string]any{"inject_id": "AT1"})
		case key == "POST /api/atomic-testings/AT1/launch":
			if f.launchCode != 0 {
				reply(f.launchCode, map[string]any{})
				return
			}
			reply(200, map[string]any{"inject_id": "AT1"})
		case key == "GET /api/atomic-testings/AT1":
			if f.getCode != 0 {
				reply(f.getCode, map[string]any{})
				return
			}
			var st any
			if len(f.statuses) > 0 {
				st, f.statuses = f.statuses[0], f.statuses[1:]
			} else if f.statuses != nil {
				st = "EXECUTED"
			}
			doc := map[string]any{"inject_id": "AT1"}
			if st != nil {
				doc["inject_status"] = map[string]any{"status_name": st,
					"tracking_sent_date": "2026-12-18T12:00:00Z", "tracking_end_date": "2026-12-18T12:00:05Z"}
			}
			reply(200, doc)
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(srv.Close)
	c := New(config.OpenAEVConfig{BaseURL: srv.URL, APIKey: "secret-key", TimeoutSeconds: 5, MaxRetries: retries},
		testScope, WithRetryWait(time.Millisecond),
		WithContractResolver(func(id string) (string, bool) { return "contract-" + id, id == "psh" }))
	return f, c
}

func str(s string) *string { return &s }

func TestListInjectsUsesBearer(t *testing.T) {
	_, c := newFake(t, 0)
	got, err := c.ListInjects(context.Background())
	if err != nil || len(got) != 1 {
		t.Fatalf("%v %v", got, err)
	}
	bad := New(config.OpenAEVConfig{BaseURL: "http://x"}, testScope)
	_ = bad
}

func TestFireCreatesThenLaunchesOnceAgainstResolvedAsset(t *testing.T) {
	f, c := newFake(t, 3)
	res, err := c.FireInject(context.Background(), "psh", "CANARY-01", nil, "camp1", false)
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != StatusQueued || res.DryRun || res.Raw["atomic_testing_id"] != "AT1" {
		t.Errorf("res = %+v", res)
	}
	var in map[string]any
	_ = json.Unmarshal([]byte(f.bodies["POST "+pathAtomic]), &in)
	if in["inject_injector_contract"] != "contract-psh" {
		t.Errorf("contract = %v", in["inject_injector_contract"])
	}
	assets, _ := in["inject_assets"].([]any)
	if len(assets) != 1 || assets[0] != "A1" {
		t.Errorf("assets = %v (must be exactly the canary asset)", assets)
	}
	if f.calls("POST "+pathAtomic) != 1 || f.calls("POST /api/atomic-testings/AT1/launch") != 1 {
		t.Errorf("reqs = %v", f.reqs)
	}
	// Firing the same campaign twice is refused locally.
	if _, err := c.FireInject(context.Background(), "psh", "canary-01", nil, "camp1", false); err == nil {
		t.Error("double fire accepted")
	}
	if f.calls("POST "+pathAtomic) != 1 {
		t.Error("second create sent")
	}
}

func TestScopeIsEnforcedBeforeAnyRequest(t *testing.T) {
	f, c := newFake(t, 0)
	for _, tc := range []struct {
		host string
		user *string
	}{{"dc01", nil}, {"", nil}, {"canary-01", str("admin")}, {"canary-01 ", str("")}} {
		_, err := c.FireInject(context.Background(), "psh", tc.host, tc.user, "c", false)
		if tc.host == "canary-01 " && tc.user != nil && *tc.user == "" {
			if !errors.Is(err, ErrOutOfScope) {
				t.Errorf("empty user accepted: %v", err)
			}
			continue
		}
		if !errors.Is(err, ErrOutOfScope) {
			t.Errorf("%+v: err = %v", tc, err)
		}
	}
	if len(f.reqs) != 0 {
		t.Errorf("requests sent for out-of-scope target: %v", f.reqs)
	}
}

func TestDryRunSendsNothing(t *testing.T) {
	f, c := newFake(t, 0)
	res, err := c.FireInject(context.Background(), "unmapped", "canary-01", nil, "c", true)
	if err != nil || !res.DryRun || res.Status != StatusCompleted {
		t.Fatalf("%+v %v", res, err)
	}
	if len(f.reqs) != 0 {
		t.Errorf("dry run sent %v", f.reqs)
	}
}

func TestMissingContractAbortsBeforeNetwork(t *testing.T) {
	f, c := newFake(t, 0)
	if _, err := c.FireInject(context.Background(), "unmapped", "canary-01", nil, "c", false); !errors.Is(err, ErrNoContract) {
		t.Errorf("err = %v", err)
	}
	noResolver := New(config.OpenAEVConfig{BaseURL: "http://127.0.0.1:1"}, testScope)
	if _, err := noResolver.FireInject(context.Background(), "psh", "canary-01", nil, "c", false); !errors.Is(err, ErrNoContract) {
		t.Errorf("err = %v", err)
	}
	if len(f.reqs) != 0 {
		t.Errorf("reqs = %v", f.reqs)
	}
}

func TestAmbiguousOrMissingAssetAborts(t *testing.T) {
	f, c := newFake(t, 0)
	f.with(func() {
		f.endpoints = append(f.endpoints, map[string]any{"asset_id": "A9", "asset_name": "x", "endpoint_hostname": "canary-01"})
	})
	if _, err := c.FireInject(context.Background(), "psh", "canary-01", nil, "c", false); !errors.Is(err, ErrAssetNotFound) {
		t.Errorf("ambiguous: %v", err)
	}
	f.with(func() { f.endpoints = nil })
	if _, err := c.FireInject(context.Background(), "psh", "canary-02", nil, "c2", false); !errors.Is(err, ErrAssetNotFound) {
		t.Errorf("missing: %v", err)
	}
	if f.calls("POST /api/atomic-testings") != 0 {
		t.Error("write sent without a unique asset")
	}
}

func TestWritesAreNeverRetried(t *testing.T) {
	f, c := newFake(t, 3)
	f.with(func() { f.createCode = 500 })
	if _, err := c.FireInject(context.Background(), "psh", "canary-01", nil, "c", false); err == nil {
		t.Fatal("create 500 accepted")
	}
	if f.calls("POST "+pathAtomic) != 1 || f.calls("POST /api/atomic-testings/AT1/launch") != 0 {
		t.Errorf("reqs = %v", f.reqs)
	}
	f2, c2 := newFake(t, 3)
	f2.with(func() { f2.launchCode = 502 })
	_, err := c2.FireInject(context.Background(), "psh", "canary-01", nil, "c", false)
	if err == nil || !strings.Contains(err.Error(), "AT1") {
		t.Errorf("err = %v", err)
	}
	if f2.calls("POST /api/atomic-testings/AT1/launch") != 1 {
		t.Errorf("launch retried: %v", f2.reqs)
	}
	if strings.Contains(err.Error(), "secret-key") {
		t.Error("token leaked")
	}
}

func TestStatusMappingAndWait(t *testing.T) {
	f, c := newFake(t, 0)
	if _, err := c.GetCampaignStatus(context.Background(), "unknown"); !errors.Is(err, ErrNotFound) {
		t.Errorf("err = %v", err)
	}
	if _, err := c.FireInject(context.Background(), "psh", "canary-01", nil, "c", false); err != nil {
		t.Fatal(err)
	}
	f.with(func() { f.statuses = []any{nil, "QUEUING", "EXECUTING", "EXECUTED"} })
	res, err := c.WaitForCompletion(context.Background(), "c", 5*time.Second, time.Millisecond)
	if err != nil || res.Status != StatusCompleted || res.StartedAt == nil || res.CompletedAt == nil {
		t.Fatalf("%+v %v", res, err)
	}
	f.with(func() { f.statuses = []any{"ERROR"} })
	res, err = c.WaitForCompletion(context.Background(), "c", 5*time.Second, time.Millisecond)
	if err != nil || res.Status != StatusFailed {
		t.Errorf("%+v %v", res, err)
	}
	f.with(func() { f.statuses = []any{"PARTIAL"} })
	if res, _ = c.WaitForCompletion(context.Background(), "c", time.Second, time.Millisecond); res.Status != StatusFailed {
		t.Errorf("partial must not read as success: %+v", res)
	}
	f.with(func() { f.statuses = []any{"SOMETHING_NEW"} })
	if _, err = c.WaitForCompletion(context.Background(), "c", time.Second, time.Millisecond); err == nil {
		t.Error("unknown status accepted")
	}
}

func TestWaitTimeoutAndCancel(t *testing.T) {
	f, c := newFake(t, 0)
	if _, err := c.FireInject(context.Background(), "psh", "canary-01", nil, "c", false); err != nil {
		t.Fatal(err)
	}
	many := make([]any, 5000)
	for i := range many {
		many[i] = "EXECUTING"
	}
	f.with(func() { f.statuses = many })
	if _, err := c.WaitForCompletion(context.Background(), "c", 30*time.Millisecond, time.Millisecond); !errors.Is(err, ErrTimeout) {
		t.Errorf("err = %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.WaitForCompletion(ctx, "c", time.Second, time.Millisecond); !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v", err)
	}
	f.with(func() { f.getCode = 500 })
	if _, err := c.WaitForCompletion(context.Background(), "c", time.Second, time.Millisecond); err == nil {
		t.Error("server error ignored")
	}
}

func TestReadsRetryOn5xx(t *testing.T) {
	f, c := newFake(t, 2)
	f.with(func() { f.getCode = 503 })
	_, _ = c.FireInject(context.Background(), "psh", "canary-01", nil, "c", false)
	_, _ = c.GetCampaignStatus(context.Background(), "c")
	if n := f.calls("GET /api/atomic-testings/AT1"); n != 3 {
		t.Errorf("attempts = %d", n)
	}
}

func TestAuthAndInvalidBaseURL(t *testing.T) {
	f, _ := newFake(t, 0)
	_ = f
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(401) }))
	defer srv.Close()
	c := New(config.OpenAEVConfig{BaseURL: srv.URL, APIKey: "k"}, testScope)
	if _, err := c.ListInjects(context.Background()); err == nil || strings.Contains(err.Error(), "Bearer") {
		t.Errorf("err = %v", err)
	}
	bad := New(config.OpenAEVConfig{BaseURL: "ftp://x"}, testScope)
	if _, err := bad.ListInjects(context.Background()); err == nil {
		t.Error("bad url accepted")
	}
	if _, err := bad.FireInject(context.Background(), "a", "canary-01", nil, "c", false); err == nil {
		t.Error("bad url accepted")
	}
	if _, err := bad.GetCampaignStatus(context.Background(), "c"); err == nil {
		t.Error("bad url accepted")
	}
	if _, err := c.FireInject(context.Background(), "", "canary-01", nil, "c", false); err == nil {
		t.Error("empty id accepted")
	}
}

func TestRedirectsNotFollowed(t *testing.T) {
	hit := false
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit = true }))
	defer evil.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, evil.URL, 302) }))
	defer srv.Close()
	c := New(config.OpenAEVConfig{BaseURL: srv.URL, APIKey: "k"}, testScope)
	if _, err := c.ListInjects(context.Background()); err == nil || hit {
		t.Errorf("err=%v hit=%v", err, hit)
	}
}

func TestContractsListAndExists(t *testing.T) {
	var gets int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer k" {
			w.WriteHeader(401)
			return
		}
		switch {
		case r.URL.Path == pathContracts:
			_ = json.NewEncoder(w).Encode([]map[string]any{{"injector_contract_id": "c1"}, {"injector_contract_id": "c2"}, {"injector_contract_id": ""}})
		case r.URL.Path == "/api/injector_contracts/c1":
			atomic.AddInt32(&gets, 1)
			_ = json.NewEncoder(w).Encode(map[string]any{"injector_contract_labels": map[string]string{"en": "Enumerate"}, "injector_contract_platforms": []string{"Linux"},
				"injector_contract_injector_type": "openaev_implant", "injector_contract_payload": map[string]any{"x": 1}})
		case r.URL.Path == "/api/injector_contracts/c2":
			_ = json.NewEncoder(w).Encode(map[string]any{"injector_contract_labels": map[string]string{"fr": "Mail"}, "injector_contract_injector_type": "openaev_email", "injector_contract_payload": nil})
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	c := New(config.OpenAEVConfig{BaseURL: srv.URL, APIKey: "k"}, testScope)
	got, err := c.ListContracts(context.Background())
	if err != nil || len(got) != 2 || got[0].Label != "Enumerate" || !got[0].Executable || got[1].Executable || got[1].Label != "Mail" {
		t.Fatalf("%+v %v", got, err)
	}
	if _, err := c.ListContracts(context.Background()); err != nil || atomic.LoadInt32(&gets) != 1 {
		t.Errorf("cache not used: gets=%d err=%v", gets, err)
	}
	if ok, err := c.ContractExists(context.Background(), "c1"); !ok || err != nil {
		t.Errorf("exists = %v %v", ok, err)
	}
	if ok, err := c.ContractExists(context.Background(), "zzz"); ok || err != nil {
		t.Errorf("missing = %v %v", ok, err)
	}
	bad := New(config.OpenAEVConfig{BaseURL: srv.URL, APIKey: "wrong"}, testScope)
	if _, err := bad.ListContracts(context.Background()); err == nil {
		t.Error("auth failure ignored")
	}
	if _, err := bad.ContractExists(context.Background(), "c1"); err == nil {
		t.Error("auth failure ignored")
	}
	inv := New(config.OpenAEVConfig{BaseURL: "ftp://x"}, testScope)
	if _, err := inv.ContractExists(context.Background(), "c1"); err == nil {
		t.Error("bad url accepted")
	}
}

func TestHostPlatform(t *testing.T) {
	f, c := newFake(t, 0)
	f.with(func() {
		f.endpoints = []map[string]any{
			{"asset_id": "A1", "asset_name": "canary-01", "endpoint_hostname": "canary-01", "endpoint_platform": "Linux"},
			{"asset_id": "A2", "asset_name": "Canary-02", "endpoint_hostname": "x", "endpoint_platform": "Windows"},
			{"asset_id": "A3", "asset_name": "Canary-02", "endpoint_hostname": "y", "endpoint_platform": "Linux"},
		}
	})
	if p, err := c.HostPlatform(context.Background(), "canary-01"); err != nil || p != "linux" {
		t.Errorf("p=%q err=%v", p, err)
	}
	if p, err := c.HostPlatform(context.Background(), "canary-02"); err != nil || p != "" {
		t.Errorf("ambiguous host must be unknown: p=%q err=%v", p, err)
	}
	if _, err := c.HostPlatform(context.Background(), "dc01"); !errors.Is(err, ErrOutOfScope) {
		t.Errorf("out of scope = %v", err)
	}
	bad := New(config.OpenAEVConfig{BaseURL: "ftp://x"}, testScope)
	if _, err := bad.HostPlatform(context.Background(), "canary-01"); err == nil {
		t.Error("bad url accepted")
	}
}
