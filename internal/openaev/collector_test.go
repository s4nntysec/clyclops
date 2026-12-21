package openaev

import (
	"context"
	"encoding/json"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/soow-sigma/cyclops/internal/config"
)

const cid = "6027c0a6-b6aa-5b8c-8d3d-acbb26a13b95"
const tid = "11111111-2222-3333-4444-555555555555"

type seen struct{ method, path, auth, ctype, body string }

func collectorServer(t *testing.T, status int, reply string) (*Client, *[]seen) {
	t.Helper()
	var mu sync.Mutex
	var got []seen
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		got = append(got, seen{r.Method, r.URL.Path, r.Header.Get("Authorization"), r.Header.Get("Content-Type"), string(b)})
		mu.Unlock()
		w.WriteHeader(status)
		_, _ = w.Write([]byte(reply))
	}))
	t.Cleanup(srv.Close)
	return New(config.OpenAEVConfig{BaseURL: srv.URL, APIKey: "tok", MaxRetries: 0}, config.ScopeConfig{}), &got
}

func TestRegisterCollectorSendsMultipartJSONInput(t *testing.T) {
	c, got := collectorServer(t, 200, `{}`)
	s := CollectorSpec{ID: cid, Name: "CyclOps", Type: "cyclops-fortisiem", Answers: []string{"LOGGING"}}
	if err := c.RegisterCollector(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	r := (*got)[0]
	if r.method != "POST" || r.path != "/api/collectors" || r.auth != "Bearer tok" {
		t.Fatalf("%+v", r)
	}
	mt, params, _ := mime.ParseMediaType(r.ctype)
	if mt != "multipart/form-data" {
		t.Fatalf("content type %q", r.ctype)
	}
	p, err := multipart.NewReader(strings.NewReader(r.body), params["boundary"]).NextPart()
	if err != nil || p.FormName() != "input" || !strings.HasPrefix(p.Header.Get("Content-Type"), "application/json") {
		t.Fatalf("part: %v %v", p, err)
	}
	var in map[string]any
	b, _ := io.ReadAll(p)
	_ = json.Unmarshal(b, &in)
	if in["collector_id"] != cid || in["collector_security_platform"] != "SIEM" || in["collector_name"] != "CyclOps" ||
		in["collector_supported_expectation_types"].([]any)[0] != "LOGGING" {
		t.Errorf("input = %v", in)
	}
}

func TestTenantPrefixAndValidation(t *testing.T) {
	c, got := collectorServer(t, 200, `[]`)
	s := CollectorSpec{ID: cid, Name: "n", Type: "t", Answers: []string{"LOGGING"}, TenantID: tid}
	if _, err := c.PendingExpectations(context.Background(), s, "x"); err != nil {
		t.Fatal(err)
	}
	if (*got)[0].path != "/api/tenants/"+tid+"/injects/expectations/"+cid {
		t.Errorf("path = %s", (*got)[0].path)
	}
	before := len(*got)
	for name, bad := range map[string]CollectorSpec{
		"id": {ID: "x", Name: "n", Type: "t", Answers: []string{"LOGGING"}}, "name": {ID: cid, Type: "t", Answers: []string{"LOGGING"}},
		"tenant": {ID: cid, Name: "n", Type: "t", Answers: []string{"LOGGING"}, TenantID: "../admin"}, "answers": {ID: cid, Name: "n", Type: "t"},
		"type": {ID: cid, Name: "n", Type: "t", Answers: []string{"PREVENTION"}},
	} {
		if err := c.RegisterCollector(context.Background(), bad); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if len(*got) != before {
		t.Error("an invalid spec reached the network")
	}
}

func TestPendingExpectationsFiltersByInjectAndType(t *testing.T) {
	c, got := collectorServer(t, 200, `[
	 {"inject_expectation_id":"e1","inject_expectation_type":"LOGGING","inject_expectation_inject":"A"},
	 {"inject_expectation_id":"e2","inject_expectation_type":"DETECTION","inject_expectation_inject":"A"},
	 {"inject_expectation_id":"e3","inject_expectation_type":"logging","inject_expectation_inject":"A"},
	 {"inject_expectation_id":"e4","inject_expectation_type":"LOGGING","inject_expectation_inject":"B"},
	 {"inject_expectation_id":"","inject_expectation_type":"LOGGING","inject_expectation_inject":"A"}]`)
	s := CollectorSpec{ID: cid, Name: "n", Type: "t", Answers: []string{"LOGGING"}}
	out, err := c.PendingExpectations(context.Background(), s, "A")
	if err != nil || len(out) != 2 || out[0].ID != "e1" || out[1].ID != "e3" {
		t.Fatalf("%+v %v", out, err)
	}
	if (*got)[0].method != "GET" || (*got)[0].path != "/api/injects/expectations/"+cid {
		t.Errorf("%+v", (*got)[0])
	}
	s.Answers = []string{"LOGGING", "DETECTION"}
	if out, _ := c.PendingExpectations(context.Background(), s, "A"); len(out) != 3 {
		t.Errorf("detection opt-in: %d", len(out))
	}
}

func TestAnswerExpectationBodyAndNoRetry(t *testing.T) {
	c, got := collectorServer(t, 500, `boom`)
	s := CollectorSpec{ID: cid, Name: "n", Type: "t", Answers: []string{"LOGGING"}}
	err := c.AnswerExpectation(context.Background(), s, "exp/1", true, map[string]string{"k": "v"})
	if err == nil || !strings.Contains(err.Error(), "500") {
		t.Fatalf("err = %v", err)
	}
	if len(*got) != 1 {
		t.Fatalf("write was retried: %d calls", len(*got))
	}
	r := (*got)[0]
	if r.method != "PUT" || r.path != "/api/injects/expectations/exp%2F1" && r.path != "/api/injects/expectations/exp/1" {
		t.Errorf("path = %s", r.path)
	}
	var b map[string]any
	_ = json.Unmarshal([]byte(r.body), &b)
	if b["collector_id"] != cid || b["is_success"] != true || b["metadata"].(map[string]any)["k"] != "v" {
		t.Errorf("body = %s", r.body)
	}
	if strings.Contains(err.Error(), "tok") {
		t.Error("token leaked into the error")
	}
	if err := c.AnswerExpectation(context.Background(), s, " ", true, nil); err == nil {
		t.Error("blank expectation id accepted")
	}
}
