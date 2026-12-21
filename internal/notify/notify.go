// Package notify tells the SOC channel (Slack, Teams or any webhook) about the
// events that need a human: a detection miss, an approval waiting, a rule to
// review, a gap closed. It hooks the audit log, so every component is covered
// without knowing about it, and it can never change what happened:
//
//   - delivery is asynchronous on a bounded queue; when the queue is full or the
//     webhook is down the message is dropped (and counted), never blocking a
//     campaign;
//   - only a fixed allow-list of audit actions and payload keys is ever sent, so
//     raw SIEM events, commands and secrets cannot leak into a chat channel;
//   - the webhook URL is a secret: it is never logged or put in an error.
package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/soow-sigma/cyclops/internal/auditlog"
)

// Format selects the webhook body.
const (
	FormatSlack   = "slack"   // {"text": ...}; also Mattermost and legacy Teams connectors
	FormatTeams   = "teams"   // same body as slack, kept separate so it can diverge
	FormatGeneric = "generic" // {"text", "event", "entity_type", "entity_id", "actor"}
)

// Options configures the Notifier.
type Options struct {
	URL      string        // https (http only for loopback)
	Format   string        // slack (default) | teams | generic
	Queue    int           // pending messages kept, default 64
	Timeout  time.Duration // per request, default 5s
	Client   *http.Client  // tests
	Throttle time.Duration // identical messages inside this window are sent once, default 1m
	Now      func() time.Time
}

// Notifier sends notifications from a background worker.
type Notifier struct {
	opt     Options
	q       chan message
	wg      sync.WaitGroup
	once    sync.Once
	dropped atomic.Int64
	mu      sync.Mutex
	recent  map[string]time.Time
}

type message struct{ text, event, entityType, entityID, actor string }

// New validates the options and starts the worker. Stop it with Close.
func New(opt Options) (*Notifier, error) {
	u, err := url.Parse(strings.TrimSpace(opt.URL))
	if err != nil || u.Host == "" || u.User != nil ||
		(u.Scheme != "https" && !(u.Scheme == "http" && isLoopback(u.Hostname()))) {
		return nil, errors.New("notify: webhook URL must be https (http only for loopback) with no credentials in it")
	}
	opt.URL = u.String()
	switch opt.Format {
	case "":
		opt.Format = FormatSlack
	case FormatSlack, FormatTeams, FormatGeneric:
	default:
		return nil, fmt.Errorf("notify: unknown format %q (want slack, teams or generic)", opt.Format)
	}
	if opt.Queue <= 0 {
		opt.Queue = 64
	}
	if opt.Timeout <= 0 {
		opt.Timeout = 5 * time.Second
	}
	if opt.Throttle <= 0 {
		opt.Throttle = time.Minute
	}
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.Client == nil {
		opt.Client = &http.Client{Timeout: opt.Timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	n := &Notifier{opt: opt, q: make(chan message, opt.Queue), recent: map[string]time.Time{}}
	n.wg.Add(1)
	go n.worker()
	return n, nil
}

func isLoopback(h string) bool { return h == "localhost" || h == "127.0.0.1" || h == "::1" }

// Dropped is the number of messages discarded (queue full or webhook failing).
func (n *Notifier) Dropped() int64 { return n.dropped.Load() }

// Close stops accepting messages and waits (up to ctx) for the queue to drain.
func (n *Notifier) Close(ctx context.Context) {
	n.once.Do(func() { close(n.q) })
	done := make(chan struct{})
	go func() { n.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
	}
}

// Notify queues the notification an audit entry deserves, if any. It never blocks.
func (n *Notifier) Notify(entityType, entityID, action, actor string, payload map[string]any) {
	text, ok := Describe(entityType, entityID, action, payload)
	if !ok {
		return
	}
	n.mu.Lock()
	now := n.opt.Now()
	if t, seen := n.recent[text]; seen && now.Sub(t) < n.opt.Throttle {
		n.mu.Unlock()
		return
	}
	n.recent[text] = now
	if len(n.recent) > 512 { // bounded memory
		for k, t := range n.recent {
			if now.Sub(t) >= n.opt.Throttle {
				delete(n.recent, k)
			}
		}
	}
	n.mu.Unlock()
	defer func() { _ = recover() }() // a send on a closed queue after Close must not crash the caller
	select {
	case n.q <- message{text, action, entityType, entityID, actor}:
	default:
		n.dropped.Add(1)
	}
}

func (n *Notifier) worker() {
	defer n.wg.Done()
	for m := range n.q {
		if err := n.send(m); err != nil {
			n.dropped.Add(1)
			slog.Warn("notify: delivery failed", "event", m.event, "err", err)
		}
	}
}

func (n *Notifier) send(m message) error {
	body := map[string]any{"text": m.text}
	if n.opt.Format == FormatGeneric {
		body = map[string]any{"text": m.text, "event": m.event, "entity_type": m.entityType, "entity_id": m.entityID, "actor": m.actor}
	}
	b, _ := json.Marshal(body)
	ctx, cancel := context.WithTimeout(context.Background(), n.opt.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, n.opt.URL, bytes.NewReader(b))
	if err != nil {
		return errors.New("bad request")
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := n.opt.Client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) && ue.Err != nil { // never include the URL: it is a secret
			return fmt.Errorf("request failed: %w", ue.Err)
		}
		return errors.New("request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("webhook answered HTTP %d", resp.StatusCode)
	}
	return nil
}

// Auditor decorates an audit logger so every entry is also offered to the Notifier.
type Auditor struct {
	*auditlog.Logger
	N *Notifier
}

// Log writes the audit entry first; the notification is only sent for entries that were recorded.
func (a Auditor) Log(ctx context.Context, entityType, entityID, action, actor string, payload map[string]any) (*auditlog.Entry, error) {
	e, err := a.Logger.Log(ctx, entityType, entityID, action, actor, payload)
	if err == nil && a.N != nil {
		a.N.Notify(entityType, entityID, action, actor, payload)
	}
	return e, err
}

// ---- what is worth a message ----

func short(id string) string {
	if len(id) > 8 {
		return id[:8]
	}
	return id
}

// clean makes a payload value safe for a chat message: single line, no control
// characters, no markup that would turn into a link or mention, bounded length.
func clean(v any, max int) string {
	s := fmt.Sprint(v)
	if l, ok := v.([]string); ok {
		s = strings.Join(l, ",")
	}
	if l, ok := v.([]any); ok {
		parts := make([]string, len(l))
		for i, x := range l {
			parts[i] = fmt.Sprint(x)
		}
		s = strings.Join(parts, ",")
	}
	s = strings.Map(func(r rune) rune {
		switch {
		case unicode.IsControl(r):
			return ' '
		case r == '<' || r == '>' || r == '@' || r == '`' || r == '*' || r == '|':
			return '·' // blocks <url|text>, <!channel>, @mentions and formatting
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > max {
		s = s[:max] + "…"
	}
	return s
}

type rule struct {
	title string
	keys  []string // payload keys that may be shown, in order
	when  func(p map[string]any) bool
}

var verdictMiss = func(p map[string]any) bool { v := fmt.Sprint(p["verdict"]); return v == "miss" || v == "partial" }

var rules = map[string]rule{
	"verdict_recorded":    {"Detection verdict", []string{"verdict", "technique_id", "inject_id", "target_host", "reason"}, verdictMiss},
	"gaps_recorded":       {"Detection gap found", []string{"gap_types", "technique_id"}, nil},
	"approval_requested":  {"Approval needed", []string{"inject_id", "target_host", "blast_radius", "expires_at"}, nil},
	"sigma_generated":     {"Sigma rule drafted, needs review", []string{"technique_id", "gap_type"}, func(p map[string]any) bool { return p["reused"] != true }},
	"sigma_promoted":      {"Sigma rule promoted", []string{"pr_url"}, nil},
	"retest_fixed":        {"Gap closed by retest", []string{"note"}, nil},
	"retest_still_gap":    {"Retest: gap still open", []string{"note"}, func(p map[string]any) bool { return fmt.Sprint(p["status"]) == "still_gap" }},
	"retest_error":        {"Retest failed", []string{"note"}, nil},
	"submit_refused":      {"Execution refused by the SOC governor", []string{"inject_id", "reason"}, nil},
	"mission_error":       {"Mission ended with an error", []string{"reason"}, nil},
	"mission_exhausted":   {"Mission stopped on its budget", []string{"reason"}, nil},
	"expectations_failed": {"Could not answer OpenAEV expectations", []string{"error"}, nil},
	"coverage_failed":     {"Coverage frontier update failed", []string{"error"}, nil},
	"analysis_failed":     {"Gap analysis failed", []string{"error"}, nil},
	"sigma_failed":        {"Sigma generation failed", []string{"error"}, nil},
}

// Describe returns the message for an audit entry, or ok=false when the entry
// is not worth interrupting anyone for.
func Describe(entityType, entityID, action string, payload map[string]any) (string, bool) {
	r, ok := rules[action]
	if !ok || (r.when != nil && !r.when(payload)) {
		return "", false
	}
	var b strings.Builder
	fmt.Fprintf(&b, "CyclOps: %s", r.title)
	if entityID != "" && entityType != "governor" {
		fmt.Fprintf(&b, " [%s %s]", clean(entityType, 20), clean(short(entityID), 12))
	}
	var parts []string
	for _, k := range r.keys {
		if v, ok := payload[k]; ok && fmt.Sprint(v) != "" {
			parts = append(parts, k+"="+clean(v, 160))
		}
	}
	if len(parts) > 0 {
		b.WriteString(": " + strings.Join(parts, " · "))
	}
	return b.String(), true
}
