// Package siem is the read-only client for the FortiSIEM REST API, used to
// check whether the detections expected after a simulation actually fired.
//
// Safety properties:
//
//   - Read-only: no method mutates SIEM state.
//   - Structured queries: host and event IDs are sent as JSON fields, never
//     concatenated into a query language, and are additionally validated against
//     strict allow-list patterns so a hostile value cannot reach the server.
//   - Bounded: the time window and result count are capped, requests are
//     rate-limited, and the result is cut client-side even if the server
//     returns more than asked.
//   - Reads retry on 5xx/429/network errors; redirects are never followed so
//     credentials cannot leak to another host.
//
// TODO(clarify): the real FortiSIEM API (/phoenix/rest/query/eventQuery) is an
// asynchronous XML flow (submit query, poll progress, fetch events). The
// endpoints and the JSON shapes below are an ASSUMED simplified contract, kept
// in constants and in toEvent so swapping in the real flow stays local to this
// file. Basic auth is assumed (FortiSIEM may require "org/user").
package siem

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/go-resty/resty/v2"
	"github.com/soow-sigma/cyclops/internal/config"
	"golang.org/x/time/rate"
)

// Assumed endpoints. TODO(clarify): confirm with the FortiSIEM API.
const (
	pathQuery  = "/api/v1/events/query" // POST
	pathHealth = "/api/v1/health"       // GET
	pathRules  = "/api/v1/rules"        // GET

	defaultTimeout   = 30 * time.Second
	maxWindow        = 24 * time.Hour
	absoluteMaxLimit = 10000
	maxIDs           = 50
	maxErrBody       = 200
)

var (
	hostRe    = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._-]{0,251}[A-Za-z0-9])?$`)
	eventIDRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
)

// Client queries FortiSIEM. Create it with New.
type Client struct {
	http    *resty.Client
	limiter *rate.Limiter // nil when rate limiting is disabled
	baseErr error
}

// Option customizes a Client.
type Option func(*options)

type options struct {
	retries   int
	retryWait time.Duration
}

// WithRetries sets how many times a failed read is retried (default 2).
func WithRetries(n int) Option { return func(o *options) { o.retries = n } }

// WithRetryWait sets the base retry backoff (default 500ms).
func WithRetryWait(d time.Duration) Option { return func(o *options) { o.retryWait = d } }

// New builds a Client. An invalid BaseURL is reported by the first call.
func New(cfg config.SIEMConfig, opts ...Option) *Client {
	o := options{retries: 2, retryWait: 500 * time.Millisecond}
	for _, fn := range opts {
		fn(&o)
	}
	timeout := time.Duration(cfg.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	c := &Client{}
	base := strings.TrimRight(cfg.BaseURL, "/")
	if u, err := url.Parse(base); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		c.baseErr = fmt.Errorf("siem: invalid base URL (need http(s)://host)")
	}
	if cfg.RateLimitRPS > 0 {
		c.limiter = rate.NewLimiter(rate.Limit(cfg.RateLimitRPS), 1)
	}
	c.http = resty.New().
		SetBaseURL(base).
		SetTimeout(timeout).
		SetHeader("Accept", "application/json").
		SetBasicAuth(cfg.Username, cfg.Password).
		SetRedirectPolicy(resty.NoRedirectPolicy()).
		SetRetryCount(o.retries).
		SetRetryWaitTime(o.retryWait).
		SetRetryMaxWaitTime(10 * o.retryWait).
		AddRetryCondition(func(r *resty.Response, err error) bool {
			if err != nil {
				return true
			}
			return r != nil && (r.StatusCode() >= 500 || r.StatusCode() == http.StatusTooManyRequests)
		})
	return c
}

// queryBody is the structured request. Values travel as JSON fields only.
type queryBody struct {
	Host     string   `json:"host"`
	EventIDs []string `json:"event_ids"`
	From     string   `json:"from"`
	To       string   `json:"to"`
	Limit    int      `json:"limit"`
}

// QueryEvents returns events on host whose event ID is in eventIDs within
// [from, to]. Parameters are validated first (ErrInvalidQuery, nothing sent):
// the host and IDs must match strict patterns, the window must be positive and
// at most 24h, and maxResults must be 1..10000.
func (c *Client) QueryEvents(ctx context.Context, host string, eventIDs []string,
	from, to time.Time, maxResults int) (*QueryResult, error) {
	const op = "siem.QueryEvents"
	if c.baseErr != nil {
		return nil, c.baseErr
	}
	body, err := buildQuery(host, eventIDs, from, to, maxResults)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", op, err)
	}
	rendered, _ := json.Marshal(body) // deterministic: struct field order

	if c.limiter != nil {
		if err := c.limiter.Wait(ctx); err != nil {
			return nil, fmt.Errorf("%s: rate limiter: %w", op, err)
		}
	}
	start := time.Now()
	resp, err := c.http.R().SetContext(ctx).SetBody(body).Post(pathQuery)
	if err := checkResp(op, resp, err); err != nil {
		return nil, err
	}
	var doc struct {
		Total  *int             `json:"total"`
		Events []map[string]any `json:"events"`
	}
	if err := json.Unmarshal(resp.Body(), &doc); err != nil {
		return nil, fmt.Errorf("%s: decode: %w", op, err)
	}

	res := &QueryResult{Query: string(rendered), Events: make([]Event, 0, len(doc.Events)),
		QueryDurationMs: int(time.Since(start) / time.Millisecond)}
	for i, raw := range doc.Events {
		ev, err := toEvent(raw)
		if err != nil {
			return nil, fmt.Errorf("%s: event %d: %w", op, i, err)
		}
		res.Events = append(res.Events, *ev)
	}
	res.TotalFound = len(res.Events)
	if doc.Total != nil && *doc.Total > res.TotalFound {
		res.TotalFound = *doc.Total
	}
	// Enforce the cap even if the server ignored the limit.
	if len(res.Events) > maxResults {
		res.Events = res.Events[:maxResults]
	}
	res.Truncated = res.TotalFound > len(res.Events)
	return res, nil
}

func buildQuery(host string, eventIDs []string, from, to time.Time, maxResults int) (*queryBody, error) {
	bad := func(f string, a ...any) error { return fmt.Errorf("%w: %s", ErrInvalidQuery, fmt.Sprintf(f, a...)) }
	if !hostRe.MatchString(host) {
		return nil, bad("host %q is not a valid hostname", host)
	}
	if len(eventIDs) == 0 || len(eventIDs) > maxIDs {
		return nil, bad("need 1..%d event ids, got %d", maxIDs, len(eventIDs))
	}
	for _, id := range eventIDs {
		if !eventIDRe.MatchString(id) {
			return nil, bad("event id %q is invalid", id)
		}
	}
	if from.IsZero() || to.IsZero() || !to.After(from) {
		return nil, bad("time window must be non-empty with to after from")
	}
	if to.Sub(from) > maxWindow {
		return nil, bad("time window exceeds %s", maxWindow)
	}
	if maxResults < 1 || maxResults > absoluteMaxLimit {
		return nil, bad("maxResults must be 1..%d", absoluteMaxLimit)
	}
	ids := append([]string(nil), eventIDs...)
	return &queryBody{Host: host, EventIDs: ids,
		From: from.UTC().Format(time.RFC3339), To: to.UTC().Format(time.RFC3339), Limit: maxResults}, nil
}

// CheckConnectivity verifies the SIEM is reachable and the credentials work.
func (c *Client) CheckConnectivity(ctx context.Context) error {
	const op = "siem.CheckConnectivity"
	if c.baseErr != nil {
		return c.baseErr
	}
	resp, err := c.http.R().SetContext(ctx).Get(pathHealth)
	return checkResp(op, resp, err)
}

// GetRuleInventory returns the SIEM's detection rules, used to tell a missing
// rule (rule_gap) from a rule that exists but did not fire (rule_silent).
//
// TODO(clarify): whether FortiSIEM exposes rules, and suppressed alerts (needed
// to detect tuning_gap), over this API.
func (c *Client) GetRuleInventory(ctx context.Context) ([]map[string]any, error) {
	const op = "siem.GetRuleInventory"
	if c.baseErr != nil {
		return nil, c.baseErr
	}
	resp, err := c.http.R().SetContext(ctx).Get(pathRules)
	if err := checkResp(op, resp, err); err != nil {
		return nil, err
	}
	var out []map[string]any
	if err := json.Unmarshal(resp.Body(), &out); err != nil {
		return nil, fmt.Errorf("%s: decode: %w", op, err)
	}
	return out, nil
}

// toEvent normalizes one raw event. A missing/invalid timestamp is an error:
// silently dropping or zeroing it would corrupt the detection-time (MTTD)
// calculation downstream.
// TODO(clarify): raw field names are assumed.
func toEvent(raw map[string]any) (*Event, error) {
	str := func(k string) string { s, _ := raw[k].(string); return s }
	id := str("event_id")
	if id == "" {
		return nil, fmt.Errorf("missing event_id")
	}
	ts, err := time.Parse(time.RFC3339, str("timestamp"))
	if err != nil {
		return nil, fmt.Errorf("invalid timestamp %q", str("timestamp"))
	}
	ev := &Event{EventID: id, EventType: str("event_type"), Host: str("host"), Timestamp: ts.UTC(), Raw: raw}
	if u := str("user"); u != "" {
		ev.User = &u
	}
	return ev, nil
}

func checkResp(op string, resp *resty.Response, err error) error {
	if err != nil {
		return fmt.Errorf("%s: %w", op, err)
	}
	switch code := resp.StatusCode(); {
	case code == http.StatusNotFound:
		return fmt.Errorf("%s: %w", op, ErrNotFound)
	case code < 200 || code > 299:
		body := strings.TrimSpace(string(resp.Body()))
		if len(body) > maxErrBody {
			body = body[:maxErrBody] + "…"
		}
		return fmt.Errorf("%s: unexpected HTTP %d: %s", op, code, body)
	}
	return nil
}
