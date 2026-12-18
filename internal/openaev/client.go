// Package openaev is the client for the OpenAEV ThreatOps platform that
// executes pre-approved simulation injects.
//
// CyclOps never builds payloads: it only asks OpenAEV to run an inject that
// already exists there. Because a call can start a real simulation, this client
// enforces safety itself rather than trusting callers:
//
//   - Scope: the target host (and user, if given) must be on the configured
//     canary lists, checked before any request is sent (deny by default).
//   - No blind retries on writes: reads retry on 5xx/429/network errors, but
//     FireInject is sent at most once, so a flaky response can never start the
//     same simulation twice.
//   - Dry run never executes: a dry run is resolved locally and sends nothing.
//
// TODO(clarify): the OpenAEV endpoints, payload shapes and auth below are
// assumptions (Bearer token, REST/JSON). Confirm against the OpenAEV OpenAPI
// spec; every assumed path is a constant below so the change stays local.
package openaev

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-resty/resty/v2"
	"github.com/soow-sigma/cyclops/internal/config"
)

// Assumed endpoints. TODO(clarify): confirm with the OpenAEV API.
const (
	pathListInjects = "/api/injects"
	pathFireInject  = "/api/injects/%s/fire"       // POST, %s = inject id
	pathExecution   = "/api/injects/executions/%s" // GET,  %s = campaign id
	defaultTimeout  = 30 * time.Second
	maxErrBody      = 200
)

// Client talks to OpenAEV. Create it with New.
type Client struct {
	read    *resty.Client // retries idempotent GETs
	write   *resty.Client // never retries
	scope   config.ScopeConfig
	baseErr error // deferred BaseURL validation error
}

// Option customizes a Client.
type Option func(*options)

type options struct{ retryWait time.Duration }

// WithRetryWait sets the base backoff between read retries (default 500ms).
func WithRetryWait(d time.Duration) Option { return func(o *options) { o.retryWait = d } }

// New builds a Client. An invalid BaseURL is reported by the first call rather
// than here, keeping the constructor signature simple.
func New(cfg config.OpenAEVConfig, scope config.ScopeConfig, opts ...Option) *Client {
	o := options{retryWait: 500 * time.Millisecond}
	for _, fn := range opts {
		fn(&o)
	}
	timeout := time.Duration(cfg.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	retries := cfg.MaxRetries
	if retries < 0 {
		retries = 0
	}

	c := &Client{scope: scope}
	u, err := url.Parse(strings.TrimRight(cfg.BaseURL, "/"))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		c.baseErr = fmt.Errorf("openaev: invalid base URL (need http(s)://host)")
	}

	mk := func() *resty.Client {
		return resty.New().
			SetBaseURL(strings.TrimRight(cfg.BaseURL, "/")).
			SetTimeout(timeout).
			SetHeader("Accept", "application/json").
			// TODO(clarify): auth scheme (Bearer assumed; could be mTLS/OIDC).
			SetAuthToken(cfg.APIKey).
			// Never follow redirects: they could carry the API key elsewhere.
			SetRedirectPolicy(resty.NoRedirectPolicy())
	}
	c.write = mk()
	c.read = mk().
		SetRetryCount(retries).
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

// ListInjects returns the injects defined in OpenAEV.
func (c *Client) ListInjects(ctx context.Context) ([]map[string]any, error) {
	if c.baseErr != nil {
		return nil, c.baseErr
	}
	resp, err := c.read.R().SetContext(ctx).Get(pathListInjects)
	if err := checkResp("openaev.ListInjects", resp, err); err != nil {
		return nil, err
	}
	var out []map[string]any
	if err := json.Unmarshal(resp.Body(), &out); err != nil {
		return nil, fmt.Errorf("openaev.ListInjects: decode: %w", err)
	}
	return out, nil
}

// FireInject asks OpenAEV to run injectID against targetHost.
//
// The host (and user) are validated against the canary scope first; a
// violation returns ErrOutOfScope and nothing is sent. When dryRun is true the
// call is validated and then resolved locally WITHOUT contacting OpenAEV: we
// cannot assume the server honours a dry-run flag, and a dry run must never
// execute. campaignID is also sent as an Idempotency-Key.
//
// TODO(clarify): if OpenAEV supports a native dry-run, call it here instead.
func (c *Client) FireInject(ctx context.Context, injectID, targetHost string,
	targetUser *string, campaignID string, dryRun bool) (*InjectResult, error) {
	const op = "openaev.FireInject"
	if c.baseErr != nil {
		return nil, c.baseErr
	}
	if strings.TrimSpace(injectID) == "" || strings.TrimSpace(campaignID) == "" {
		return nil, fmt.Errorf("%s: injectID and campaignID are required", op)
	}
	if err := c.checkScope(targetHost, targetUser); err != nil {
		return nil, fmt.Errorf("%s: %w", op, err)
	}

	if dryRun {
		return &InjectResult{CampaignID: campaignID, InjectID: injectID, Status: StatusCompleted,
			TargetHost: targetHost, DryRun: true, Raw: map[string]any{"dry_run": true}}, nil
	}

	body := map[string]any{"campaign_id": campaignID, "target_host": targetHost}
	if targetUser != nil {
		body["target_user"] = *targetUser
	}
	resp, err := c.write.R().SetContext(ctx).
		SetHeader("Idempotency-Key", campaignID).
		SetBody(body).
		Post(fmt.Sprintf(pathFireInject, url.PathEscape(injectID)))
	if err := checkResp(op, resp, err); err != nil {
		return nil, err
	}
	res, err := parseResult(resp.Body(), campaignID, injectID, targetHost)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", op, err)
	}
	return res, nil
}

// GetCampaignStatus returns the current execution state of a campaign.
func (c *Client) GetCampaignStatus(ctx context.Context, campaignID string) (*InjectResult, error) {
	const op = "openaev.GetCampaignStatus"
	if c.baseErr != nil {
		return nil, c.baseErr
	}
	resp, err := c.read.R().SetContext(ctx).Get(fmt.Sprintf(pathExecution, url.PathEscape(campaignID)))
	if err := checkResp(op, resp, err); err != nil {
		return nil, err
	}
	res, err := parseResult(resp.Body(), campaignID, "", "")
	if err != nil {
		return nil, fmt.Errorf("%s: %w", op, err)
	}
	return res, nil
}

// WaitForCompletion polls until the campaign reaches a terminal status
// (completed or failed — inspect Status), the timeout elapses (ErrTimeout, with
// the last known result) or ctx is cancelled.
func (c *Client) WaitForCompletion(ctx context.Context, campaignID string,
	timeout, pollInterval time.Duration) (*InjectResult, error) {
	const op = "openaev.WaitForCompletion"
	if pollInterval <= 0 {
		pollInterval = 2 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var last *InjectResult
	for {
		res, err := c.GetCampaignStatus(ctx, campaignID)
		switch {
		case err == nil:
			last = res
			if res.Terminal() {
				return res, nil
			}
		case errors.Is(err, context.DeadlineExceeded), errors.Is(ctx.Err(), context.DeadlineExceeded):
			return last, fmt.Errorf("%s: %w", op, ErrTimeout)
		case errors.Is(err, context.Canceled), errors.Is(ctx.Err(), context.Canceled):
			return last, fmt.Errorf("%s: %w", op, context.Canceled)
		default:
			return last, fmt.Errorf("%s: %w", op, err)
		}

		select {
		case <-ctx.Done():
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return last, fmt.Errorf("%s: %w", op, ErrTimeout)
			}
			return last, fmt.Errorf("%s: %w", op, ctx.Err())
		case <-time.After(pollInterval):
		}
	}
}

// checkScope enforces the canary allow-list (case-insensitive, deny by default).
func (c *Client) checkScope(host string, user *string) error {
	if !inList(c.scope.CanaryHosts, host) {
		return fmt.Errorf("%w: host %q", ErrOutOfScope, host)
	}
	if user != nil && !inList(c.scope.CanaryUsers, *user) {
		return fmt.Errorf("%w: user %q", ErrOutOfScope, *user)
	}
	return nil
}

func inList(list []string, v string) bool {
	v = strings.TrimSpace(v)
	if v == "" {
		return false
	}
	for _, s := range list {
		if strings.EqualFold(strings.TrimSpace(s), v) {
			return true
		}
	}
	return false
}

// checkResp converts transport and HTTP errors into package errors. The error
// text never includes request headers (so never the API key).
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

// parseResult normalizes an OpenAEV execution document.
// TODO(clarify): field names (status, started_at, completed_at) are assumed.
func parseResult(body []byte, campaignID, injectID, host string) (*InjectResult, error) {
	var raw map[string]any
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}
	st, err := normalizeStatus(raw["status"])
	if err != nil {
		return nil, err
	}
	r := &InjectResult{CampaignID: campaignID, InjectID: injectID, TargetHost: host, Status: st, Raw: raw}
	if v, ok := raw["inject_id"].(string); ok && injectID == "" {
		r.InjectID = v
	}
	if v, ok := raw["target_host"].(string); ok && host == "" {
		r.TargetHost = v
	}
	r.StartedAt = parseTime(raw["started_at"])
	r.CompletedAt = parseTime(raw["completed_at"])
	return r, nil
}

func normalizeStatus(v any) (string, error) {
	s, _ := v.(string)
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "queued", "pending", "scheduled":
		return StatusQueued, nil
	case "running", "in_progress", "executing":
		return StatusRunning, nil
	case "completed", "success", "succeeded", "finished":
		return StatusCompleted, nil
	case "failed", "error", "cancelled", "canceled":
		return StatusFailed, nil
	}
	return "", fmt.Errorf("unrecognized status %q", s)
}

func parseTime(v any) *time.Time {
	s, ok := v.(string)
	if !ok || s == "" {
		return nil
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return nil
	}
	t = t.UTC()
	return &t
}
