// Package openaev is the client for the OpenAEV ("ThreatOps") platform that
// executes pre-approved simulation injects as atomic testings.
//
// CyclOps never builds payloads: it asks OpenAEV to run an injector contract
// already vetted in the catalog. Because a call can start a real simulation,
// this client enforces safety itself rather than trusting callers:
//
//   - Scope: the target host (and user, if given) must be on the configured
//     canary lists, checked before any request is sent (deny by default).
//   - The target asset is resolved by exact hostname/name; zero or several
//     matches abort (never "closest match").
//   - Writes are never retried: create and launch are each sent at most once.
//   - Dry run never executes: it is resolved locally and sends nothing.
//
// Real flow (OpenAEV AtomicTestingApi): POST /api/atomic-testings (create) ->
// POST /api/atomic-testings/{id}/launch -> GET /api/atomic-testings/{id}
// (inject_status.status_name). Auth is a Bearer API token.
package openaev

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/go-resty/resty/v2"
	"github.com/soow-sigma/cyclops/internal/config"
)

const (
	pathContracts  = "/api/injector_contracts"
	pathEndpoints  = "/api/endpoints"
	pathAtomic     = "/api/atomic-testings"
	pathAtomicOne  = "/api/atomic-testings/%s"
	pathLaunch     = "/api/atomic-testings/%s/launch"
	defaultTimeout = 30 * time.Second
	maxErrBody     = 200
)

// ErrNoContract means the catalog inject has no injector contract mapped.
var ErrNoContract = errors.New("openaev: no injector contract mapped for inject")

// ErrAssetNotFound means no (or more than one) OpenAEV asset matches the host.
var ErrAssetNotFound = errors.New("openaev: target asset not found or ambiguous")

// ContractResolver maps a catalog inject id to an OpenAEV injector contract id.
type ContractResolver func(injectID string) (string, bool)

// Client talks to OpenAEV. Create it with New.
type Client struct {
	read     *resty.Client // retries idempotent GETs
	write    *resty.Client // never retries
	scope    config.ScopeConfig
	baseErr  error // deferred BaseURL validation error
	contract ContractResolver

	cc      contractCache
	mu      sync.Mutex
	atomics map[string]string // campaign id -> atomic testing id
}

// Option customizes a Client.
type Option func(*options)

type options struct {
	retryWait time.Duration
	contract  ContractResolver
}

// WithRetryWait sets the base backoff between read retries (default 500ms).
func WithRetryWait(d time.Duration) Option { return func(o *options) { o.retryWait = d } }

// WithContractResolver sets the inject -> injector contract mapping.
func WithContractResolver(r ContractResolver) Option { return func(o *options) { o.contract = r } }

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

	c := &Client{scope: scope, contract: o.contract, atomics: map[string]string{}}
	u, err := url.Parse(strings.TrimRight(cfg.BaseURL, "/"))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		c.baseErr = fmt.Errorf("openaev: invalid base URL (need http(s)://host)")
	}

	mk := func() *resty.Client {
		return resty.New().
			SetBaseURL(strings.TrimRight(cfg.BaseURL, "/")).
			SetTimeout(timeout).
			SetHeader("Accept", "application/json").
			SetAuthToken(cfg.APIKey).
			// Never follow redirects: they could carry the token elsewhere.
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

// ListInjects returns the injector contracts known to OpenAEV (also used as
// the connectivity/auth check).
func (c *Client) ListInjects(ctx context.Context) ([]map[string]any, error) {
	if c.baseErr != nil {
		return nil, c.baseErr
	}
	resp, err := c.read.R().SetContext(ctx).Get(pathContracts)
	if err := checkResp("openaev.ListInjects", resp, err); err != nil {
		return nil, err
	}
	var out []map[string]any
	if err := json.Unmarshal(resp.Body(), &out); err != nil {
		return nil, fmt.Errorf("openaev.ListInjects: decode: %w", err)
	}
	return out, nil
}

// resolveAsset finds the single OpenAEV asset whose name or hostname equals
// host (case-insensitive).
func (c *Client) resolveAsset(ctx context.Context, host string) (string, error) {
	resp, err := c.read.R().SetContext(ctx).Get(pathEndpoints)
	if err := checkResp("openaev.resolveAsset", resp, err); err != nil {
		return "", err
	}
	var eps []map[string]any
	if err := json.Unmarshal(resp.Body(), &eps); err != nil {
		return "", fmt.Errorf("openaev.resolveAsset: decode: %w", err)
	}
	var ids []string
	for _, e := range eps {
		id, _ := e["asset_id"].(string)
		name, _ := e["asset_name"].(string)
		hn, _ := e["endpoint_hostname"].(string)
		if id != "" && (strings.EqualFold(name, host) || strings.EqualFold(hn, host)) {
			ids = append(ids, id)
		}
	}
	if len(ids) != 1 {
		return "", fmt.Errorf("%w: host %q matched %d assets", ErrAssetNotFound, host, len(ids))
	}
	return ids[0], nil
}

// HostPlatform returns the OS of the OpenAEV asset matching host, lower-cased
// (windows|linux|macos|...), or "" if it cannot be told. Read-only.
func (c *Client) HostPlatform(ctx context.Context, host string) (string, error) {
	if c.baseErr != nil {
		return "", c.baseErr
	}
	if err := c.checkScope(host, nil); err != nil {
		return "", err
	}
	resp, err := c.read.R().SetContext(ctx).Get(pathEndpoints)
	if err := checkResp("openaev.HostPlatform", resp, err); err != nil {
		return "", err
	}
	var eps []map[string]any
	if err := json.Unmarshal(resp.Body(), &eps); err != nil {
		return "", fmt.Errorf("openaev.HostPlatform: decode: %w", err)
	}
	plat, n := "", 0
	for _, e := range eps {
		name, _ := e["asset_name"].(string)
		hn, _ := e["endpoint_hostname"].(string)
		if strings.EqualFold(name, host) || strings.EqualFold(hn, host) {
			p, _ := e["endpoint_platform"].(string)
			plat, n = strings.ToLower(p), n+1
		}
	}
	if n != 1 {
		return "", nil
	}
	return plat, nil
}

// FireInject runs injectID against targetHost.
//
// Order: validate -> scope check (no network) -> dry-run exit (no network) ->
// resolve contract -> resolve asset (read) -> create atomic testing -> launch.
// create and launch are sent once each; a launch failure is returned with the
// atomic testing id so a human can inspect it, and is never retried.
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
	var contractID string
	if c.contract != nil {
		var ok bool
		if contractID, ok = c.contract(injectID); !ok {
			contractID = ""
		}
	}
	if strings.TrimSpace(contractID) == "" {
		return nil, fmt.Errorf("%s: %w: %q", op, ErrNoContract, injectID)
	}
	c.mu.Lock()
	_, dup := c.atomics[campaignID]
	c.mu.Unlock()
	if dup {
		return nil, fmt.Errorf("%s: campaign %s already fired", op, campaignID)
	}

	assetID, err := c.resolveAsset(ctx, targetHost)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", op, err)
	}

	input := map[string]any{
		"inject_title":             "CyclOps " + campaignID,
		"inject_description":       "Created by CyclOps campaign " + campaignID + " (approved canary simulation)",
		"inject_injector_contract": contractID,
		"inject_content":           map[string]any{},
		"inject_assets":            []string{assetID},
		"inject_asset_groups":      []string{},
		"inject_teams":             []string{},
		"inject_documents":         []string{},
		"inject_all_teams":         false,
		"inject_tags":              []string{},
	}
	resp, err := c.write.R().SetContext(ctx).SetBody(input).Post(pathAtomic)
	if err := checkResp(op+" create", resp, err); err != nil {
		return nil, err
	}
	var created struct {
		ID string `json:"inject_id"`
	}
	if err := json.Unmarshal(resp.Body(), &created); err != nil || created.ID == "" {
		return nil, fmt.Errorf("%s: create returned no inject_id", op)
	}
	c.mu.Lock()
	c.atomics[campaignID] = created.ID
	c.mu.Unlock()

	resp, err = c.write.R().SetContext(ctx).Post(fmt.Sprintf(pathLaunch, url.PathEscape(created.ID)))
	if err := checkResp(op+" launch", resp, err); err != nil {
		return nil, fmt.Errorf("%w (atomic testing %s created but not confirmed launched)", err, created.ID)
	}
	return &InjectResult{CampaignID: campaignID, InjectID: injectID, TargetHost: targetHost,
		Status: StatusQueued, Raw: map[string]any{"atomic_testing_id": created.ID}}, nil
}

// GetCampaignStatus returns the current state of the atomic testing that
// FireInject created for campaignID (known only to this process).
func (c *Client) GetCampaignStatus(ctx context.Context, campaignID string) (*InjectResult, error) {
	const op = "openaev.GetCampaignStatus"
	if c.baseErr != nil {
		return nil, c.baseErr
	}
	c.mu.Lock()
	id, ok := c.atomics[campaignID]
	c.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("%s: %w: no atomic testing for campaign", op, ErrNotFound)
	}
	resp, err := c.read.R().SetContext(ctx).Get(fmt.Sprintf(pathAtomicOne, url.PathEscape(id)))
	if err := checkResp(op, resp, err); err != nil {
		return nil, err
	}
	res, err := parseResult(resp.Body(), campaignID)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", op, err)
	}
	res.Raw["atomic_testing_id"] = id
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

// parseResult normalizes an InjectResultOverviewOutput document.
func parseResult(body []byte, campaignID string) (*InjectResult, error) {
	var raw map[string]any
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}
	st, _ := raw["inject_status"].(map[string]any)
	if st == nil {
		// Created but never launched: no status object yet.
		return &InjectResult{CampaignID: campaignID, Status: StatusQueued, Raw: raw}, nil
	}
	status, err := normalizeStatus(st["status_name"])
	if err != nil {
		return nil, err
	}
	r := &InjectResult{CampaignID: campaignID, Status: status, Raw: raw}
	if v, ok := raw["inject_id"].(string); ok {
		r.InjectID = v
	}
	r.StartedAt = parseTime(st["tracking_sent_date"])
	r.CompletedAt = parseTime(st["tracking_end_date"])
	return r, nil
}

// normalizeStatus maps OpenAEV ExecutionStatus names. Unknown names are an
// error rather than a guess, so a new server state never reads as success.
func normalizeStatus(v any) (string, error) {
	s, _ := v.(string)
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "DRAFT", "QUEUING", "PENDING":
		return StatusQueued, nil
	case "EXECUTING":
		return StatusRunning, nil
	case "EXECUTED", "SUCCESS":
		return StatusCompleted, nil
	case "ERROR", "PARTIAL", "MAYBE_PREVENTED", "MAYBE_PARTIAL_PREVENTED":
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
