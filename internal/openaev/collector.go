package openaev

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

// Collector API (OpenAEV main, ExpectationApi / CollectorApi):
//
//	POST /api/collectors                    register (multipart part "input", JSON)
//	GET  /api/injects/expectations/{source} expectations still unanswered for a collector
//	PUT  /api/injects/expectations/{id}     answer one: {collector_id, is_success, metadata}
//
// In a multi-tenant deployment every path lives under /api/tenants/{tenantId}.
// A collector must be registered before it can answer; the answer is written
// once per expectation and never retried.

var uuidRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// Expectation types a collector can answer.
const (
	ExpectationDetection = "DETECTION"
	ExpectationLogging   = "LOGGING"
)

// CollectorSpec registers CyclOps as a security-platform collector.
type CollectorSpec struct {
	ID       string // UUID, stable across restarts
	Name     string
	Type     string // free label, e.g. "cyclops-fortisiem"
	Platform string // OpenAEV security platform type; "SIEM"
	// Answers lists the expectation types this collector answers.
	Answers []string
	// TenantID scopes every call under /api/tenants/{id} (multi-tenant only).
	TenantID string
}

// Validate checks the spec before anything is sent.
func (s CollectorSpec) Validate() error {
	switch {
	case !uuidRe.MatchString(s.ID):
		return fmt.Errorf("openaev: collector id must be a UUID")
	case strings.TrimSpace(s.Name) == "" || strings.TrimSpace(s.Type) == "":
		return fmt.Errorf("openaev: collector name and type are required")
	case s.TenantID != "" && !uuidRe.MatchString(s.TenantID):
		return fmt.Errorf("openaev: tenant id must be a UUID")
	case len(s.Answers) == 0:
		return fmt.Errorf("openaev: collector must answer at least one expectation type")
	}
	for _, a := range s.Answers {
		if a != ExpectationDetection && a != ExpectationLogging {
			return fmt.Errorf("openaev: unsupported expectation type %q (DETECTION or LOGGING)", a)
		}
	}
	return nil
}

func (s CollectorSpec) path(suffix string) string {
	if s.TenantID != "" {
		return "/api/tenants/" + s.TenantID + suffix
	}
	return "/api" + suffix
}

// Expectation is the part of an OpenAEV inject expectation CyclOps needs.
type Expectation struct {
	ID       string `json:"inject_expectation_id"`
	Type     string `json:"inject_expectation_type"`
	InjectID string `json:"inject_expectation_inject"`
	AssetID  string `json:"inject_expectation_asset"`
	AgentID  string `json:"inject_expectation_agent"`
}

// RegisterCollector announces the collector so OpenAEV accepts its answers.
func (c *Client) RegisterCollector(ctx context.Context, s CollectorSpec) error {
	const op = "openaev.RegisterCollector"
	if c.baseErr != nil {
		return c.baseErr
	}
	if err := s.Validate(); err != nil {
		return fmt.Errorf("%s: %w", op, err)
	}
	platform := s.Platform
	if platform == "" {
		platform = "SIEM"
	}
	input, err := json.Marshal(map[string]any{
		"collector_id": s.ID, "collector_name": s.Name, "collector_type": s.Type, "collector_period": 60,
		"collector_security_platform":           platform,
		"collector_supported_expectation_types": s.Answers,
	})
	if err != nil {
		return fmt.Errorf("%s: %w", op, err)
	}
	resp, err := c.write.R().SetContext(ctx).
		SetMultipartField("input", "input.json", "application/json", bytes.NewReader(input)).
		Post(s.path("/collectors"))
	return checkResp(op, resp, err)
}

// PendingExpectations returns the unanswered expectations of one inject (the
// atomic testing id) that this collector may answer.
func (c *Client) PendingExpectations(ctx context.Context, s CollectorSpec, injectID string) ([]Expectation, error) {
	const op = "openaev.PendingExpectations"
	if c.baseErr != nil {
		return nil, c.baseErr
	}
	if err := s.Validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", op, err)
	}
	resp, err := c.read.R().SetContext(ctx).Get(s.path("/injects/expectations/" + url.PathEscape(s.ID)))
	if err := checkResp(op, resp, err); err != nil {
		return nil, err
	}
	var all []Expectation
	if err := json.Unmarshal(resp.Body(), &all); err != nil {
		return nil, fmt.Errorf("%s: decode: %w", op, err)
	}
	var out []Expectation
	for _, e := range all {
		if e.InjectID != injectID || e.ID == "" {
			continue
		}
		for _, a := range s.Answers {
			if strings.EqualFold(e.Type, a) {
				out = append(out, e)
				break
			}
		}
	}
	return out, nil
}

// AnswerExpectation writes one collector verdict. It is sent once, never retried.
func (c *Client) AnswerExpectation(ctx context.Context, s CollectorSpec, expectationID string, success bool, metadata map[string]string) error {
	const op = "openaev.AnswerExpectation"
	if c.baseErr != nil {
		return c.baseErr
	}
	if err := s.Validate(); err != nil {
		return fmt.Errorf("%s: %w", op, err)
	}
	if strings.TrimSpace(expectationID) == "" {
		return fmt.Errorf("%s: expectation id is required", op)
	}
	body := map[string]any{"collector_id": s.ID, "is_success": success, "metadata": metadata}
	resp, err := c.write.R().SetContext(ctx).SetBody(body).
		Put(s.path("/injects/expectations/" + url.PathEscape(expectationID)))
	return checkResp(op, resp, err)
}
