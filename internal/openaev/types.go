package openaev

import (
	"context"
	"errors"
	"time"
)

// Normalized inject execution states.
const (
	StatusQueued    = "queued"
	StatusRunning   = "running"
	StatusCompleted = "completed"
	StatusFailed    = "failed"
)

// Sentinel errors.
var (
	// ErrOutOfScope means the target host or user is not on the canary list.
	// It is returned before any network request is made.
	ErrOutOfScope = errors.New("openaev: target outside approved canary scope")
	// ErrNotFound means OpenAEV does not know the campaign/inject (HTTP 404).
	ErrNotFound = errors.New("openaev: not found")
	// ErrTimeout means WaitForCompletion gave up before a terminal status.
	ErrTimeout = errors.New("openaev: timed out waiting for completion")
)

// InjectResult is the normalized state of one inject execution.
type InjectResult struct {
	CampaignID  string
	InjectID    string
	Status      string // queued|running|completed|failed
	StartedAt   *time.Time
	CompletedAt *time.Time
	TargetHost  string
	// DryRun is true when nothing was sent to OpenAEV (see FireInject).
	DryRun bool
	Raw    map[string]any
}

// Terminal reports whether no further state change is expected.
func (r *InjectResult) Terminal() bool {
	return r.Status == StatusCompleted || r.Status == StatusFailed
}

// Iface is the contract other packages (orchestrator) depend on, so tests can
// substitute a fake and never touch the network.
type Iface interface {
	ListInjects(ctx context.Context) ([]map[string]any, error)
	FireInject(ctx context.Context, injectID, targetHost string, targetUser *string,
		campaignID string, dryRun bool) (*InjectResult, error)
	GetCampaignStatus(ctx context.Context, campaignID string) (*InjectResult, error)
	WaitForCompletion(ctx context.Context, campaignID string,
		timeout, pollInterval time.Duration) (*InjectResult, error)
}

var _ Iface = (*Client)(nil)
