package siem

import (
	"context"
	"errors"
	"time"
)

// Sentinel errors.
var (
	// ErrInvalidQuery means the query parameters were rejected locally; nothing
	// was sent to the SIEM.
	ErrInvalidQuery = errors.New("siem: invalid query")
	// ErrNotFound means the SIEM returned HTTP 404.
	ErrNotFound = errors.New("siem: not found")
	// ErrAuth means the SIEM rejected the credentials (HTTP 401/403).
	ErrAuth = errors.New("siem: authentication failed")
	// ErrQueryTimeout means the SIEM did not finish the query in time.
	ErrQueryTimeout = errors.New("siem: query did not finish in time")
	// ErrNotSupported means the operation is not available on this SIEM.
	ErrNotSupported = errors.New("siem: not supported")
)

// Event is a single normalized SIEM event.
type Event struct {
	EventID   string
	EventType string
	Host      string
	User      *string
	Timestamp time.Time
	Raw       map[string]any
}

// QueryResult is the outcome of QueryEvents.
type QueryResult struct {
	// Query is a deterministic textual rendering of what was asked, suitable for
	// storing in verdicts.siem_query for audit and reproducibility.
	Query           string
	Events          []Event
	TotalFound      int
	Truncated       bool // more events matched than were returned
	QueryDurationMs int
}

// ClientIface is what other packages depend on, so tests can use fakes.
type ClientIface interface {
	QueryEvents(ctx context.Context, host string, eventIDs []string,
		from, to time.Time, maxResults int) (*QueryResult, error)
	CheckConnectivity(ctx context.Context) error
	GetRuleInventory(ctx context.Context) ([]map[string]any, error)
}

var _ ClientIface = (*Client)(nil)
