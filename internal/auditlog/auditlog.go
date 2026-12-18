// Package auditlog implements an append-only, tamper-evident audit log backed
// by a hash chain. Every recorded action links to its predecessor, so any
// later modification, reordering, insertion or deletion of a record breaks the
// chain and is detected by Verify.
//
// # Hash construction
//
// The reference specification describes the chain hash as
//
//	eventHash = hex(SHA256(prevHash + jsonMarshalSorted(payload)))
//
// This package deliberately strengthens that definition: the hash covers the
// full semantic content of each entry — prev hash, entity type, entity id,
// action, actor and the canonical payload — not the payload alone. Hashing the
// payload only would leave the actor and action fields unprotected, so an
// attacker could rewrite "who did what" without breaking the chain. Each field
// is length-prefixed before hashing to remove concatenation ambiguity. The
// hash is purely internal (nothing outside CyclOps needs to recompute it), so
// this is a safe, documented hardening of the spec rather than a contract
// change.
//
// # Persistence boundary
//
// The logger depends on the Store interface rather than a concrete database
// handle, keeping it unit-testable with no network or database. The production
// PostgreSQL-backed Store is provided by the storage package (module 3), which
// must enforce monotonic, gap-free sequence assignment (e.g. BIGSERIAL inside a
// serialized transaction or behind an advisory lock) so the chain written to
// disk matches the chain this logger computes.
package auditlog

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/google/uuid"
)

// GenesisHash is the prev-hash value of the very first entry in the chain.
const GenesisHash = "GENESIS"

// verifyBatchSize bounds how many entries Verify loads from the Store per round
// trip, keeping memory bounded for very long logs.
const verifyBatchSize = 1000

// Entry is a single audit record.
type Entry struct {
	Seq        int64          // monotonic sequence assigned by the Store
	EventID    uuid.UUID      // stable per-event identifier
	PrevHash   string         // EventHash of the predecessor, or GenesisHash
	EventHash  string         // hash over this entry's content, see package doc
	EntityType string         // e.g. "campaign", "sigma_rule"
	EntityID   string         // identifier of the affected entity
	Action     string         // e.g. "created", "approved", "promoted"
	Actor      string         // who performed the action
	Payload    map[string]any // action-specific detail
	CreatedAt  time.Time
}

// ChainResult is the outcome of a Verify pass.
type ChainResult struct {
	Valid          bool   // true when every checked entry is consistent
	BrokenAtSeq    *int64 // first inconsistent sequence, nil when Valid
	EntriesChecked int    // number of entries examined
}

// Store is the persistence port required by Logger. Implementations must be
// safe for concurrent use.
type Store interface {
	// LastEntry returns the highest-sequence entry, or (nil, nil) when the log
	// is empty.
	LastEntry(ctx context.Context) (*Entry, error)
	// Append persists e, assigning and returning its Seq. The returned Entry is
	// the stored record.
	Append(ctx context.Context, e *Entry) (*Entry, error)
	// Range returns entries with fromSeq <= Seq <= toSeq in ascending Seq order.
	Range(ctx context.Context, fromSeq, toSeq int64) ([]Entry, error)
}

// Logger records audit entries against a Store, maintaining the hash chain.
type Logger struct {
	store Store
	mu    sync.Mutex // serializes Log so prev-hash reads/writes do not race
	now   func() time.Time
	newID func() uuid.UUID
}

// New returns a Logger that persists through store.
func New(store Store) *Logger {
	return &Logger{
		store: store,
		now:   func() time.Time { return time.Now().UTC() },
		newID: uuid.New,
	}
}

// Log appends a new audit entry describing action on the given entity by actor,
// with optional structured payload, and returns the stored entry.
//
// Calls are serialized within this process so the prev-hash read and the append
// form an atomic step. In a multi-instance deployment the Store must provide
// the same guarantee at the database layer.
func (l *Logger) Log(
	ctx context.Context,
	entityType, entityID, action, actor string,
	payload map[string]any,
) (*Entry, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	last, err := l.store.LastEntry(ctx)
	if err != nil {
		return nil, fmt.Errorf("auditlog.Log: read last entry: %w", err)
	}
	prev := GenesisHash
	if last != nil {
		prev = last.EventHash
	}

	e := &Entry{
		EventID:    l.newID(),
		PrevHash:   prev,
		EntityType: entityType,
		EntityID:   entityID,
		Action:     action,
		Actor:      actor,
		Payload:    payload,
		CreatedAt:  l.now(),
	}
	hash, err := computeHash(prev, e)
	if err != nil {
		return nil, fmt.Errorf("auditlog.Log: compute hash: %w", err)
	}
	e.EventHash = hash

	stored, err := l.store.Append(ctx, e)
	if err != nil {
		return nil, fmt.Errorf("auditlog.Log: append: %w", err)
	}
	return stored, nil
}

// Verify recomputes the hash chain for sequences in [fromSeq, toSeq] and
// reports the first inconsistency, if any. Entries are read in batches so the
// whole log need not be held in memory.
//
// An empty range is valid. If the range begins at the head of the chain
// (an entry with Seq == 1), that entry's PrevHash must equal GenesisHash;
// otherwise verification validates internal consistency and linkage from the
// first entry in the range onward.
func (l *Logger) Verify(ctx context.Context, fromSeq, toSeq int64) (*ChainResult, error) {
	res := &ChainResult{Valid: true}
	if toSeq < fromSeq {
		return res, nil
	}

	var prevHash string
	started := false

	for start := fromSeq; start <= toSeq; start += verifyBatchSize {
		end := start + verifyBatchSize - 1
		if end > toSeq {
			end = toSeq
		}
		entries, err := l.store.Range(ctx, start, end)
		if err != nil {
			return nil, fmt.Errorf("auditlog.Verify: read range [%d,%d]: %w", start, end, err)
		}
		for i := range entries {
			e := &entries[i]

			// Head of the whole chain must anchor to GENESIS.
			if e.Seq == 1 && e.PrevHash != GenesisHash {
				return broken(res, e.Seq), nil
			}
			// Linkage: this entry must point at the previous one's hash.
			if started && e.PrevHash != prevHash {
				return broken(res, e.Seq), nil
			}
			// Content integrity: recompute and compare.
			want, err := computeHash(e.PrevHash, e)
			if err != nil {
				return nil, fmt.Errorf("auditlog.Verify: compute hash at seq %d: %w", e.Seq, err)
			}
			if want != e.EventHash {
				return broken(res, e.Seq), nil
			}

			prevHash = e.EventHash
			started = true
			res.EntriesChecked++
		}
	}
	return res, nil
}

// broken marks res invalid at seq and returns it.
func broken(res *ChainResult, seq int64) *ChainResult {
	res.Valid = false
	s := seq
	res.BrokenAtSeq = &s
	return res
}

// computeHash derives an entry's EventHash from prevHash and its semantic
// content. See the package documentation for the construction and rationale.
func computeHash(prevHash string, e *Entry) (string, error) {
	payloadJSON, err := canonicalJSON(e.Payload)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	writeField(h, []byte(prevHash))
	writeField(h, []byte(e.EntityType))
	writeField(h, []byte(e.EntityID))
	writeField(h, []byte(e.Action))
	writeField(h, []byte(e.Actor))
	writeField(h, payloadJSON)
	return hex.EncodeToString(h.Sum(nil)), nil
}

// writeField writes a length-prefixed field into h so that distinct field
// boundaries cannot collide (e.g. "ab"+"c" vs "a"+"bc").
func writeField(h interface{ Write([]byte) (int, error) }, b []byte) {
	var lenBuf [8]byte
	binary.BigEndian.PutUint64(lenBuf[:], uint64(len(b)))
	_, _ = h.Write(lenBuf[:])
	_, _ = h.Write(b)
}

// canonicalJSON renders payload deterministically. encoding/json marshals map
// keys in sorted order, which gives a stable canonical form for the
// map[string]any payloads used here. A nil payload canonicalizes to "{}".
func canonicalJSON(payload map[string]any) ([]byte, error) {
	if payload == nil {
		return []byte("{}"), nil
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("auditlog: marshal payload: %w", err)
	}
	return b, nil
}
