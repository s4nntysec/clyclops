package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/soow-sigma/cyclops/internal/orchestrator"
)

// Event is a campaign progress event (same type the orchestrator publishes).
type Event = orchestrator.Event

const (
	subBuffer       = 64
	maxSubsPerCamp  = 50
	heartbeatEvery  = 15 * time.Second
	eventTypeDone   = "done"
	maxSnapshotSize = 100
)

// Broker fans campaign events out to SSE subscribers. It satisfies
// orchestrator.Publisher. Publishing never blocks: a subscriber whose buffer is
// full is dropped (its stream ends and the browser's EventSource reconnects and
// receives a fresh snapshot), so a stuck client can never stall a campaign.
type Broker struct {
	mu     sync.RWMutex
	subs   map[string]map[*subscriber]struct{}
	closed bool
	// Snapshot, if set, returns the events describing the campaign's current
	// state; they are sent first on every new stream so late joiners (and
	// reconnects) are consistent. Return done=true for a finished campaign to
	// end the stream right after the snapshot.
	Snapshot func(ctx context.Context, campaignID string) (events []Event, done bool, err error)
	// Heartbeat overrides the keep-alive interval (tests).
	Heartbeat time.Duration
}

type subscriber struct {
	ch   chan Event
	once sync.Once
}

func (s *subscriber) close() { s.once.Do(func() { close(s.ch) }) }

var _ orchestrator.Publisher = (*Broker)(nil)

// NewBroker creates an empty broker.
func NewBroker() *Broker { return &Broker{subs: map[string]map[*subscriber]struct{}{}} }

// Subscribe returns a channel of events for the campaign and a cancel func.
// The channel is closed on cancel, on Close, or when the subscriber lags.
// ok is false if the broker is closed or the campaign has too many listeners.
func (b *Broker) Subscribe(campaignID string) (<-chan Event, func(), bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed || len(b.subs[campaignID]) >= maxSubsPerCamp {
		return nil, func() {}, false
	}
	sub := &subscriber{ch: make(chan Event, subBuffer)}
	if b.subs[campaignID] == nil {
		b.subs[campaignID] = map[*subscriber]struct{}{}
	}
	b.subs[campaignID][sub] = struct{}{}
	return sub.ch, func() { b.remove(campaignID, sub) }, true
}

func (b *Broker) remove(id string, sub *subscriber) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if m := b.subs[id]; m != nil {
		delete(m, sub)
		if len(m) == 0 {
			delete(b.subs, id)
		}
	}
	sub.close()
}

// Publish delivers e to every subscriber of the campaign without blocking.
func (b *Broker) Publish(campaignID string, e Event) {
	b.mu.RLock()
	var lagging []*subscriber
	for sub := range b.subs[campaignID] {
		select {
		case sub.ch <- e:
		default:
			lagging = append(lagging, sub)
		}
	}
	b.mu.RUnlock()
	for _, sub := range lagging {
		b.remove(campaignID, sub)
	}
}

// Close ends every stream and refuses new subscribers.
func (b *Broker) Close() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.closed = true
	for id, m := range b.subs {
		for sub := range m {
			sub.close()
		}
		delete(b.subs, id)
	}
}

// ServeHTTP streams the events of the campaign named by the {id} URL
// parameter. Authentication/authorization is the caller's middleware.
func (b *Broker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if _, err := uuid.Parse(id); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid campaign id")
		return
	}
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})

	ch, cancel, ok := b.Subscribe(id) // subscribe BEFORE the snapshot: no event can fall in the gap
	if !ok {
		WriteError(w, http.StatusServiceUnavailable, "too many listeners")
		return
	}
	defer cancel()

	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	if rc.Flush() != nil {
		return
	}

	write := func(e Event) bool {
		data, err := json.Marshal(e.Data)
		if err != nil || e.Data == nil {
			data = []byte("{}")
		}
		if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", sanitizeEventName(e.Type), data); err != nil {
			return false
		}
		return rc.Flush() == nil
	}

	if b.Snapshot != nil {
		evs, done, err := b.Snapshot(r.Context(), id)
		if err == nil {
			if len(evs) > maxSnapshotSize {
				evs = evs[len(evs)-maxSnapshotSize:]
			}
			for _, e := range evs {
				if !write(e) {
					return
				}
			}
			if done {
				write(Event{Type: eventTypeDone})
				return
			}
		}
	}
	hb := b.Heartbeat
	if hb <= 0 {
		hb = heartbeatEvery
	}
	tick := time.NewTicker(hb)
	defer tick.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case e, open := <-ch:
			if !open {
				return
			}
			if !write(e) {
				return
			}
			if e.Type == eventTypeDone {
				return
			}
		case <-tick.C:
			if _, err := fmt.Fprint(w, ": keep-alive\n\n"); err != nil || rc.Flush() != nil {
				return
			}
		}
	}
}

// sanitizeEventName keeps the SSE field free of line breaks.
func sanitizeEventName(s string) string {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if c := s[i]; c > ' ' && c < 0x7f {
			out = append(out, c)
		}
	}
	if len(out) == 0 {
		return "message"
	}
	return string(out)
}
