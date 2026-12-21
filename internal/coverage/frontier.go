package coverage

import (
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/soow-sigma/cyclops/internal/catalog"
	"github.com/soow-sigma/cyclops/internal/storage"
)

// Options tunes the frontier. Zero values take the package defaults.
type Options struct {
	// TTL is how long a detected/fixed measurement stays trustworthy.
	TTL time.Duration
	// RetestCooldown is the minimum time before a known gap is measured again.
	// Without it the agent would re-run a miss that nothing has changed.
	RetestCooldown time.Duration
	// MaxGapAttempts caps unproductive retests of the same gap.
	MaxGapAttempts int
	// Hosts are extra assets (the canary scope) shown even before any test.
	Hosts []string
	Now   func() time.Time
}

func (o *Options) defaults() {
	if o.TTL <= 0 {
		o.TTL = DefaultTTL
	}
	if o.RetestCooldown <= 0 {
		o.RetestCooldown = DefaultRetestCooldown
	}
	if o.MaxGapAttempts <= 0 {
		o.MaxGapAttempts = DefaultMaxGapAttempts
	}
	if o.Now == nil {
		o.Now = func() time.Time { return time.Now().UTC() }
	}
}

// Cell is one (asset, technique, data source) with its effective state.
type Cell struct {
	Host           string     `json:"host"`
	TechniqueID    string     `json:"technique_id"`
	TechniqueName  string     `json:"technique_name"`
	Tactic         string     `json:"tactic"`
	DataSource     string     `json:"data_source"`
	State          State      `json:"state"`
	LastVerdict    string     `json:"last_verdict,omitempty"`
	LastCampaignID *uuid.UUID `json:"last_campaign_id,omitempty"`
	LastTested     *time.Time `json:"last_tested,omitempty"`
	NextDue        *time.Time `json:"next_due,omitempty"`
	Attempts       int        `json:"attempts"`
	// InjectIDs are the approved injects, compatible with the host OS, that can
	// close this cell.
	InjectIDs []string `json:"inject_ids"`
	// Open is true when measuring this cell now adds information.
	Open bool `json:"open"`
}

type key struct{ technique, source string }

// Build merges the cells the catalog says should exist for a host with the
// stored ones. injects must already be the approved ones. platform ("" = any)
// drops injects for another OS. Cells come back sorted by tactic, technique
// and data source.
func Build(host, platform string, injects []catalog.InjectSpec, stored []storage.CoverageCell, opt Options) []Cell {
	opt.defaults()
	now := opt.Now()
	platform = strings.ToLower(strings.TrimSpace(platform))

	byKey := map[key]*Cell{}
	for _, in := range injects {
		if p := strings.ToLower(in.Platform); platform != "" && p != "" && p != "any" && p != platform {
			continue
		}
		sources := in.DataSources
		if len(sources) == 0 {
			sources = []string{UnspecifiedSource}
		}
		for _, ds := range sources {
			ds = strings.TrimSpace(ds)
			if ds == "" {
				ds = UnspecifiedSource
			}
			k := key{in.TechniqueID, ds}
			c := byKey[k]
			if c == nil {
				c = &Cell{Host: host, TechniqueID: in.TechniqueID, TechniqueName: in.TechniqueName,
					Tactic: in.Tactic, DataSource: ds, State: Untested}
				byKey[k] = c
			}
			c.InjectIDs = append(c.InjectIDs, in.ID)
		}
	}
	for _, r := range stored {
		c := byKey[key{r.TechniqueID, r.DataSource}]
		if c == nil {
			continue // inject removed or revoked: nothing can close this cell
		}
		c.State = Effective(State(r.State), r.NextDue, now)
		if r.LastVerdict != nil {
			c.LastVerdict = *r.LastVerdict
		}
		c.LastCampaignID, c.LastTested, c.NextDue, c.Attempts = r.LastCampaignID, r.LastTested, r.NextDue, r.Attempts
	}
	out := make([]Cell, 0, len(byKey))
	for _, c := range byKey {
		sort.Strings(c.InjectIDs)
		c.Open = isOpen(*c, now, opt)
		out = append(out, *c)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if ra, rb := TacticRank(a.Tactic), TacticRank(b.Tactic); ra != rb {
			return ra < rb
		}
		if a.TechniqueID != b.TechniqueID {
			return a.TechniqueID < b.TechniqueID
		}
		return a.DataSource < b.DataSource
	})
	return out
}

func isOpen(c Cell, now time.Time, opt Options) bool {
	switch c.State {
	case Untested, Stale:
		return true
	case TestedGap:
		if c.Attempts >= opt.MaxGapAttempts {
			return false
		}
		return c.LastTested == nil || !now.Before(c.LastTested.Add(opt.RetestCooldown))
	}
	return false
}

var stateWeight = map[State]int{Untested: 0, Stale: 1, TestedGap: 2}

// Rank orders open cells, best first: goal match, then state (never measured,
// then expired, then known gap), then kill-chain order, then id.
func Rank(cells []Cell, goal string) []Cell {
	goal = strings.ToLower(goal)
	match := func(c Cell) int {
		if goal != "" && (strings.Contains(goal, strings.ToLower(c.TechniqueID)) ||
			strings.Contains(goal, strings.ReplaceAll(strings.ToLower(c.Tactic), "_", " ")) ||
			strings.Contains(goal, strings.ToLower(c.Tactic))) {
			return 0
		}
		return 1
	}
	out := append([]Cell(nil), cells...)
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if ma, mb := match(a), match(b); ma != mb {
			return ma < mb
		}
		if wa, wb := stateWeight[a.State], stateWeight[b.State]; wa != wb {
			return wa < wb
		}
		if ra, rb := TacticRank(a.Tactic), TacticRank(b.Tactic); ra != rb {
			return ra < rb
		}
		if a.TechniqueID != b.TechniqueID {
			return a.TechniqueID < b.TechniqueID
		}
		return a.DataSource < b.DataSource
	})
	return out
}

// Summary counts cells by effective state.
type Summary struct {
	Total    int `json:"total"`
	Untested int `json:"untested"`
	Detected int `json:"detected"`
	Gap      int `json:"gap"`
	Fixed    int `json:"fixed"`
	Stale    int `json:"stale"`
	Open     int `json:"open"`
	// CoveragePct is the share of cells measured as detected or fixed and still fresh.
	CoveragePct float64 `json:"coverage_pct"`
}

// Summarize counts cells.
func Summarize(cells []Cell) Summary {
	s := Summary{Total: len(cells)}
	for _, c := range cells {
		switch c.State {
		case Untested:
			s.Untested++
		case TestedDetected:
			s.Detected++
		case TestedGap:
			s.Gap++
		case Fixed:
			s.Fixed++
		case Stale:
			s.Stale++
		}
		if c.Open {
			s.Open++
		}
	}
	if s.Total > 0 {
		s.CoveragePct = float64(int(float64(s.Detected+s.Fixed)/float64(s.Total)*1000+0.5)) / 10
	}
	return s
}
