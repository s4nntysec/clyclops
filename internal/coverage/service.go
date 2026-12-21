package coverage

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/soow-sigma/cyclops/internal/catalog"
	"github.com/soow-sigma/cyclops/internal/storage"
)

// Store is the persistence port (satisfied by *storage.Store).
type Store interface {
	UpsertAsset(ctx context.Context, name, platform, source string) (*storage.Asset, error)
	ListAssets(ctx context.Context) ([]storage.Asset, error)
	ListCoverageCells(ctx context.Context, host string) ([]storage.CoverageCell, error)
	ApplyCoverage(ctx context.Context, assetID uuid.UUID, technique, dataSource string,
		fn func(cur storage.CoverageCell) storage.CoverageCell) (*storage.CoverageCell, error)
}

// Catalog lists the approved injects (satisfied by *catalog.Catalog).
type Catalog interface {
	ListApproved() []catalog.InjectSpec
}

// Service records verdicts into the frontier and answers what is still open.
type Service struct {
	st  Store
	cat Catalog
	opt Options
}

// New builds a Service.
func New(st Store, cat Catalog, opt Options) *Service {
	opt.defaults()
	return &Service{st: st, cat: cat, opt: opt}
}

// Record folds one finished campaign's verdict into every cell of its inject.
// It is safe to call concurrently. Inconclusive verdicts change nothing.
func (s *Service) Record(ctx context.Context, v *storage.Verdict, spec catalog.InjectSpec) error {
	const op = "coverage.Record"
	if v == nil || strings.TrimSpace(v.TargetHost) == "" {
		return nil
	}
	if _, changed := Next(Untested, v.Verdict); !changed {
		return nil
	}
	platform := strings.ToLower(spec.Platform)
	if platform == "any" {
		platform = ""
	}
	asset, err := s.st.UpsertAsset(ctx, v.TargetHost, platform, "scope")
	if err != nil {
		return fmt.Errorf("%s: %w", op, err)
	}
	sources := spec.DataSources
	if len(sources) == 0 {
		sources = []string{UnspecifiedSource}
	}
	at := v.T0
	if at.IsZero() {
		at = s.opt.Now()
	}
	campaign := v.CampaignID
	seen := map[string]bool{}
	for _, ds := range sources {
		ds = strings.TrimSpace(ds)
		if ds == "" {
			ds = UnspecifiedSource
		}
		if seen[ds] {
			continue
		}
		seen[ds] = true
		_, err := s.st.ApplyCoverage(ctx, asset.ID, v.TechniqueID, ds, func(cur storage.CoverageCell) storage.CoverageCell {
			return s.fold(cur, v.Verdict, campaign, at)
		})
		if err != nil {
			return fmt.Errorf("%s: %s/%s: %w", op, v.TechniqueID, ds, err)
		}
	}
	return nil
}

// fold applies a verdict to a stored cell.
func (s *Service) fold(cur storage.CoverageCell, verdict string, campaign uuid.UUID, at time.Time) storage.CoverageCell {
	next, changed := Next(State(cur.State), verdict)
	if !changed {
		return cur
	}
	due := at.Add(s.opt.TTL)
	cur.State = string(next)
	cur.LastVerdict = &verdict
	cur.LastCampaignID = &campaign
	cur.LastTested = &at
	cur.NextDue = &due
	if next == TestedGap {
		cur.Attempts++
	} else {
		cur.Attempts = 0 // detection resets the retest counter
	}
	return cur
}

// Frontier returns the open cells of one host, best first, at most n (n <= 0 =
// all). platform ("" = unknown) filters injects to the host's OS and is
// remembered on the asset.
func (s *Service) Frontier(ctx context.Context, host, platform, goal string, n int) ([]Cell, error) {
	const op = "coverage.Frontier"
	if _, err := s.st.UpsertAsset(ctx, host, strings.ToLower(platform), "scope"); err != nil {
		return nil, fmt.Errorf("%s: %w", op, err)
	}
	stored, err := s.st.ListCoverageCells(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", op, err)
	}
	all := Build(host, platform, s.cat.ListApproved(), stored, s.opt)
	open := make([]Cell, 0, len(all))
	for _, c := range all {
		if c.Open {
			open = append(open, c)
		}
	}
	open = Rank(open, goal)
	if n > 0 && len(open) > n {
		open = open[:n]
	}
	return open, nil
}

// HostCoverage is the full picture of one asset.
type HostCoverage struct {
	Host     string  `json:"host"`
	Platform string  `json:"platform"`
	Summary  Summary `json:"summary"`
	Cells    []Cell  `json:"cells"`
}

// Matrix returns every known asset (stored ones plus the canary scope) with all
// its cells, for the UI. host filters to one asset when non-empty.
func (s *Service) Matrix(ctx context.Context, host string) ([]HostCoverage, error) {
	const op = "coverage.Matrix"
	assets, err := s.st.ListAssets(ctx)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", op, err)
	}
	platform := map[string]string{}
	var names []string
	add := func(name, p string) {
		k := strings.ToLower(strings.TrimSpace(name))
		if k == "" {
			return
		}
		if _, ok := platform[k]; !ok {
			names = append(names, strings.TrimSpace(name))
		}
		if p != "" || platform[k] == "" {
			platform[k] = strings.ToLower(p)
		}
	}
	for _, a := range assets {
		add(a.Name, a.Platform)
	}
	for _, h := range s.opt.Hosts {
		add(h, "")
	}
	sort.Slice(names, func(i, j int) bool { return strings.ToLower(names[i]) < strings.ToLower(names[j]) })

	injects := s.cat.ListApproved()
	out := []HostCoverage{}
	for _, name := range names {
		if host != "" && !strings.EqualFold(host, name) {
			continue
		}
		stored, err := s.st.ListCoverageCells(ctx, name)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", op, err)
		}
		p := platform[strings.ToLower(name)]
		cells := Build(name, p, injects, stored, s.opt)
		out = append(out, HostCoverage{Host: name, Platform: p, Summary: Summarize(cells), Cells: cells})
	}
	return out, nil
}
