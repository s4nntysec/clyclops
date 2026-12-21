// Package governor protects the SOC from CyclOps. Real executions create noise
// (alerts, tickets, analyst attention), so they are admitted only inside the
// maintenance windows the SOC agreed to and under a per-hour budget, globally
// and per host. Dry runs and measure-mode campaigns generate no activity and
// are never limited.
//
// The limits are enforced twice: when a campaign is submitted, and again right
// before it starts, because an approval can be granted hours after submission,
// outside the window.
package governor

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Refusals. Callers branch on them with errors.Is.
var (
	ErrRateLimited   = errors.New("governor: execution budget for this hour is used (the SOC noise limit)")
	ErrOutsideWindow = errors.New("governor: outside the agreed execution window")
)

// Counter counts real executions (the store).
type Counter interface {
	// CountExecutions counts real (non dry-run) execute-mode campaigns created
	// since `since` that were not aborted before starting; host "" counts all hosts.
	CountExecutions(ctx context.Context, since time.Time, host string) (int, error)
}

// Window is a recurring span in which executions are allowed.
type Window struct {
	Days       [7]bool // indexed by time.Weekday of the day the window STARTS
	Start, End int     // minutes since midnight; End <= Start wraps past midnight
}

// Options configures the Governor. A zero MaxPerHour or MaxPerHostPerHour disables that limit.
type Options struct {
	MaxPerHour        int
	MaxPerHostPerHour int
	Windows           []Window // empty = always allowed
	Location          *time.Location
	Now               func() time.Time
}

// Governor admits or refuses real executions.
type Governor struct {
	c   Counter
	opt Options
}

// New builds a Governor.
func New(c Counter, opt Options) *Governor {
	if opt.Location == nil {
		opt.Location = time.UTC
	}
	if opt.Now == nil {
		opt.Now = time.Now
	}
	return &Governor{c: c, opt: opt}
}

// InWindow reports whether now falls in an allowed window (always true without windows).
func (g *Governor) InWindow(now time.Time) error {
	if len(g.opt.Windows) == 0 {
		return nil
	}
	t := now.In(g.opt.Location)
	min := t.Hour()*60 + t.Minute()
	today, yesterday := t.Weekday(), (t.Weekday()+6)%7
	for _, w := range g.opt.Windows {
		if w.End > w.Start { // same-day window
			if w.Days[today] && min >= w.Start && min < w.End {
				return nil
			}
			continue
		}
		// wraps midnight: [Start, 24:00) of the start day and [00:00, End) of the next
		if (w.Days[today] && min >= w.Start) || (w.Days[yesterday] && min < w.End) {
			return nil
		}
	}
	return fmt.Errorf("%w (now %s)", ErrOutsideWindow, t.Format("Mon 15:04 MST"))
}

// CheckWindow is the start-time check (no budget: the campaign was already admitted).
func (g *Governor) CheckWindow(real bool) error {
	if !real {
		return nil
	}
	return g.InWindow(g.opt.Now())
}

// Admit decides whether a new campaign may be submitted. Only real executions
// (execute mode, not dry run) are limited.
func (g *Governor) Admit(ctx context.Context, host, mode string, dryRun bool) error {
	if dryRun || mode != "execute" {
		return nil
	}
	now := g.opt.Now()
	if err := g.InWindow(now); err != nil {
		return err
	}
	since := now.Add(-time.Hour)
	if g.opt.MaxPerHour > 0 {
		n, err := g.c.CountExecutions(ctx, since, "")
		if err != nil {
			return fmt.Errorf("governor: count executions: %w", err) // fail closed
		}
		if n >= g.opt.MaxPerHour {
			return fmt.Errorf("%w: %d of %d in the last hour", ErrRateLimited, n, g.opt.MaxPerHour)
		}
	}
	if g.opt.MaxPerHostPerHour > 0 {
		n, err := g.c.CountExecutions(ctx, since, host)
		if err != nil {
			return fmt.Errorf("governor: count executions: %w", err)
		}
		if n >= g.opt.MaxPerHostPerHour {
			return fmt.Errorf("%w: %d of %d on %s in the last hour", ErrRateLimited, n, g.opt.MaxPerHostPerHour, host)
		}
	}
	return nil
}

var dayIndex = map[string]int{"sun": 0, "mon": 1, "tue": 2, "wed": 3, "thu": 4, "fri": 5, "sat": 6}

// ParseWindows parses "mon-fri 09:00-17:00; sat 10:00-12:00; daily 22:00-06:00".
// Day parts: one day, a range (mon-fri, wrapping allowed: sat-mon), a comma list
// (mon,wed) or "daily"/"*". Times are 24h HH:MM in the governor's time zone.
func ParseWindows(spec string) ([]Window, error) {
	var out []Window
	for _, part := range strings.Split(spec, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		f := strings.Fields(part)
		if len(f) != 2 {
			return nil, fmt.Errorf("governor: window %q: want \"<days> HH:MM-HH:MM\"", part)
		}
		var w Window
		if err := parseDays(f[0], &w); err != nil {
			return nil, fmt.Errorf("governor: window %q: %w", part, err)
		}
		ends := strings.Split(f[1], "-")
		if len(ends) != 2 {
			return nil, fmt.Errorf("governor: window %q: time must be HH:MM-HH:MM", part)
		}
		var err error
		if w.Start, err = parseClock(ends[0]); err != nil {
			return nil, fmt.Errorf("governor: window %q: %w", part, err)
		}
		if w.End, err = parseClock(ends[1]); err != nil {
			return nil, fmt.Errorf("governor: window %q: %w", part, err)
		}
		if w.Start == w.End {
			return nil, fmt.Errorf("governor: window %q: empty span", part)
		}
		out = append(out, w)
	}
	return out, nil
}

func parseDays(s string, w *Window) error {
	s = strings.ToLower(s)
	if s == "daily" || s == "*" {
		for i := range w.Days {
			w.Days[i] = true
		}
		return nil
	}
	for _, item := range strings.Split(s, ",") {
		if a, b, ok := strings.Cut(item, "-"); ok {
			ai, aok := dayIndex[a]
			bi, bok := dayIndex[b]
			if !aok || !bok {
				return fmt.Errorf("unknown day in %q", item)
			}
			for d := ai; ; d = (d + 1) % 7 {
				w.Days[d] = true
				if d == bi {
					break
				}
			}
			continue
		}
		i, ok := dayIndex[item]
		if !ok {
			return fmt.Errorf("unknown day %q", item)
		}
		w.Days[i] = true
	}
	return nil
}

func parseClock(s string) (int, error) {
	h, m, ok := strings.Cut(strings.TrimSpace(s), ":")
	hi, e1 := strconv.Atoi(h)
	mi, e2 := strconv.Atoi(m)
	if !ok || e1 != nil || e2 != nil || len(m) != 2 || hi < 0 || hi > 24 || mi < 0 || mi > 59 || (hi == 24 && mi != 0) {
		return 0, fmt.Errorf("bad time %q (want HH:MM)", s)
	}
	return hi*60 + mi, nil
}
