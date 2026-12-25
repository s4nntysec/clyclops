package agent

import (
	"context"
	"fmt"
	"log/slog"
	"sort"
	"strings"

	"github.com/google/uuid"
	"github.com/soow-sigma/cyclops/internal/storage"
)

func lessonViews(ls []storage.Lesson, max int) []LessonView {
	if max > 0 && len(ls) > max {
		ls = ls[:max]
	}
	out := make([]LessonView, 0, len(ls))
	for _, l := range ls {
		out = append(out, LessonView{TechniqueID: l.TechniqueID, InjectID: l.InjectID, Kind: l.Kind,
			Text: l.Text, Confidence: l.Confidence, Observations: l.Observations})
	}
	return out
}

// recordLessons derives deterministic lessons from a mission's computed step
// outcomes (verdicts and gap types only) and upserts them. It returns how many
// lessons were written. It never sends raw SIEM/OpenAEV text anywhere.
func (m *Manager) recordLessons(ctx context.Context, mis *storage.Mission, history []StepRecord) int {
	if m.opt.Lessons == nil || mis == nil || len(history) == 0 {
		return 0
	}
	lessons := deriveLessons(mis.TargetHost, mis.ID, history)
	n := 0
	for i := range lessons {
		if err := m.opt.Lessons.UpsertLesson(ctx, &lessons[i]); err != nil {
			slog.Warn("agent: record lesson", "mission", mis.ID, "kind", lessons[i].Kind, "err", err)
			continue
		}
		n++
	}
	return n
}

type lessonKey struct{ inject, technique string }

type lessonAgg struct {
	counts map[string]int
	gaps   map[string]int
	total  int
}

// deriveLessons turns a mission history into bounded, code-generated facts.
// Only inject IDs, technique IDs, host, outcome counts and gap type names are
// used — never rationale text or raw event bodies.
func deriveLessons(host string, missionID uuid.UUID, history []StepRecord) []storage.Lesson {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return nil
	}
	aggs := map[lessonKey]*lessonAgg{}
	for _, h := range history {
		if h.InjectID == "" {
			continue
		}
		k := lessonKey{h.InjectID, h.Technique}
		a := aggs[k]
		if a == nil {
			a = &lessonAgg{counts: map[string]int{}, gaps: map[string]int{}}
			aggs[k] = a
		}
		a.counts[h.Outcome]++
		for _, g := range h.GapTypes {
			if g != "" {
				a.gaps[g]++
			}
		}
		if h.Outcome != "dry_run" && h.Outcome != "" {
			a.total++
		}
	}
	keys := make([]lessonKey, 0, len(aggs))
	for k := range aggs {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].inject != keys[j].inject {
			return keys[i].inject < keys[j].inject
		}
		return keys[i].technique < keys[j].technique
	})
	clamp := func(v int) int {
		if v > 95 {
			return 95
		}
		if v < 10 {
			return 10
		}
		return v
	}
	gapList := func(g map[string]int) string {
		if len(g) == 0 {
			return "unspecified"
		}
		names := make([]string, 0, len(g))
		for name := range g {
			names = append(names, name)
		}
		sort.Strings(names)
		return strings.Join(names, ", ")
	}
	src := missionID
	var out []storage.Lesson
	add := func(k lessonKey, a *lessonAgg, kind, text string, confidence int) {
		evCounts := map[string]any{}
		for name, n := range a.counts {
			evCounts[name] = n
		}
		evGaps := map[string]any{}
		for name, n := range a.gaps {
			evGaps[name] = n
		}
		out = append(out, storage.Lesson{
			Host: host, TechniqueID: k.technique, InjectID: k.inject, Kind: kind, Text: text,
			Confidence: clamp(confidence), SourceType: "mission", SourceID: &src,
			Evidence: map[string]any{"mission_id": missionID.String(), "outcomes": evCounts, "gap_types": evGaps},
		})
	}
	for _, k := range keys {
		a := aggs[k]
		if a.total == 0 {
			continue // only dry-run observations: nothing was measured
		}
		inject := k.inject
		if k.technique != "" {
			inject = k.inject + " (" + k.technique + ")"
		}
		if n := a.counts["detected"]; n > 0 {
			add(k, a, "detected", fmt.Sprintf("Inject %s was detected on host %s (%d time(s)).", inject, host, n), 50+15*n)
		}
		if n := a.counts["partial"] + a.counts["miss"]; n > 0 {
			add(k, a, "gap", fmt.Sprintf("Inject %s left a detection gap on host %s (%d time(s); gap types: %s).",
				inject, host, n, gapList(a.gaps)), 55+10*n)
		}
		if n := a.counts["inconclusive"]; n > 0 {
			add(k, a, "inconclusive", fmt.Sprintf("Inject %s was inconclusive on host %s (%d time(s)).", inject, host, n), 35+5*n)
		}
		if n := a.counts["error"] + a.counts["skipped"]; n > 0 {
			add(k, a, "unstable", fmt.Sprintf("Inject %s could not be measured on host %s (%d error/skipped step(s)).", inject, host, n), 30+5*n)
		}
	}
	return out
}
