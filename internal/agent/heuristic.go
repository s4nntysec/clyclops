package agent

import (
	"context"
	"sort"
	"strings"
)

// killChain orders tactics so an untouched mission walks the matrix in a
// sensible attacker order.
var killChain = []string{"initial_access", "execution", "persistence", "privilege_escalation",
	"defense_evasion", "credential_access", "discovery", "lateral_movement", "collection",
	"command_and_control", "exfiltration", "impact"}

// Heuristic is a deterministic planner (no LLM): untested injects first, those
// matching the goal's words before others, in kill-chain order; then retests of
// misses and partials; then it stops. It is the default when no LLM is
// configured and the reference behaviour LLM planners are tested against.
type Heuristic struct{}

// Name implements Planner.
func (Heuristic) Name() string { return "heuristic" }

// Next implements Planner.
func (Heuristic) Next(_ context.Context, s State) (Decision, error) {
	goal := strings.ToLower(s.Goal)
	rank := func(tactic string) int {
		for i, t := range killChain {
			if t == tactic {
				return i
			}
		}
		return len(killChain)
	}
	score := func(c Candidate) int {
		sc := 0
		if strings.Contains(goal, strings.ToLower(c.TechniqueID)) || strings.Contains(goal, strings.ReplaceAll(c.Tactic, "_", " ")) ||
			strings.Contains(goal, strings.ToLower(c.Tactic)) {
			sc -= 100 // goal match
		}
		return sc + rank(c.Tactic)
	}
	var fresh, retest []Candidate
	for _, c := range s.Candidates {
		switch {
		case c.TimesRun == 0:
			fresh = append(fresh, c)
		case c.LastVerdict == "miss" || c.LastVerdict == "partial":
			retest = append(retest, c)
		}
	}
	by := func(cs []Candidate) {
		sort.SliceStable(cs, func(i, j int) bool {
			if a, b := score(cs[i]), score(cs[j]); a != b {
				return a < b
			}
			return cs[i].ID < cs[j].ID
		})
	}
	by(fresh)
	by(retest)
	if len(fresh) > 0 {
		return Decision{Action: ActionRun, InjectID: fresh[0].ID, Rationale: "untested technique, next in kill-chain order"}, nil
	}
	if len(retest) > 0 {
		return Decision{Action: ActionRun, InjectID: retest[0].ID, Rationale: "retest after " + retest[0].LastVerdict}, nil
	}
	return Decision{Action: ActionStop, Rationale: "every available inject has been tested"}, nil
}
