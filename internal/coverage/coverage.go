// Package coverage keeps the detection-coverage frontier: for every
// (asset, ATT&CK technique, data source) it remembers whether the SOC's
// detection was ever measured, what the verdict was and when the measurement
// stops being trustworthy.
//
// The frontier is what the mission agent plans against. Instead of picking
// injects by keyword, the agent is shown only the cells still open and closes
// them one at a time; a cell that is already detected is never offered again
// until it goes stale.
//
// Cell states:
//
//	untested         never measured on this asset
//	tested_detected  last conclusive verdict was "detected"
//	tested_gap       last conclusive verdict was "partial" or "miss"
//	fixed            was a gap, a later run detected it
//	stale            detected/fixed, but older than the TTL (derived, never stored)
//
// A verdict of "inconclusive" says nothing about detection and never moves a
// cell. The set of cells that should exist comes from the approved catalog
// (computed in code); only cells that were measured are persisted, so a catalog
// change needs no migration.
//
// Known limit (lifted by the FortiSIEM collector, FUSION_PLAN phase 2): one
// verdict applies to every data source of its inject, because correlation is
// per campaign, not per source.
package coverage

import (
	"strings"
	"time"
)

// State is the state of a coverage cell.
type State string

// Cell states.
const (
	Untested       State = "untested"
	TestedDetected State = "tested_detected"
	TestedGap      State = "tested_gap"
	Fixed          State = "fixed"
	Stale          State = "stale"
)

// Verdict strings produced by the correlator.
const (
	VerdictDetected     = "detected"
	VerdictPartial      = "partial"
	VerdictMiss         = "miss"
	VerdictInconclusive = "inconclusive"
)

// UnspecifiedSource is the data source of an inject that declares none.
const UnspecifiedSource = "unspecified"

// Defaults.
const (
	DefaultTTL            = 30 * 24 * time.Hour
	DefaultRetestCooldown = 24 * time.Hour
	DefaultMaxGapAttempts = 3
)

// Next returns the stored state after a verdict. changed is false when the
// verdict carries no information about detection (inconclusive or unknown).
func Next(prev State, verdict string) (next State, changed bool) {
	switch verdict {
	case VerdictDetected:
		if prev == TestedGap {
			return Fixed, true
		}
		if prev == Fixed {
			return Fixed, true
		}
		return TestedDetected, true
	case VerdictPartial, VerdictMiss:
		return TestedGap, true
	}
	return prev, false
}

// Effective applies staleness: a detected or fixed cell whose next_due has
// passed must be measured again.
func Effective(s State, nextDue *time.Time, now time.Time) State {
	if (s == TestedDetected || s == Fixed) && nextDue != nil && now.After(*nextDue) {
		return Stale
	}
	return s
}

// killChain orders tactics in a plausible attacker order.
var killChain = []string{"initial_access", "execution", "persistence", "privilege_escalation",
	"defense_evasion", "credential_access", "discovery", "lateral_movement", "collection",
	"command_and_control", "exfiltration", "impact"}

// TacticRank is the kill-chain position of a tactic (unknown tactics last).
func TacticRank(tactic string) int {
	tactic = strings.ToLower(tactic)
	for i, t := range killChain {
		if t == tactic {
			return i
		}
	}
	return len(killChain)
}

// Tactics lists the known tactics in kill-chain order.
func Tactics() []string { return append([]string(nil), killChain...) }
