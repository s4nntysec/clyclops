// Package agent runs autonomous purple-team missions: given a goal and a
// budget, a planner (an LLM, or a deterministic heuristic) chooses which
// pre-approved catalog injects to run next, one campaign at a time, observing
// the SIEM verdict of each before deciding the next.
//
// The planner is untrusted by design. It can only ever (a) pick an inject id
// from a list the code computed, (b) stop. Everything else is enforced here in
// code, never in a prompt:
//
//   - only approved catalog injects, never blast_radius "high";
//   - the mission target must be on the canary scope allow-list;
//   - hard budget: steps, wall-clock time, planner calls, repeats per inject,
//     consecutive failures (all capped by package constants a mission cannot
//     raise);
//   - every step is a normal campaign, so the orchestrator's own invariants
//     (scope, approval gate for risky blast radius, atomic claim) still apply
//     and every action is audited;
//   - a human can abort a mission at any time, which also aborts its campaign.
package agent

import (
	"context"
	"errors"
	"time"
)

// Hard limits a mission budget can never exceed.
const (
	HardMaxSteps       = 25
	HardMaxDuration    = 4 * time.Hour
	HardMaxPlannerCall = 60
	HardMaxRepeats     = 3
	HardMaxFailures    = 5
	HardMaxTokens      = 1_000_000
	DefaultMaxTokens   = 100_000
)

// Mission statuses.
const (
	StatusRunning   = "running"
	StatusCompleted = "completed" // planner stopped / nothing left to test
	StatusExhausted = "exhausted" // budget used up
	StatusAborted   = "aborted"   // human abort or shutdown
	StatusError     = "error"
)

// Step actions.
const (
	ActionRun  = "run"
	ActionStop = "stop"
)

// Errors.
var (
	ErrInvalid  = errors.New("agent: invalid mission request")
	ErrBusy     = errors.New("agent: a mission is already running on this host")
	ErrNotFound = errors.New("agent: mission not found")
	ErrFinished = errors.New("agent: mission already finished")
)

// Budget bounds a mission. Zero values take safe defaults; values above the
// hard limits are rejected rather than silently clamped.
type Budget struct {
	MaxSteps        int    `json:"max_steps"`
	MaxDurationSecs int    `json:"max_duration_seconds"`
	MaxPlannerCalls int    `json:"max_planner_calls"`
	MaxRepeats      int    `json:"max_repeats_per_inject"`
	MaxFailures     int    `json:"max_consecutive_failures"`
	MaxBlast        string `json:"max_blast_radius"` // low|medium (high is never autonomous)
	// MaxTokens caps the LLM tokens (input + output) a mission may spend. The
	// mission stops before a call that could exceed it. Planners that do not call
	// an LLM report zero and are never limited by it.
	MaxTokens int `json:"max_tokens"`
}

// Candidate is one inject the planner may pick.
type Candidate struct {
	ID            string `json:"id"`
	TechniqueID   string `json:"technique_id"`
	TechniqueName string `json:"technique_name"`
	Tactic        string `json:"tactic"`
	BlastRadius   string `json:"blast_radius"`
	Description   string `json:"description"`
	TimesRun      int    `json:"times_run"`
	LastVerdict   string `json:"last_verdict,omitempty"`
	// Frontier is the state of the best open coverage cell this inject can close
	// on the target (untested|stale|tested_gap). Empty when no frontier is wired.
	Frontier string `json:"frontier,omitempty"`
}

// StepRecord is what the planner is told about a finished step. It contains
// only values CyclOps itself computed (verdicts, gap types) — never raw SIEM
// text — so log content cannot inject instructions into the planner.
type StepRecord struct {
	Seq       int      `json:"seq"`
	InjectID  string   `json:"inject_id"`
	Technique string   `json:"technique_id"`
	Outcome   string   `json:"outcome"` // detected|partial|miss|inconclusive|dry_run|error|skipped
	GapTypes  []string `json:"gap_types,omitempty"`
	Why       string   `json:"-"` // internal: why a step was refused (never sent to the planner)
}

// State is the planner's whole view of the mission.
type State struct {
	Goal        string `json:"goal"`
	TargetHost  string `json:"target_host"`
	Mode        string `json:"mode"`
	StepsLeft   int    `json:"steps_left"`
	CallsLeft   int    `json:"planner_calls_left"`
	SecondsLeft int    `json:"seconds_left"`
	// OpenCells is how many coverage cells on the target are still open (0 when no frontier is wired).
	OpenCells  int          `json:"open_cells,omitempty"`
	Candidates []Candidate  `json:"candidates"`
	History    []StepRecord `json:"history"`
}

// Decision is the planner's answer.
type Decision struct {
	Action    string // run|stop
	InjectID  string
	Rationale string
	Tokens    Tokens // LLM usage of this decision (zero for non-LLM planners)
}

// Tokens is the usage a planner call reports.
type Tokens struct{ In, Out int }

// Planner chooses the next step. Implementations must not be trusted.
type Planner interface {
	Name() string
	Next(ctx context.Context, s State) (Decision, error)
}
