// Package diff implements deterministic snapshot diffing with two-observation
// confirmation, flake tracking and sliding-window volatility suppression.
package diff

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/hamzza7/scopewatch/pkg/canonicaljson"
)

var (
	ErrInvalidOptions  = errors.New("diff: invalid engine options")
	ErrInvalidSnapshot = errors.New("diff: invalid snapshot")
)

// Kind classifies one confirmed leaf change.
type Kind string

const (
	KindAdded    Kind = "added"
	KindRemoved  Kind = "removed"
	KindModified Kind = "modified"
)

// Flake reasons.
const (
	FlakeReverted   = "reverted"
	FlakeSuperseded = "superseded"
)

// Options controls confirmation and volatility behavior. Zero values select
// defaults (2 confirmations, 3 transitions threshold, 10 observation window).
// Negative values are rejected.
type Options struct {
	Confirmations       int
	VolatilityThreshold int
	VolatilityWindow    int
}

// Change is a confirmed, baseline-changing leaf diff.
type Change struct {
	Path           string          `json:"path"`
	Kind           Kind            `json:"kind"`
	OldValue       json.RawMessage `json:"old_value,omitempty"`
	NewValue       json.RawMessage `json:"new_value,omitempty"`
	FirstSeenSeq   int64           `json:"first_seen_seq"`
	ConfirmedAtSeq int64           `json:"confirmed_at_seq"`
}

// PendingChange is a candidate difference seen once (or fewer than the
// required confirmation count) but not yet promoted to the baseline.
type PendingChange struct {
	Path         string          `json:"path"`
	Kind         Kind            `json:"kind"`
	Candidate    json.RawMessage `json:"candidate,omitempty"`
	Observations int             `json:"observations"`
	FirstSeenSeq int64           `json:"first_seen_seq"`
}

// Flake records a candidate change that did not survive to confirmation.
type Flake struct {
	Path             string          `json:"path"`
	Reason           string          `json:"reason"`
	BaselinePresent  bool            `json:"baseline_present"`
	Baseline         json.RawMessage `json:"baseline,omitempty"`
	TransientPresent bool            `json:"transient_present"`
	Transient        json.RawMessage `json:"transient,omitempty"`
	ObservedPresent  bool            `json:"observed_present"`
	Observed         json.RawMessage `json:"observed,omitempty"`
	FirstSeenSeq     int64           `json:"first_seen_seq"`
	ResolvedSeq      int64           `json:"resolved_seq"`
}

// VolatilePath reports a path suppressed as volatile for this observation.
type VolatilePath struct {
	Path        string `json:"path"`
	Transitions int    `json:"transitions"`
	Window      int    `json:"window"`
}

// Result is the deterministic outcome of observing one snapshot.
type Result struct {
	AssetID             string          `json:"asset_id"`
	ObservationSeq      int64           `json:"observation_seq"`
	BaselineEstablished bool            `json:"baseline_established,omitempty"`
	Changes             []Change        `json:"confirmed_changes"`
	Flakes              []Flake         `json:"flakes"`
	Pending             []PendingChange `json:"pending_changes"`
	Volatile            []VolatilePath  `json:"volatile_paths"`
}

type pendingChange struct {
	kind             Kind
	baseline         json.RawMessage
	baselinePresent  bool
	candidate        json.RawMessage
	candidatePresent bool
	observations     int
	firstSeenSeq     int64
}

type assetState struct {
	initialized bool
	seq         int64
	baseline    map[string]json.RawMessage
	lastValues  map[string]json.RawMessage
	pending     map[string]*pendingChange
	transitions map[string][]int64
	volatile    map[string]bool
}

// Engine keeps per-asset diff state. It is safe for concurrent use.
type Engine struct {
	mu     sync.Mutex
	opts   Options
	assets map[string]*assetState
}

// NewEngine validates options and creates an engine.
func NewEngine(opts Options) (*Engine, error) {
	if opts.Confirmations < 0 {
		return nil, fmt.Errorf("%w: confirmations must be >= 0", ErrInvalidOptions)
	}
	if opts.VolatilityThreshold < 0 {
		return nil, fmt.Errorf("%w: volatility threshold must be >= 0", ErrInvalidOptions)
	}
	if opts.VolatilityWindow < 0 {
		return nil, fmt.Errorf("%w: volatility window must be >= 0", ErrInvalidOptions)
	}
	if opts.Confirmations == 0 {
		opts.Confirmations = 2
	}
	if opts.VolatilityThreshold == 0 {
		opts.VolatilityThreshold = 3
	}
	if opts.VolatilityWindow == 0 {
		opts.VolatilityWindow = 10
	}
	return &Engine{
		opts:   opts,
		assets: make(map[string]*assetState),
	}, nil
}

// Flatten converts a JSON value into canonical leaf values keyed by RFC 6901
// JSON Pointer. Non-empty objects/arrays recurse; empty containers and scalars
// become leaf values at their own pointer. This makes object key order and
// array element order both significant while keeping values normalized.
func Flatten(data []byte) (map[string]json.RawMessage, error) {
	canon, err := canonicaljson.Canonicalize(data)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidSnapshot, err)
	}
	dec := json.NewDecoder(bytes.NewReader(canon))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidSnapshot, err)
	}
	out := make(map[string]json.RawMessage)
	if err := flattenValue("", value, out); err != nil {
		return nil, err
	}
	return out, nil
}

func flattenValue(path string, value any, out map[string]json.RawMessage) error {
	switch v := value.(type) {
	case map[string]any:
		if len(v) == 0 {
			// The root empty object has no leaves; nested empty containers are
			// preserved as their own canonical leaf value.
			if path != "" {
				out[path] = json.RawMessage(`{}`)
			}
			return nil
		}
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			child := path + "/" + escapePointer(k)
			if err := flattenValue(child, v[k], out); err != nil {
				return err
			}
		}
		return nil
	case []any:
		if len(v) == 0 {
			if path != "" {
				out[path] = json.RawMessage(`[]`)
			}
			return nil
		}
		for i, item := range v {
			child := fmt.Sprintf("%s/%d", path, i)
			if err := flattenValue(child, item, out); err != nil {
				return err
			}
		}
		return nil
	default:
		raw, err := canonicaljson.CanonicalizeValue(v)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidSnapshot, err)
		}
		out[path] = json.RawMessage(raw)
		return nil
	}
}

func escapePointer(token string) string {
	token = strings.ReplaceAll(token, "~", "~0")
	return strings.ReplaceAll(token, "/", "~1")
}

// Reset discards all in-memory state for assetID so the next observation
// starts from a clean baseline. Callers use it to replay persisted history
// after a failed storage transaction left the engine ahead of the database.
func (e *Engine) Reset(assetID string) {
	if e == nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	delete(e.assets, assetID)
}

// Observe feeds one snapshot for assetID and returns confirmed changes,
// flakes, pending candidates and volatile paths. The first snapshot for an
// asset only establishes the baseline.
func (e *Engine) Observe(assetID string, snapshot json.RawMessage) (Result, error) {
	assetID = strings.TrimSpace(assetID)
	if assetID == "" {
		return Result{}, fmt.Errorf("%w: asset id is required", ErrInvalidSnapshot)
	}
	cur, err := Flatten(snapshot)
	if err != nil {
		return Result{}, err
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	st := e.assets[assetID]
	if st == nil {
		st = &assetState{
			baseline:    make(map[string]json.RawMessage),
			lastValues:  make(map[string]json.RawMessage),
			pending:     make(map[string]*pendingChange),
			transitions: make(map[string][]int64),
			volatile:    make(map[string]bool),
		}
		e.assets[assetID] = st
	}
	st.seq++
	seq := st.seq
	res := Result{
		AssetID:        assetID,
		ObservationSeq: seq,
		Changes:        []Change{},
		Flakes:         []Flake{},
		Pending:        []PendingChange{},
		Volatile:       []VolatilePath{},
	}
	if !st.initialized {
		st.initialized = true
		st.baseline = cloneMap(cur)
		st.lastValues = cloneMap(cur)
		res.BaselineEstablished = true
		return res, nil
	}

	if err := e.trackTransitions(st, cur, seq); err != nil {
		return Result{}, err
	}
	window := e.opts.VolatilityWindow
	prevVolatile := st.volatile
	nowVolatile := make(map[string]bool)
	for path, seqs := range st.transitions {
		if len(seqs) > e.opts.VolatilityThreshold {
			nowVolatile[path] = true
		}
	}
	excluded := make(map[string]bool, len(prevVolatile)+len(nowVolatile))
	for path := range prevVolatile {
		excluded[path] = true
	}
	for path := range nowVolatile {
		excluded[path] = true
	}
	// Volatile paths are suppressed and continuously rebased to their latest
	// raw value. When a path cools down it starts clean from that value, so
	// churn during the volatile period cannot later surface as a stale change.
	for path := range excluded {
		delete(st.pending, path)
		if val, ok := cur[path]; ok {
			st.baseline[path] = val
		} else {
			delete(st.baseline, path)
		}
	}
	st.volatile = nowVolatile

	// Next, resolve candidates that were already pending.
	pendingPaths := make([]string, 0, len(st.pending))
	for path := range st.pending {
		if !excluded[path] {
			pendingPaths = append(pendingPaths, path)
		}
	}
	sort.Strings(pendingPaths)
	for _, path := range pendingPaths {
		p := st.pending[path]
		curVal, curPresent := cur[path]
		switch {
		case sameState(p.candidatePresent, p.candidate, curPresent, curVal):
			p.observations++
			if p.observations >= e.opts.Confirmations {
				appendConfirmed(&res.Changes, st.baseline, path, p, seq)
				delete(st.pending, path)
			}
		case sameState(p.baselinePresent, p.baseline, curPresent, curVal):
			res.Flakes = append(res.Flakes, makeFlake(path, FlakeReverted, p, curVal, curPresent, seq))
			delete(st.pending, path)
		default:
			res.Flakes = append(res.Flakes, makeFlake(path, FlakeSuperseded, p, curVal, curPresent, seq))
			e.startCandidate(st, &res, path, curVal, curPresent, seq)
		}
	}

	// Then start candidates for baseline paths that now differ.
	newPaths := unionKeys(st.baseline, cur)
	for _, path := range newPaths {
		if excluded[path] {
			continue
		}
		if _, ok := st.pending[path]; ok {
			continue
		}
		curVal, curPresent := cur[path]
		baseVal, basePresent := st.baseline[path]
		if sameState(basePresent, baseVal, curPresent, curVal) {
			continue
		}
		e.startCandidate(st, &res, path, curVal, curPresent, seq)
	}

	st.lastValues = cloneMap(cur)

	// Deterministic result ordering.
	sort.Slice(res.Changes, func(i, j int) bool { return res.Changes[i].Path < res.Changes[j].Path })
	sort.Slice(res.Flakes, func(i, j int) bool { return res.Flakes[i].Path < res.Flakes[j].Path })
	pendingKeys := make([]string, 0, len(st.pending))
	for path := range st.pending {
		pendingKeys = append(pendingKeys, path)
	}
	sort.Strings(pendingKeys)
	for _, path := range pendingKeys {
		p := st.pending[path]
		pc := PendingChange{
			Path:         path,
			Kind:         p.kind,
			Observations: p.observations,
			FirstSeenSeq: p.firstSeenSeq,
		}
		if p.candidatePresent {
			pc.Candidate = cloneRaw(p.candidate)
		}
		res.Pending = append(res.Pending, pc)
	}
	volatileKeys := make([]string, 0, len(nowVolatile))
	for path := range nowVolatile {
		volatileKeys = append(volatileKeys, path)
	}
	sort.Strings(volatileKeys)
	for _, path := range volatileKeys {
		res.Volatile = append(res.Volatile, VolatilePath{
			Path:        path,
			Transitions: len(st.transitions[path]),
			Window:      window,
		})
	}
	return res, nil
}

func (e *Engine) trackTransitions(st *assetState, cur map[string]json.RawMessage, seq int64) error {
	paths := unionKeys(st.lastValues, cur)
	for _, path := range paths {
		lastVal, lastPresent := st.lastValues[path]
		curVal, curPresent := cur[path]
		if sameState(lastPresent, lastVal, curPresent, curVal) {
			continue
		}
		st.transitions[path] = append(st.transitions[path], seq)
	}
	minSeq := seq - int64(e.opts.VolatilityWindow)
	for path, seqs := range st.transitions {
		kept := seqs[:0]
		for _, s := range seqs {
			if s > minSeq {
				kept = append(kept, s)
			}
		}
		if len(kept) == 0 {
			delete(st.transitions, path)
		} else {
			st.transitions[path] = kept
		}
	}
	return nil
}

func (e *Engine) startCandidate(st *assetState, res *Result, path string, curVal json.RawMessage, curPresent bool, seq int64) {
	baseVal, basePresent := st.baseline[path]
	p := &pendingChange{
		kind:             changeKind(basePresent, curPresent),
		baseline:         cloneRaw(baseVal),
		baselinePresent:  basePresent,
		candidate:        cloneRaw(curVal),
		candidatePresent: curPresent,
		observations:     1,
		firstSeenSeq:     seq,
	}
	if e.opts.Confirmations <= 1 {
		appendConfirmed(&res.Changes, st.baseline, path, p, seq)
		return
	}
	st.pending[path] = p
}

func appendConfirmed(changes *[]Change, baseline map[string]json.RawMessage, path string, p *pendingChange, seq int64) {
	c := Change{
		Path:           path,
		Kind:           p.kind,
		FirstSeenSeq:   p.firstSeenSeq,
		ConfirmedAtSeq: seq,
	}
	if p.baselinePresent {
		c.OldValue = cloneRaw(p.baseline)
	}
	if p.candidatePresent {
		c.NewValue = cloneRaw(p.candidate)
	}
	*changes = append(*changes, c)
	if p.candidatePresent {
		baseline[path] = cloneRaw(p.candidate)
	} else {
		delete(baseline, path)
	}
}

func makeFlake(path, reason string, p *pendingChange, observed json.RawMessage, observedPresent bool, seq int64) Flake {
	f := Flake{
		Path:             path,
		Reason:           reason,
		BaselinePresent:  p.baselinePresent,
		TransientPresent: p.candidatePresent,
		ObservedPresent:  observedPresent,
		FirstSeenSeq:     p.firstSeenSeq,
		ResolvedSeq:      seq,
	}
	if p.baselinePresent {
		f.Baseline = cloneRaw(p.baseline)
	}
	if p.candidatePresent {
		f.Transient = cloneRaw(p.candidate)
	}
	if observedPresent {
		f.Observed = cloneRaw(observed)
	}
	return f
}

func changeKind(beforePresent, afterPresent bool) Kind {
	switch {
	case !beforePresent && afterPresent:
		return KindAdded
	case beforePresent && !afterPresent:
		return KindRemoved
	default:
		return KindModified
	}
}

func sameState(aPresent bool, a json.RawMessage, bPresent bool, b json.RawMessage) bool {
	if aPresent != bPresent {
		return false
	}
	if !aPresent {
		return true
	}
	return bytes.Equal(a, b)
}

func cloneRaw(raw json.RawMessage) json.RawMessage {
	if raw == nil {
		return nil
	}
	return append(json.RawMessage(nil), raw...)
}

func cloneMap(in map[string]json.RawMessage) map[string]json.RawMessage {
	out := make(map[string]json.RawMessage, len(in))
	for k, v := range in {
		out[k] = cloneRaw(v)
	}
	return out
}

func unionKeys(a, b map[string]json.RawMessage) []string {
	seen := make(map[string]struct{}, len(a)+len(b))
	for k := range a {
		seen[k] = struct{}{}
	}
	for k := range b {
		seen[k] = struct{}{}
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
