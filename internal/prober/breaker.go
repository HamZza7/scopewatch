// Package prober contains scope-gated, resource-bounded HTTP collectors and
// the deterministic 429/403 circuit breaker.
package prober

import (
	"sync"
	"time"
)

const (
	StateClosed   = "closed"
	StateOpen     = "open"
	StateHalfOpen = "half_open"
)

var defaultCooldowns = []time.Duration{30 * time.Minute, 2 * time.Hour, 12 * time.Hour}

// BreakerOptions configures a CircuitBreaker. Zero values receive safe defaults.
type BreakerOptions struct {
	SustainWindow time.Duration
	Cooldowns     []time.Duration
	Now           func() time.Time
}

// AllowResult tells the caller whether a probe may be sent.
type AllowResult struct {
	Allowed    bool
	HalfOpen   bool
	RetryAfter time.Duration
	State      string
}

// RecordResult reports a state transition caused by one response.
type RecordResult struct {
	Opened bool
	Closed bool
	State  string
}

type breakerKey struct {
	manifestID string
	host       string
}

type breakerState struct {
	firstBlockedAt time.Time // start of current continuous 429/403 window
	open           bool
	openUntil      time.Time
	cooldownIdx    int
	halfOpen       bool // exactly one half-open probe may be in flight
}

// CircuitBreaker opens after sustained 429/403 responses for SustainWindow.
// While open it fails closed; after cooldown it permits one half-open probe.
// A failed half-open probe escalates cooldown through 30m -> 2h -> 12h.
type CircuitBreaker struct {
	mu            sync.Mutex
	sustainWindow time.Duration
	cooldowns     []time.Duration
	now           func() time.Time
	states        map[breakerKey]*breakerState
}

func NewBreaker(opts BreakerOptions) *CircuitBreaker {
	sw := opts.SustainWindow
	if sw <= 0 {
		sw = 10 * time.Minute
	}
	cd := append([]time.Duration(nil), opts.Cooldowns...)
	if len(cd) == 0 {
		cd = append([]time.Duration(nil), defaultCooldowns...)
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	return &CircuitBreaker{
		sustainWindow: sw,
		cooldowns:     cd,
		now:           now,
		states:        make(map[breakerKey]*breakerState),
	}
}

// Allow checks whether a request to (manifest_id, canonical_hostname) may be
// sent now. It reserves the single half-open probe slot when appropriate.
func (b *CircuitBreaker) Allow(manifestID, canonicalHost string) AllowResult {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	key := breakerKey{manifestID: manifestID, host: canonicalHost}
	st, ok := b.states[key]
	if !ok || !st.open {
		return AllowResult{Allowed: true, State: StateClosed}
	}
	if now.Before(st.openUntil) {
		return AllowResult{
			Allowed:    false,
			RetryAfter: st.openUntil.Sub(now),
			State:      StateOpen,
		}
	}
	if st.halfOpen {
		return AllowResult{Allowed: false, State: StateHalfOpen}
	}
	st.halfOpen = true
	return AllowResult{Allowed: true, HalfOpen: true, State: StateHalfOpen}
}

// Record feeds one observed outcome into the breaker. status=0 represents a
// transport error (no HTTP response).
func (b *CircuitBreaker) Record(manifestID, canonicalHost string, status int) RecordResult {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	key := breakerKey{manifestID: manifestID, host: canonicalHost}
	st := b.states[key]
	if st == nil {
		st = &breakerState{}
		b.states[key] = st
	}
	blocked := status == 429 || status == 403
	healthy := status >= 200 && status < 400

	if blocked {
		if st.open {
			if !st.halfOpen {
				return RecordResult{State: StateOpen}
			}
			// The half-open probe got 429/403: reopen and escalate cooldown
			// through 30m -> 2h -> 12h.
			st.halfOpen = false
			if st.cooldownIdx < len(b.cooldowns)-1 {
				st.cooldownIdx++
			}
			st.openUntil = now.Add(b.cooldowns[st.cooldownIdx])
			return RecordResult{State: StateOpen}
		}
		if st.firstBlockedAt.IsZero() {
			st.firstBlockedAt = now
			return RecordResult{State: StateClosed}
		}
		if now.Sub(st.firstBlockedAt) >= b.sustainWindow {
			st.open = true
			st.halfOpen = false
			st.cooldownIdx = 0
			st.openUntil = now.Add(b.cooldowns[0])
			st.firstBlockedAt = time.Time{}
			return RecordResult{Opened: true, State: StateOpen}
		}
		return RecordResult{State: StateClosed}
	}

	if st.open {
		if st.halfOpen {
			st.halfOpen = false
			if healthy {
				st.open = false
				st.openUntil = time.Time{}
				st.cooldownIdx = 0
				st.firstBlockedAt = time.Time{}
				return RecordResult{Closed: true, State: StateClosed}
			}
			// Half-open probe got a non-healthy, non-429/403 response (e.g. 5xx
			// or transport error): stay open and escalate cooldown.
			if st.cooldownIdx < len(b.cooldowns)-1 {
				st.cooldownIdx++
			}
			st.openUntil = now.Add(b.cooldowns[st.cooldownIdx])
			return RecordResult{State: StateOpen}
		}
		return RecordResult{State: StateOpen}
	}

	// A non-429/403 response breaks any pending sustained-block window.
	if !st.firstBlockedAt.IsZero() {
		st.firstBlockedAt = time.Time{}
	}
	return RecordResult{State: StateClosed}
}

// State returns the current breaker state label without mutating state.
func (b *CircuitBreaker) State(manifestID, canonicalHost string) string {
	b.mu.Lock()
	defer b.mu.Unlock()
	st := b.states[breakerKey{manifestID: manifestID, host: canonicalHost}]
	if st == nil || !st.open {
		return StateClosed
	}
	if st.halfOpen {
		return StateHalfOpen
	}
	return StateOpen
}
