package prober

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestBreakerSustainedWindowAndCooldownEscalation(t *testing.T) {
	t0 := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	now := t0
	b := NewBreaker(BreakerOptions{Now: func() time.Time { return now }})

	// Fresh keys are closed and allowed.
	if a := b.Allow("mf1", "example.com"); !a.Allowed || a.HalfOpen || a.State != StateClosed {
		t.Fatalf("fresh Allow = %+v", a)
	}
	if st := b.State("mf1", "example.com"); st != StateClosed {
		t.Fatalf("fresh State = %q", st)
	}

	// First 429 starts the sustained window but does not open yet.
	if r := b.Record("mf1", "example.com", 429); r.Opened || r.Closed || r.State != StateClosed {
		t.Fatalf("first 429 Record = %+v", r)
	}
	now = t0.Add(9*time.Minute + 59*time.Second)
	if r := b.Record("mf1", "example.com", 403); r.Opened || r.State != StateClosed {
		t.Fatalf("just-before-window Record = %+v", r)
	}

	// At the sustain window boundary the breaker opens with the first cooldown (30m).
	now = t0.Add(10 * time.Minute)
	if r := b.Record("mf1", "example.com", 429); !r.Opened || r.State != StateOpen {
		t.Fatalf("window-elapsed Record = %+v", r)
	}
	if st := b.State("mf1", "example.com"); st != StateOpen {
		t.Fatalf("State after open = %q", st)
	}
	now = t0.Add(10*time.Minute + time.Second)
	a := b.Allow("mf1", "example.com")
	if a.Allowed || a.State != StateOpen || a.RetryAfter != 30*time.Minute-time.Second {
		t.Fatalf("Allow while open = %+v", a)
	}

	// A blocked response while already open (no half-open probe reserved) must
	// not escalate the cooldown.
	if r := b.Record("mf1", "example.com", 429); r.Opened || r.State != StateOpen {
		t.Fatalf("blocked while open Record = %+v", r)
	}
	if a2 := b.Allow("mf1", "example.com"); a2.RetryAfter != 30*time.Minute-time.Second {
		t.Fatalf("cooldown changed without half-open probe: %+v", a2)
	}

	// Cooldown elapsed: exactly one half-open probe is allowed.
	openUntil := t0.Add(40 * time.Minute)
	now = openUntil
	a = b.Allow("mf1", "example.com")
	if !a.Allowed || !a.HalfOpen || a.State != StateHalfOpen {
		t.Fatalf("first half-open Allow = %+v", a)
	}
	if a = b.Allow("mf1", "example.com"); a.Allowed || a.HalfOpen || a.State != StateHalfOpen {
		t.Fatalf("second concurrent half-open Allow = %+v", a)
	}
	if st := b.State("mf1", "example.com"); st != StateHalfOpen {
		t.Fatalf("State during half-open = %q", st)
	}

	// Failed half-open probe (429) escalates 30m -> 2h.
	if r := b.Record("mf1", "example.com", 429); r.Opened || r.Closed || r.State != StateOpen {
		t.Fatalf("failed half-open Record = %+v", r)
	}
	if a = b.Allow("mf1", "example.com"); a.Allowed || a.RetryAfter != 2*time.Hour {
		t.Fatalf("Allow after escalation #1 = %+v", a)
	}
	now = now.Add(2*time.Hour - time.Second)
	if a = b.Allow("mf1", "example.com"); a.Allowed || a.RetryAfter != time.Second {
		t.Fatalf("Allow 1s before escalation #1 expiry = %+v", a)
	}

	// Half-open probe with 5xx also counts as failure: escalates 2h -> 12h.
	now = openUntil.Add(2 * time.Hour)
	if a = b.Allow("mf1", "example.com"); !a.Allowed || !a.HalfOpen {
		t.Fatalf("half-open Allow #2 = %+v", a)
	}
	if r := b.Record("mf1", "example.com", 503); r.Closed || r.State != StateOpen {
		t.Fatalf("5xx half-open Record = %+v", r)
	}
	if a = b.Allow("mf1", "example.com"); a.Allowed || a.RetryAfter != 12*time.Hour {
		t.Fatalf("Allow after escalation #2 = %+v", a)
	}

	// Half-open probe with 403 keeps the maximum 12h cooldown (no overflow index).
	now = openUntil.Add(2*time.Hour + 12*time.Hour)
	if a = b.Allow("mf1", "example.com"); !a.Allowed || !a.HalfOpen {
		t.Fatalf("half-open Allow #3 = %+v", a)
	}
	if r := b.Record("mf1", "example.com", 403); r.Closed || r.State != StateOpen {
		t.Fatalf("403 half-open Record = %+v", r)
	}
	if a = b.Allow("mf1", "example.com"); a.Allowed || a.RetryAfter != 12*time.Hour {
		t.Fatalf("Allow after escalation #3 = %+v", a)
	}

	// Half-open probe with a healthy response closes and resets cooldown index.
	now = openUntil.Add(2*time.Hour + 12*time.Hour + 12*time.Hour)
	if a = b.Allow("mf1", "example.com"); !a.Allowed || !a.HalfOpen {
		t.Fatalf("half-open Allow #4 = %+v", a)
	}
	if r := b.Record("mf1", "example.com", 200); !r.Closed || r.State != StateClosed {
		t.Fatalf("healthy half-open Record = %+v", r)
	}
	if st := b.State("mf1", "example.com"); st != StateClosed {
		t.Fatalf("State after close = %q", st)
	}
	if a = b.Allow("mf1", "example.com"); !a.Allowed || a.HalfOpen || a.State != StateClosed {
		t.Fatalf("Allow after close = %+v", a)
	}

	// Reopening starts again at the first cooldown (30m).
	if r := b.Record("mf1", "example.com", 429); r.Opened {
		t.Fatalf("reopen first 429 = %+v", r)
	}
	now = now.Add(10 * time.Minute)
	if r := b.Record("mf1", "example.com", 403); !r.Opened || r.State != StateOpen {
		t.Fatalf("reopen second window Record = %+v", r)
	}
	if a = b.Allow("mf1", "example.com"); a.Allowed || a.RetryAfter != 30*time.Minute {
		t.Fatalf("Allow after reopen = %+v", a)
	}
}

func TestBreakerHalfOpenNonHealthyNonBlockedEscalates(t *testing.T) {
	t0 := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	now := t0
	b := NewBreaker(BreakerOptions{Now: func() time.Time { return now }})
	b.Record("mf", "host.example", 429)
	now = t0.Add(10 * time.Minute)
	if r := b.Record("mf", "host.example", 429); !r.Opened {
		t.Fatalf("expected open, got %+v", r)
	}
	now = t0.Add(40 * time.Minute)
	if a := b.Allow("mf", "host.example"); !a.Allowed || !a.HalfOpen {
		t.Fatalf("expected half-open allow, got %+v", a)
	}
	// A 404 is neither healthy (2xx/3xx) nor a rate-limit block; the half-open
	// probe must not leak, so the breaker reopens with the next cooldown.
	if r := b.Record("mf", "host.example", 404); r.Closed || r.State != StateOpen {
		t.Fatalf("404 half-open Record = %+v", r)
	}
	if a := b.Allow("mf", "host.example"); a.Allowed || a.RetryAfter != 2*time.Hour {
		t.Fatalf("expected escalated reopen, got %+v", a)
	}
	// Transport error (status 0) after a half-open reserve also reopens escalated.
	now = now.Add(2 * time.Hour)
	if a := b.Allow("mf", "host.example"); !a.Allowed || !a.HalfOpen {
		t.Fatalf("expected half-open allow #2, got %+v", a)
	}
	if r := b.Record("mf", "host.example", 0); r.Closed || r.State != StateOpen {
		t.Fatalf("transport-error half-open Record = %+v", r)
	}
	if a := b.Allow("mf", "host.example"); a.Allowed || a.RetryAfter != 12*time.Hour {
		t.Fatalf("expected 12h escalation, got %+v", a)
	}
	// A 302 is healthy and closes on the next half-open success.
	now = now.Add(12 * time.Hour)
	if a := b.Allow("mf", "host.example"); !a.Allowed || !a.HalfOpen {
		t.Fatalf("expected half-open allow #3, got %+v", a)
	}
	if r := b.Record("mf", "host.example", 302); !r.Closed || r.State != StateClosed {
		t.Fatalf("302 half-open Record = %+v", r)
	}
}

func TestBreakerNonBlockedResponseResetsSustainedWindow(t *testing.T) {
	t0 := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	now := t0
	b := NewBreaker(BreakerOptions{Now: func() time.Time { return now }})

	if r := b.Record("mf", "example.com", 429); r.Opened {
		t.Fatalf("first 429 opened: %+v", r)
	}
	now = t0.Add(9 * time.Minute)
	// Any non-429/403 response (including 200, 500, or transport error) resets
	// the sustained window.
	if r := b.Record("mf", "example.com", 200); r.Opened || r.State != StateClosed {
		t.Fatalf("healthy reset: %+v", r)
	}
	now = t0.Add(10 * time.Minute)
	if r := b.Record("mf", "example.com", 403); r.Opened {
		t.Fatalf("403 started new window but opened early: %+v", r)
	}
	now = t0.Add(19*time.Minute + 59*time.Second)
	if r := b.Record("mf", "example.com", 403); r.Opened {
		t.Fatalf("403 just before new window opened early: %+v", r)
	}
	now = t0.Add(20 * time.Minute)
	if r := b.Record("mf", "example.com", 403); !r.Opened || r.State != StateOpen {
		t.Fatalf("403 after full new window = %+v", r)
	}

	// Transport error (0) similarly resets a pending window on another key.
	if r := b.Record("mf", "other.example", 429); r.Opened {
		t.Fatal("unexpected open")
	}
	now = now.Add(5 * time.Minute)
	if r := b.Record("mf", "other.example", 0); r.Opened {
		t.Fatal("transport error opened breaker")
	}
	now = now.Add(5 * time.Minute)
	if r := b.Record("mf", "other.example", 429); r.Opened {
		t.Fatalf("window was not reset by transport error: %+v", r)
	}
}

func TestBreakerIsolationAndCustomOptions(t *testing.T) {
	t0 := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	now := t0
	b := NewBreaker(BreakerOptions{
		SustainWindow: time.Second,
		Cooldowns:     []time.Duration{2 * time.Second, 5 * time.Second},
		Now:           func() time.Time { return now },
	})
	b.Record("mf1", "example.com", 429)
	now = t0.Add(time.Second)
	if r := b.Record("mf1", "example.com", 429); !r.Opened {
		t.Fatalf("custom sustain window did not open: %+v", r)
	}
	// Other host in the same manifest and same host in another manifest are isolated.
	for _, tc := range []struct{ mf, host string }{{"mf1", "other.example.com"}, {"mf2", "example.com"}} {
		if a := b.Allow(tc.mf, tc.host); !a.Allowed || a.State != StateClosed {
			t.Fatalf("Allow(%s,%s) = %+v, want allowed closed", tc.mf, tc.host, a)
		}
	}
	// Custom first cooldown is 2s.
	if a := b.Allow("mf1", "example.com"); a.Allowed || a.RetryAfter != 2*time.Second {
		t.Fatalf("custom cooldown Allow = %+v", a)
	}
	now = t0.Add(3 * time.Second)
	if a := b.Allow("mf1", "example.com"); !a.Allowed || !a.HalfOpen {
		t.Fatalf("custom half-open Allow = %+v", a)
	}
	b.Record("mf1", "example.com", 429)
	if a := b.Allow("mf1", "example.com"); a.Allowed || a.RetryAfter != 5*time.Second {
		t.Fatalf("custom second cooldown Allow = %+v", a)
	}
	// Capped at last custom cooldown.
	now = t0.Add(8 * time.Second)
	if a := b.Allow("mf1", "example.com"); !a.Allowed || !a.HalfOpen {
		t.Fatalf("custom half-open Allow #2 = %+v", a)
	}
	b.Record("mf1", "example.com", 403)
	if a := b.Allow("mf1", "example.com"); a.Allowed || a.RetryAfter != 5*time.Second {
		t.Fatalf("custom capped cooldown Allow = %+v", a)
	}
	// Unknown key state is closed.
	if st := b.State("nope", "nope"); st != StateClosed {
		t.Fatalf("unknown State = %q", st)
	}
}

func TestBreakerHalfOpenSlotIsExclusiveUnderConcurrency(t *testing.T) {
	t0 := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	now := t0
	b := NewBreaker(BreakerOptions{Now: func() time.Time { return now }})
	b.Record("mf", "example.com", 429)
	now = t0.Add(10 * time.Minute)
	b.Record("mf", "example.com", 429)
	now = t0.Add(40 * time.Minute)

	const goroutines = 64
	var wg sync.WaitGroup
	var allowed, halfOpen atomic.Int32
	start := make(chan struct{})
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			a := b.Allow("mf", "example.com")
			if a.Allowed {
				allowed.Add(1)
			}
			if a.HalfOpen {
				halfOpen.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()
	if allowed.Load() != 1 || halfOpen.Load() != 1 {
		t.Fatalf("half-open reservations: allowed=%d half_open=%d, want 1/1", allowed.Load(), halfOpen.Load())
	}
}
