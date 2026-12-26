package scopegate

import (
	"sync"
	"time"
)

type rateKey struct {
	manifestID string
	host       string
}

// RateDecision is the outcome of an atomic per-host + total rate check.
type RateDecision struct {
	Allowed    bool
	Bucket     string // "host", "total", or "" when allowed
	RetryAfter time.Duration
}

// Limiter implements smooth GCRA-style rate limiting (burst = 1) for both
// max_rps_per_host and max_total_rps. The per-host key is always
// (scope_manifest_id, canonical_hostname); callers must pass canonical hosts.
type Limiter struct {
	mu      sync.Mutex
	perHost map[rateKey]time.Time
	total   map[string]time.Time
}

func NewLimiter() *Limiter {
	return &Limiter{
		perHost: make(map[rateKey]time.Time),
		total:   make(map[string]time.Time),
	}
}

func intervalFor(rps float64) time.Duration {
	if rps <= 0 {
		return time.Duration(1<<63 - 1)
	}
	d := time.Duration(float64(time.Second) / rps)
	if d < time.Nanosecond {
		d = time.Nanosecond
	}
	return d
}

// Allow atomically checks and reserves one slot at time now. No slot is
// consumed when either bucket denies the request.
func (l *Limiter) Allow(manifestID, canonicalHost string, perHostRPS, totalRPS float64, now time.Time) RateDecision {
	l.mu.Lock()
	defer l.mu.Unlock()

	hostKey := rateKey{manifestID: manifestID, host: canonicalHost}
	hostNext := l.perHost[hostKey]
	if hostNext.After(now) {
		return RateDecision{Allowed: false, Bucket: "host", RetryAfter: hostNext.Sub(now)}
	}
	totalNext := l.total[manifestID]
	if totalNext.After(now) {
		return RateDecision{Allowed: false, Bucket: "total", RetryAfter: totalNext.Sub(now)}
	}
	l.perHost[hostKey] = now.Add(intervalFor(perHostRPS))
	l.total[manifestID] = now.Add(intervalFor(totalRPS))
	return RateDecision{Allowed: true}
}

// ConcurrencyLimiter is a non-blocking, atomic per-host + total concurrency
// gate. TryAcquire returns a release function that is safe to call multiple
// times.
type ConcurrencyLimiter struct {
	mu      sync.Mutex
	perHost map[rateKey]int
	total   map[string]int
}

func NewConcurrencyLimiter() *ConcurrencyLimiter {
	return &ConcurrencyLimiter{
		perHost: make(map[rateKey]int),
		total:   make(map[string]int),
	}
}

func (c *ConcurrencyLimiter) TryAcquire(manifestID, canonicalHost string, maxPerHost, maxTotal int) (func(), bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	key := rateKey{manifestID: manifestID, host: canonicalHost}
	if maxPerHost <= 0 || maxTotal <= 0 {
		return nil, false
	}
	if c.perHost[key] >= maxPerHost || c.total[manifestID] >= maxTotal {
		return nil, false
	}
	c.perHost[key]++
	c.total[manifestID]++
	var once sync.Once
	release := func() {
		once.Do(func() {
			c.mu.Lock()
			defer c.mu.Unlock()
			if c.perHost[key] > 0 {
				c.perHost[key]--
				if c.perHost[key] == 0 {
					delete(c.perHost, key)
				}
			}
			if c.total[manifestID] > 0 {
				c.total[manifestID]--
				if c.total[manifestID] == 0 {
					delete(c.total, manifestID)
				}
			}
		})
	}
	return release, true
}
