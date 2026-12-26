package core

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"go.opentelemetry.io/otel/trace"

	"github.com/hamzza7/scopewatch/internal/observability"
	"github.com/hamzza7/scopewatch/internal/prober"
	"github.com/hamzza7/scopewatch/internal/scopegate"
)

var (
	// ErrManifestNotFound reports an unknown manifest_id or tenant_id.
	ErrManifestNotFound = errors.New("manifest not found")
	// ErrManifestAmbiguous reports that manifest_id is required to choose
	// between multiple active manifests.
	ErrManifestAmbiguous = errors.New("manifest is ambiguous")
	// ErrManifestSequenceRegressed reports that a manifest file's sequence is
	// not strictly greater than the highest sequence ever accepted for that
	// manifest_id in this process, i.e. the file was replaced with an older
	// (possibly revoked) signed envelope.
	ErrManifestSequenceRegressed = errors.New("scopegate: manifest sequence regressed")
)

// breakerRegistry keeps one CircuitBreaker per manifest_id alive across
// manifest reloads. Without this, every reload (including a simple key
// rotation) would silently reset every host's breaker to closed, erasing a
// cooldown imposed moments earlier because of sustained 429/403 responses.
type breakerRegistry struct {
	mu       sync.Mutex
	breakers map[string]*prober.CircuitBreaker
	now      func() time.Time
}

func newBreakerRegistry(now func() time.Time) *breakerRegistry {
	return &breakerRegistry{breakers: make(map[string]*prober.CircuitBreaker), now: now}
}

func (r *breakerRegistry) get(manifestID string) *prober.CircuitBreaker {
	r.mu.Lock()
	defer r.mu.Unlock()
	if b, ok := r.breakers[manifestID]; ok {
		return b
	}
	b := prober.NewBreaker(prober.BreakerOptions{Now: r.now})
	r.breakers[manifestID] = b
	return b
}

// prune drops breakers for manifest_ids no longer present in the active set,
// so a permanently retired manifest does not leak memory forever.
func (r *breakerRegistry) prune(keep map[string]struct{}) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for id := range r.breakers {
		if _, ok := keep[id]; !ok {
			delete(r.breakers, id)
		}
	}
}

// sequenceGuard enforces that a manifest_id's sequence number only ever
// increases across loads in this process, so an operator (or an attacker who
// can write to the manifests directory) cannot silently roll a tenant back to
// an earlier, more permissive or already-revoked scope by dropping an old
// signed envelope back into place. The signature alone cannot prevent this:
// an old envelope is still validly signed.
type sequenceGuard struct {
	mu   sync.Mutex
	last map[string]int64
}

func newSequenceGuard() *sequenceGuard {
	return &sequenceGuard{last: make(map[string]int64)}
}

// check reports whether seq may be accepted for manifestID, given everything
// accepted so far; it does not record seq. Re-loading the exact same
// sequence (e.g. an unrelated reload re-reading an unchanged file) is fine;
// only a strictly lower sequence than one already accepted is a rollback.
func (g *sequenceGuard) check(manifestID string, seq int64) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if last, ok := g.last[manifestID]; ok && seq < last {
		return fmt.Errorf("%w: manifest_id=%s sequence=%d highest_seen=%d", ErrManifestSequenceRegressed, manifestID, seq, last)
	}
	return nil
}

// commit records seq as accepted for manifestID. Call only after every other
// validation for this load attempt has succeeded, so a rejected load never
// consumes a higher sequence number the file does not deserve.
func (g *sequenceGuard) commit(manifestID string, seq int64) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if last, ok := g.last[manifestID]; !ok || seq > last {
		g.last[manifestID] = seq
	}
}

// ManifestInfo is the public, non-secret view of one loaded manifest.
type ManifestInfo struct {
	ManifestID   string           `json:"manifest_id"`
	TenantID     string           `json:"tenant_id"`
	Sequence     int64            `json:"sequence"`
	ManifestHash string           `json:"manifest_hash"`
	KeyID        string           `json:"key_id"`
	NotBefore    time.Time        `json:"not_before"`
	ExpiresAt    time.Time        `json:"expires_at"`
	Scope        scopegate.Scope  `json:"scope"`
	Limits       scopegate.Limits `json:"limits"`
	File         string           `json:"file,omitempty"`
}

// ManifestSummary describes one manifest load or reload.
type ManifestSummary struct {
	Manifests []ManifestInfo `json:"manifests"`
	LoadedAt  time.Time      `json:"loaded_at"`
	Skipped   []string       `json:"skipped,omitempty"`
}

type manifestRuntime struct {
	verified *scopegate.VerifiedManifest
	gate     *scopegate.Gate
	prober   *prober.Prober
	file     string
	// resolver is the same DNS resolver used to authorize this manifest's
	// own connections (pinned, hard-deny-checked). Active subdomain
	// discovery reuses it rather than constructing its own, so a discovered
	// candidate is resolved exactly the way a real probe would resolve it.
	resolver scopegate.Resolver
}

type manifestSource struct {
	pubKeysDir    string
	manifestsDir  string
	manifestFiles []string
	limiter       *scopegate.Limiter
	audit         scopegate.DecisionSink
	metrics       *observability.Metrics
	tracer        trace.Tracer
	resolver      scopegate.Resolver
	proberCfg     prober.Config
	now           func() time.Time
	log           *slog.Logger
	breakers      *breakerRegistry
	sequences     *sequenceGuard
}

type manifestSet struct {
	byID     map[string]*manifestRuntime
	byTenant map[string][]*manifestRuntime
	files    []string
	loadedAt time.Time
	skipped  []string
}

// loadPublicKeys reads <key_id>.pub files from dir. Files contain a base64
// (or raw) Ed25519 public key, matching asm-scopectl keygen output.
func loadPublicKeys(dir string) (scopegate.StaticKeyResolver, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read public keys dir %s: %w", dir, err)
	}
	out := scopegate.StaticKeyResolver{}
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".pub") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, ent.Name()))
		if err != nil {
			return nil, fmt.Errorf("read public key %s: %w", ent.Name(), err)
		}
		keyBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
		if err != nil {
			keyBytes = raw
		}
		if len(keyBytes) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("public key %s: invalid Ed25519 key length %d", ent.Name(), len(keyBytes))
		}
		keyID := strings.TrimSuffix(ent.Name(), ".pub")
		out[keyID] = ed25519.PublicKey(append([]byte(nil), keyBytes...))
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no *.pub keys found in %s", dir)
	}
	return out, nil
}

// manifestFileList returns the sorted, de-duplicated list of signed manifest
// files. A directory contributes every *.json file; explicit files are always
// included even if they have another extension.
func manifestFileList(dir string, explicit []string) ([]string, error) {
	seen := make(map[string]struct{})
	var files []string
	add := func(path string) {
		cleaned := filepath.Clean(path)
		if _, ok := seen[cleaned]; ok {
			return
		}
		seen[cleaned] = struct{}{}
		files = append(files, cleaned)
	}
	if dir != "" {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return nil, fmt.Errorf("read manifests dir %s: %w", dir, err)
		}
		for _, ent := range entries {
			if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".json") {
				continue
			}
			add(filepath.Join(dir, ent.Name()))
		}
	}
	for _, f := range explicit {
		add(f)
	}
	if len(files) == 0 {
		return nil, errors.New("no signed manifest files found (set ASM_MANIFESTS_DIR or ASM_MANIFESTS)")
	}
	sort.Strings(files)
	return files, nil
}

func loadManifestSet(src manifestSource, now time.Time) (*manifestSet, ManifestSummary, error) {
	resolver, err := loadPublicKeys(src.pubKeysDir)
	if err != nil {
		return nil, ManifestSummary{}, err
	}
	files, err := manifestFileList(src.manifestsDir, src.manifestFiles)
	if err != nil {
		return nil, ManifestSummary{}, err
	}
	set := &manifestSet{
		byID:     make(map[string]*manifestRuntime, len(files)),
		byTenant: make(map[string][]*manifestRuntime),
		files:    files,
		loadedAt: now,
	}
	seenFiles := make(map[string]string, len(files))
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			return nil, ManifestSummary{}, fmt.Errorf("manifest %s: %w", file, err)
		}
		vm, err := scopegate.VerifyEnvelope(raw, resolver, now)
		if err != nil {
			// Expired or not-yet-valid manifests are skipped so a directory
			// can retain old envelopes during rotation. Every other failure
			// (bad signature, unknown key, malformed JSON) rejects the load.
			if errors.Is(err, scopegate.ErrManifestExpired) || errors.Is(err, scopegate.ErrManifestNotYet) {
				set.skipped = append(set.skipped, fmt.Sprintf("%s: %v", filepath.Base(file), err))
				continue
			}
			return nil, ManifestSummary{}, fmt.Errorf("manifest %s: %w", file, err)
		}
		id := vm.Manifest.ManifestID
		if prev, dup := seenFiles[id]; dup {
			return nil, ManifestSummary{}, fmt.Errorf("duplicate manifest_id %q in %s and %s", id, prev, file)
		}
		seenFiles[id] = file
		if src.sequences != nil {
			if err := src.sequences.check(id, vm.Manifest.Sequence); err != nil {
				return nil, ManifestSummary{}, fmt.Errorf("manifest %s: %w", file, err)
			}
		}
		gate, err := scopegate.NewGate(vm, scopegate.GateOptions{
			Resolver: src.resolver,
			Limiter:  src.limiter,
			Now:      src.now,
			Audit:    src.audit,
			Metrics:  src.metrics,
			Tracer:   src.tracer,
		})
		if err != nil {
			return nil, ManifestSummary{}, fmt.Errorf("manifest %s: %w", file, err)
		}
		var breaker *prober.CircuitBreaker
		if src.breakers != nil {
			breaker = src.breakers.get(id)
		} else {
			breaker = prober.NewBreaker(prober.BreakerOptions{Now: src.now})
		}
		proberCfg := src.proberCfg
		if src.now != nil {
			proberCfg.Now = src.now
		}
		// max_session_duration_seconds bounds the wall-clock time one
		// authorized probing session (including redirect hops and rate-limit
		// waits) may run; it is a signed, per-manifest ceiling and always
		// wins over the service-wide default when it is tighter.
		if secs := vm.Manifest.Limits.MaxSessionDurationSeconds; secs > 0 {
			if sessionLimit := time.Duration(secs) * time.Second; proberCfg.TotalTimeout <= 0 || sessionLimit < proberCfg.TotalTimeout {
				proberCfg.TotalTimeout = sessionLimit
			}
		}
		p, err := prober.New(gate, breaker, proberCfg)
		if err != nil {
			return nil, ManifestSummary{}, fmt.Errorf("manifest %s: prober: %w", file, err)
		}
		rt := &manifestRuntime{verified: vm, gate: gate, prober: p, file: file, resolver: gate.Resolver()}
		set.byID[id] = rt
		set.byTenant[vm.Manifest.TenantID] = append(set.byTenant[vm.Manifest.TenantID], rt)
	}
	if len(set.byID) == 0 {
		msg := "no valid signed manifests found"
		if len(set.skipped) > 0 {
			msg += " (" + strings.Join(set.skipped, "; ") + ")"
		}
		return nil, ManifestSummary{}, errors.New(msg)
	}
	for tenant := range set.byTenant {
		sort.Slice(set.byTenant[tenant], func(i, j int) bool {
			return set.byTenant[tenant][i].verified.Manifest.ManifestID < set.byTenant[tenant][j].verified.Manifest.ManifestID
		})
	}
	// The whole directory loaded successfully: only now record sequences and
	// prune stale breakers, so a load that fails partway through (one bad
	// manifest in the directory) never advances the anti-rollback watermark
	// or drops a breaker for a manifest that is about to become active again.
	if src.sequences != nil {
		for id, rt := range set.byID {
			src.sequences.commit(id, rt.verified.Manifest.Sequence)
		}
	}
	if src.breakers != nil {
		keep := make(map[string]struct{}, len(set.byID))
		for id := range set.byID {
			keep[id] = struct{}{}
		}
		src.breakers.prune(keep)
	}
	return set, set.summary(), nil
}

func (s *manifestSet) summary() ManifestSummary {
	out := ManifestSummary{
		Manifests: make([]ManifestInfo, 0, len(s.byID)),
		LoadedAt:  s.loadedAt,
		Skipped:   append([]string(nil), s.skipped...),
	}
	for _, rt := range s.byID {
		m := rt.verified.Manifest
		out.Manifests = append(out.Manifests, ManifestInfo{
			ManifestID:   m.ManifestID,
			TenantID:     m.TenantID,
			Sequence:     m.Sequence,
			ManifestHash: rt.verified.ManifestHash,
			KeyID:        rt.verified.KeyID,
			NotBefore:    m.NotBefore.UTC(),
			ExpiresAt:    m.ExpiresAt.UTC(),
			Scope:        m.Scope,
			Limits:       m.Limits,
			File:         filepath.Base(rt.file),
		})
	}
	sort.Slice(out.Manifests, func(i, j int) bool {
		return out.Manifests[i].ManifestID < out.Manifests[j].ManifestID
	})
	return out
}

func (s *manifestSet) get(manifestID string) *manifestRuntime {
	if s == nil {
		return nil
	}
	return s.byID[strings.TrimSpace(manifestID)]
}

func (s *manifestSet) count() int {
	if s == nil {
		return 0
	}
	return len(s.byID)
}

// selectManifest resolves a scan's manifest by manifest_id and/or tenant_id.
// With exactly one loaded manifest, both fields may be omitted.
func (s *manifestSet) selectManifest(manifestID, tenantID string) (*manifestRuntime, error) {
	if s == nil {
		return nil, ErrManifestNotFound
	}
	manifestID = strings.TrimSpace(manifestID)
	tenantID = strings.TrimSpace(tenantID)
	if manifestID != "" {
		rt := s.byID[manifestID]
		if rt == nil {
			return nil, fmt.Errorf("%w: %s", ErrManifestNotFound, manifestID)
		}
		if tenantID != "" && tenantID != rt.verified.Manifest.TenantID {
			return nil, fmt.Errorf("%w: manifest %s belongs to a different tenant", ErrManifestNotFound, manifestID)
		}
		return rt, nil
	}
	if tenantID != "" {
		matches := s.byTenant[tenantID]
		switch len(matches) {
		case 0:
			return nil, fmt.Errorf("%w: tenant %s", ErrManifestNotFound, tenantID)
		case 1:
			return matches[0], nil
		default:
			ids := make([]string, 0, len(matches))
			for _, rt := range matches {
				ids = append(ids, rt.verified.Manifest.ManifestID)
			}
			return nil, fmt.Errorf("%w: tenant %s has multiple manifests (%s); specify manifest_id", ErrManifestAmbiguous, tenantID, strings.Join(ids, ", "))
		}
	}
	if len(s.byID) == 1 {
		for _, rt := range s.byID {
			return rt, nil
		}
	}
	return nil, fmt.Errorf("%w: multiple manifests are loaded; specify manifest_id or tenant_id", ErrManifestAmbiguous)
}

type manifestManager struct {
	src     manifestSource
	now     func() time.Time
	log     *slog.Logger
	mu      sync.RWMutex
	current *manifestSet
}

func newManifestManager(src manifestSource) (*manifestManager, error) {
	nowFn := src.now
	if nowFn == nil {
		nowFn = time.Now
	}
	src.now = nowFn
	if src.breakers == nil {
		src.breakers = newBreakerRegistry(nowFn)
	}
	if src.sequences == nil {
		src.sequences = newSequenceGuard()
	}
	m := &manifestManager{src: src, now: nowFn, log: src.log}
	set, summary, err := loadManifestSet(src, nowFn().UTC())
	if err != nil {
		return nil, err
	}
	m.current = set
	m.logSummary("initial", summary)
	return m, nil
}

func (m *manifestManager) logSummary(stage string, summary ManifestSummary) {
	if m.log == nil {
		return
	}
	for _, skipped := range summary.Skipped {
		m.log.Warn("manifest skipped", "stage", stage, "reason", skipped)
	}
	ids := make([]string, 0, len(summary.Manifests))
	for _, info := range summary.Manifests {
		ids = append(ids, info.ManifestID)
	}
	m.log.Info("manifests loaded", "stage", stage, "count", len(ids), "manifest_ids", ids, "skipped", len(summary.Skipped))
}

// reload atomically replaces the active manifest set. On any error the
// previous set stays active.
func (m *manifestManager) reload() (ManifestSummary, error) {
	set, summary, err := loadManifestSet(m.src, m.now().UTC())
	if err != nil {
		return ManifestSummary{}, err
	}
	m.mu.Lock()
	m.current = set
	m.mu.Unlock()
	m.logSummary("reload", summary)
	return summary, nil
}

func (m *manifestManager) snapshot() *manifestSet {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.current
}
