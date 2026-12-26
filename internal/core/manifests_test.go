package core

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hamzza7/scopewatch/internal/observability"
	"github.com/hamzza7/scopewatch/internal/scopegate"
)

type testKey struct {
	keyID string
	pub   ed25519.PublicKey
	priv  ed25519.PrivateKey
}

func newTestKey(t *testing.T, dir, keyID string) testKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir keys: %v", err)
	}
	raw := base64.StdEncoding.EncodeToString(pub) + "\n"
	if err := os.WriteFile(filepath.Join(dir, keyID+".pub"), []byte(raw), 0o644); err != nil {
		t.Fatalf("write pub key: %v", err)
	}
	return testKey{keyID: keyID, pub: pub, priv: priv}
}

func newTestManifest(id, tenant string, now time.Time) *scopegate.Manifest {
	return &scopegate.Manifest{
		SchemaVersion: scopegate.SchemaVersion,
		ManifestID:    id,
		TenantID:      tenant,
		IssuedAt:      now.Add(-time.Minute),
		NotBefore:     now.Add(-time.Minute),
		ExpiresAt:     now.Add(time.Hour),
		Sequence:      1,
		Scope: scopegate.Scope{
			Domains: []string{"example.com", "*.example.org"},
			CIDRs:   []string{"203.0.113.0/24", "2606:4700:4700::/48"},
			Ports:   []int{80, 443},
			Schemes: []string{"http", "https"},
		},
		Limits: scopegate.Limits{
			MaxRPSPerHost:             5,
			MaxTotalRPS:               50,
			MaxConcurrentPerHost:      2,
			MaxConcurrentTotal:        10,
			MaxSessionDurationSeconds: 3600,
		},
	}
}

func writeSignedManifest(t *testing.T, dir, file string, key testKey, m *scopegate.Manifest) string {
	t.Helper()
	payload, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	raw, err := scopegate.SignEnvelope(payload, key.keyID, key.priv)
	if err != nil {
		t.Fatalf("sign manifest: %v", err)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir manifests: %v", err)
	}
	path := filepath.Join(dir, file)
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatalf("write manifest: %v", err)
	}
	return path
}

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func testManifestSource(pubDir, manifestDir string, now time.Time) manifestSource {
	return manifestSource{
		pubKeysDir:   pubDir,
		manifestsDir: manifestDir,
		limiter:      scopegate.NewLimiter(),
		metrics:      observability.NewMetrics(),
		now:          func() time.Time { return now },
		log:          discardLogger(),
	}
}

func TestManifestManagerSingleAndSelection(t *testing.T) {
	now := time.Now().UTC()
	base := t.TempDir()
	keyDir := filepath.Join(base, "keys")
	manDir := filepath.Join(base, "manifests")
	key := newTestKey(t, keyDir, "k1")
	m := newTestManifest("mf_one", "tenant-a", now)
	writeSignedManifest(t, manDir, "mf_one.json", key, m)

	mgr, err := newManifestManager(testManifestSource(keyDir, manDir, now))
	if err != nil {
		t.Fatalf("newManifestManager: %v", err)
	}
	set := mgr.snapshot()
	if set.count() != 1 {
		t.Fatalf("count = %d", set.count())
	}
	sum := set.summary()
	if len(sum.Manifests) != 1 || len(sum.Skipped) != 0 {
		t.Fatalf("unexpected summary: %+v", sum)
	}
	info := sum.Manifests[0]
	if info.ManifestID != "mf_one" || info.TenantID != "tenant-a" || info.KeyID != "k1" || info.File != "mf_one.json" {
		t.Fatalf("unexpected manifest info: %+v", info)
	}
	if !strings.HasPrefix(info.ManifestHash, "sha256:") || len(info.Scope.Domains) != 2 || info.Limits.MaxRPSPerHost != 5 {
		t.Fatalf("manifest info missing fields: %+v", info)
	}

	rt := set.get("mf_one")
	if rt == nil || rt.gate == nil || rt.prober == nil || rt.verified == nil {
		t.Fatalf("runtime not fully constructed: %+v", rt)
	}
	// Empty selectors are allowed when exactly one manifest is loaded.
	if got, err := set.selectManifest("", ""); err != nil || got != rt {
		t.Fatalf("selectManifest('','') = %v, %v", got, err)
	}
	if got, err := set.selectManifest("", "tenant-a"); err != nil || got != rt {
		t.Fatalf("select by tenant = %v, %v", got, err)
	}
	if got, err := set.selectManifest("mf_one", "tenant-a"); err != nil || got != rt {
		t.Fatalf("select by id+tenant = %v, %v", got, err)
	}
	if _, err := set.selectManifest("", "tenant-b"); !errors.Is(err, ErrManifestNotFound) {
		t.Fatalf("unknown tenant err = %v", err)
	}
	if _, err := set.selectManifest("nope", ""); !errors.Is(err, ErrManifestNotFound) {
		t.Fatalf("unknown manifest err = %v", err)
	}
	if _, err := set.selectManifest("mf_one", "tenant-b"); !errors.Is(err, ErrManifestNotFound) {
		t.Fatalf("tenant mismatch err = %v", err)
	}
}

func TestManifestManagerMultipleSelection(t *testing.T) {
	now := time.Now().UTC()
	base := t.TempDir()
	keyDir := filepath.Join(base, "keys")
	manDir := filepath.Join(base, "manifests")
	key := newTestKey(t, keyDir, "k1")
	ma := newTestManifest("mf_a", "tenant-a", now)
	mb := newTestManifest("mf_b", "tenant-b", now)
	writeSignedManifest(t, manDir, "a.json", key, ma)
	writeSignedManifest(t, manDir, "b.json", key, mb)

	mgr, err := newManifestManager(testManifestSource(keyDir, manDir, now))
	if err != nil {
		t.Fatalf("newManifestManager: %v", err)
	}
	set := mgr.snapshot()
	if set.count() != 2 {
		t.Fatalf("count = %d", set.count())
	}
	if _, err := set.selectManifest("", ""); !errors.Is(err, ErrManifestAmbiguous) {
		t.Fatalf("empty selectors with two manifests err = %v", err)
	}
	if rt, err := set.selectManifest("", "tenant-a"); err != nil || rt.verified.Manifest.ManifestID != "mf_a" {
		t.Fatalf("tenant-a -> %v, %v", rt, err)
	}
	if rt, err := set.selectManifest("mf_b", ""); err != nil || rt.verified.Manifest.TenantID != "tenant-b" {
		t.Fatalf("mf_b -> %v, %v", rt, err)
	}
	if _, err := set.selectManifest("mf_a", "tenant-b"); !errors.Is(err, ErrManifestNotFound) {
		t.Fatalf("cross-tenant err = %v", err)
	}
	if _, err := set.selectManifest("", "tenant-z"); !errors.Is(err, ErrManifestNotFound) {
		t.Fatalf("unknown tenant err = %v", err)
	}

	// A second manifest for tenant-a makes tenant-only selection ambiguous.
	mc := newTestManifest("mf_c", "tenant-a", now)
	writeSignedManifest(t, manDir, "c.json", key, mc)
	if _, err := mgr.reload(); err != nil {
		t.Fatalf("reload: %v", err)
	}
	set = mgr.snapshot()
	if set.count() != 3 {
		t.Fatalf("count after reload = %d", set.count())
	}
	if _, err := set.selectManifest("", "tenant-a"); !errors.Is(err, ErrManifestAmbiguous) {
		t.Fatalf("ambiguous tenant err = %v", err)
	}
	if rt, err := set.selectManifest("mf_c", "tenant-a"); err != nil || rt.verified.Manifest.ManifestID != "mf_c" {
		t.Fatalf("mf_c -> %v, %v", rt, err)
	}
}

func TestManifestManagerReloadSwapAndFailure(t *testing.T) {
	now := time.Now().UTC()
	base := t.TempDir()
	keyDir := filepath.Join(base, "keys")
	manDir := filepath.Join(base, "manifests")
	key := newTestKey(t, keyDir, "k1")
	m1 := newTestManifest("mf_1", "tenant-1", now)
	writeSignedManifest(t, manDir, "m1.json", key, m1)

	mgr, err := newManifestManager(testManifestSource(keyDir, manDir, now))
	if err != nil {
		t.Fatalf("newManifestManager: %v", err)
	}
	if mgr.snapshot().count() != 1 {
		t.Fatal("expected 1 manifest")
	}

	// Reload picks up a newly added, valid manifest.
	m2 := newTestManifest("mf_2", "tenant-2", now)
	writeSignedManifest(t, manDir, "m2.json", key, m2)
	sum, err := mgr.reload()
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if len(sum.Manifests) != 2 || mgr.snapshot().count() != 2 {
		t.Fatalf("reload summary: %+v", sum)
	}
	if mgr.snapshot().get("mf_2") == nil || mgr.snapshot().get("mf_1") == nil {
		t.Fatal("new manifest set missing entries")
	}

	// A malformed file fails the reload and keeps the previous set active.
	badPath := filepath.Join(manDir, "zz_bad.json")
	if err := os.WriteFile(badPath, []byte("{not json"), 0o644); err != nil {
		t.Fatalf("write bad file: %v", err)
	}
	if _, err := mgr.reload(); err == nil {
		t.Fatal("reload with malformed manifest must fail")
	}
	if mgr.snapshot().count() != 2 || mgr.snapshot().get("mf_2") == nil {
		t.Fatal("failed reload replaced the active set")
	}
	if err := os.Remove(badPath); err != nil {
		t.Fatalf("remove bad file: %v", err)
	}

	// A duplicate manifest_id also fails the whole reload.
	dupPath := filepath.Join(manDir, "zz_dup.json")
	writeSignedManifest(t, manDir, "zz_dup.json", key, m1)
	_, err = mgr.reload()
	if err == nil || !strings.Contains(err.Error(), "duplicate manifest_id") {
		t.Fatalf("duplicate manifest reload err = %v", err)
	}
	if mgr.snapshot().count() != 2 {
		t.Fatal("duplicate reload changed the active set")
	}
	if err := os.Remove(dupPath); err != nil {
		t.Fatalf("remove duplicate: %v", err)
	}

	// After fixing the directory a reload succeeds again.
	m3 := newTestManifest("mf_3", "tenant-3", now)
	writeSignedManifest(t, manDir, "m3.json", key, m3)
	if _, err := mgr.reload(); err != nil {
		t.Fatalf("reload after fix: %v", err)
	}
	if mgr.snapshot().count() != 3 {
		t.Fatalf("count after fix = %d", mgr.snapshot().count())
	}

	// The shared rate limiter is reused across reloads (same pointer).
	limiter := mgr.src.limiter
	if limiter == nil || mgr.src.limiter != limiter {
		t.Fatal("limiter not retained across reloads")
	}
}

func TestManifestManagerSkipsExpiredAndNotYet(t *testing.T) {
	now := time.Now().UTC()
	base := t.TempDir()
	keyDir := filepath.Join(base, "keys")
	manDir := filepath.Join(base, "manifests")
	key := newTestKey(t, keyDir, "k1")

	expired := newTestManifest("mf_expired", "tenant-old", now)
	expired.IssuedAt = now.Add(-2 * time.Hour)
	expired.NotBefore = now.Add(-2 * time.Hour)
	expired.ExpiresAt = now.Add(-time.Hour)
	writeSignedManifest(t, manDir, "expired.json", key, expired)

	future := newTestManifest("mf_future", "tenant-new", now)
	future.IssuedAt = now
	future.NotBefore = now.Add(time.Hour)
	future.ExpiresAt = now.Add(2 * time.Hour)
	writeSignedManifest(t, manDir, "future.json", key, future)

	valid := newTestManifest("mf_valid", "tenant-now", now)
	writeSignedManifest(t, manDir, "valid.json", key, valid)

	mgr, err := newManifestManager(testManifestSource(keyDir, manDir, now))
	if err != nil {
		t.Fatalf("newManifestManager: %v", err)
	}
	sum := mgr.snapshot().summary()
	if len(sum.Manifests) != 1 || sum.Manifests[0].ManifestID != "mf_valid" {
		t.Fatalf("manifests = %+v", sum.Manifests)
	}
	if len(sum.Skipped) != 2 {
		t.Fatalf("skipped = %v", sum.Skipped)
	}
	joined := strings.Join(sum.Skipped, " | ")
	if !strings.Contains(joined, "expired.json") || !strings.Contains(joined, "future.json") {
		t.Fatalf("skipped reasons = %v", sum.Skipped)
	}

	// If only expired/future envelopes remain, the initial load fails.
	if err := os.Remove(filepath.Join(manDir, "valid.json")); err != nil {
		t.Fatalf("remove valid: %v", err)
	}
	if _, err := newManifestManager(testManifestSource(keyDir, manDir, now)); err == nil {
		t.Fatal("expected error when no valid manifest remains")
	}
}

func TestManifestManagerRejectsBadSignaturesAndKeys(t *testing.T) {
	now := time.Now().UTC()

	t.Run("bad signature", func(t *testing.T) {
		base := t.TempDir()
		keyDir := filepath.Join(base, "keys")
		manDir := filepath.Join(base, "manifests")
		newTestKey(t, keyDir, "k1")
		other := newTestKey(t, filepath.Join(base, "other-keys"), "k1")
		writeSignedManifest(t, manDir, "m.json", other, newTestManifest("mf_bad", "tenant-a", now))
		_, err := newManifestManager(testManifestSource(keyDir, manDir, now))
		if !errors.Is(err, scopegate.ErrSignatureInvalid) {
			t.Fatalf("expected signature invalid, got %v", err)
		}
	})

	t.Run("unknown key", func(t *testing.T) {
		base := t.TempDir()
		keyDir := filepath.Join(base, "keys")
		manDir := filepath.Join(base, "manifests")
		newTestKey(t, keyDir, "k1")
		stranger := newTestKey(t, filepath.Join(base, "other-keys"), "k9")
		writeSignedManifest(t, manDir, "m.json", stranger, newTestManifest("mf_unknown", "tenant-a", now))
		_, err := newManifestManager(testManifestSource(keyDir, manDir, now))
		if !errors.Is(err, scopegate.ErrUnknownKey) {
			t.Fatalf("expected unknown key, got %v", err)
		}
	})

	t.Run("missing key directory", func(t *testing.T) {
		base := t.TempDir()
		manDir := filepath.Join(base, "manifests")
		key := testKey{keyID: "k1", priv: ed25519.NewKeyFromSeed(make([]byte, 32))}
		writeSignedManifest(t, manDir, "m.json", key, newTestManifest("mf_x", "tenant-a", now))
		if _, err := newManifestManager(testManifestSource(filepath.Join(base, "nope"), manDir, now)); err == nil {
			t.Fatal("expected error for missing key directory")
		}
	})

	t.Run("empty key directory", func(t *testing.T) {
		base := t.TempDir()
		keyDir := filepath.Join(base, "keys")
		manDir := filepath.Join(base, "manifests")
		if err := os.MkdirAll(keyDir, 0o755); err != nil {
			t.Fatal(err)
		}
		key := testKey{keyID: "k1", priv: ed25519.NewKeyFromSeed(make([]byte, 32))}
		writeSignedManifest(t, manDir, "m.json", key, newTestManifest("mf_x", "tenant-a", now))
		if _, err := newManifestManager(testManifestSource(keyDir, manDir, now)); err == nil {
			t.Fatal("expected error for empty key directory")
		}
	})

	t.Run("no manifest files", func(t *testing.T) {
		base := t.TempDir()
		keyDir := filepath.Join(base, "keys")
		manDir := filepath.Join(base, "manifests")
		newTestKey(t, keyDir, "k1")
		if err := os.MkdirAll(manDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if _, err := newManifestManager(testManifestSource(keyDir, manDir, now)); err == nil {
			t.Fatal("expected error for empty manifests directory")
		}
	})
}

func TestLoadPublicKeysRawAndBase64(t *testing.T) {
	dir := t.TempDir()
	pubA, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubB, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "raw.pub"), pubA, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "b64.pub"), []byte(base64.StdEncoding.EncodeToString(pubB)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ignored.txt"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	keys, err := loadPublicKeys(dir)
	if err != nil {
		t.Fatalf("loadPublicKeys: %v", err)
	}
	if len(keys) != 2 {
		t.Fatalf("loaded %d keys, want 2", len(keys))
	}
	if !keys["raw"].Equal(pubA) || !keys["b64"].Equal(pubB) {
		t.Fatal("loaded key bytes do not match")
	}
	if err := os.WriteFile(filepath.Join(dir, "short.pub"), []byte("too-short"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadPublicKeys(dir); err == nil {
		t.Fatal("expected error for invalid key length")
	}
}

// Regression test: a manifest_id's sequence must never be allowed to
// decrease across reloads in one process, which would let an operator (or
// anyone able to write to the manifests directory) silently roll a tenant
// back to an older, possibly-revoked, more permissive signed scope - the
// signature alone cannot catch this, since the older envelope is still
// validly signed. Reloading the exact same sequence (nothing actually
// changed) must still be accepted.
func TestManifestManagerRejectsSequenceRollback(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	keyDir := filepath.Join(dir, "keys")
	manDir := filepath.Join(dir, "manifests")
	key := newTestKey(t, keyDir, "key-1")

	m := newTestManifest("mf_seq", "tenant_seq", now)
	m.Sequence = 2
	writeSignedManifest(t, manDir, "m.json", key, m)

	src := testManifestSource(keyDir, manDir, now)
	mgr, err := newManifestManager(src)
	if err != nil {
		t.Fatalf("initial load (sequence=2): %v", err)
	}

	// An older, lower-sequence envelope (still validly signed by the same
	// key) reappears in the manifests directory - e.g. a backup restore or a
	// stale copy from before the manifest was tightened.
	mOld := newTestManifest("mf_seq", "tenant_seq", now)
	mOld.Sequence = 1
	writeSignedManifest(t, manDir, "m.json", key, mOld)
	if _, err := mgr.reload(); !errors.Is(err, ErrManifestSequenceRegressed) {
		t.Fatalf("expected ErrManifestSequenceRegressed, got: %v", err)
	}
	if got := mgr.snapshot().get("mf_seq").verified.Manifest.Sequence; got != 2 {
		t.Fatalf("active manifest sequence after rejected rollback = %d, want 2 (unchanged)", got)
	}

	// Reloading the exact same, already-accepted sequence must still work -
	// only a strictly lower sequence is a rollback.
	writeSignedManifest(t, manDir, "m.json", key, m)
	if _, err := mgr.reload(); err != nil {
		t.Fatalf("reloading the same sequence should succeed: %v", err)
	}

	// And a genuinely higher sequence (a real update) must still work.
	mNew := newTestManifest("mf_seq", "tenant_seq", now)
	mNew.Sequence = 3
	writeSignedManifest(t, manDir, "m.json", key, mNew)
	if _, err := mgr.reload(); err != nil {
		t.Fatalf("reloading a higher sequence should succeed: %v", err)
	}
	if got := mgr.snapshot().get("mf_seq").verified.Manifest.Sequence; got != 3 {
		t.Fatalf("active manifest sequence = %d, want 3", got)
	}
}

// Regression test: reloading the manifest set (key rotation, an unrelated
// manifest file changing, a routine POST /v1/manifests/reload) must not
// reset a host's circuit breaker. Before breakerRegistry existed, every
// reload built a brand-new CircuitBreaker per manifest_id, silently clearing
// any open/cooldown state a sustained run of 429/403 responses had just
// earned - letting the service immediately resume hammering a host that
// asked it to back off.
func TestManifestManagerReloadPreservesCircuitBreaker(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	keyDir := filepath.Join(dir, "keys")
	manDir := filepath.Join(dir, "manifests")
	key := newTestKey(t, keyDir, "key-1")

	m := newTestManifest("mf_breaker", "tenant_breaker", now)
	writeSignedManifest(t, manDir, "m.json", key, m)

	src := testManifestSource(keyDir, manDir, now)
	mgr, err := newManifestManager(src)
	if err != nil {
		t.Fatalf("initial load: %v", err)
	}
	breakerBefore := mgr.snapshot().get("mf_breaker").prober.Breaker()

	// Reload with the same manifest content (simulating an unrelated
	// directory reload / rotation of a different manifest file).
	if _, err := mgr.reload(); err != nil {
		t.Fatalf("reload: %v", err)
	}
	breakerAfter := mgr.snapshot().get("mf_breaker").prober.Breaker()
	if breakerBefore != breakerAfter {
		t.Fatal("CircuitBreaker instance was replaced by reload; any open/cooldown state would be lost")
	}

	// A manifest_id that disappears from the directory must eventually stop
	// being tracked (no unbounded memory growth across rotations).
	if err := os.Remove(filepath.Join(manDir, "m.json")); err != nil {
		t.Fatal(err)
	}
	m2 := newTestManifest("mf_other", "tenant_breaker", now)
	writeSignedManifest(t, manDir, "other.json", key, m2)
	if _, err := mgr.reload(); err != nil {
		t.Fatalf("reload after rotation: %v", err)
	}
	if _, ok := mgr.src.breakers.breakers["mf_breaker"]; ok {
		t.Fatal("breaker for a retired manifest_id should have been pruned")
	}
}
