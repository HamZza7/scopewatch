package scopegate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hamzza7/scopewatch/internal/ledger"
)

func TestGateAuditsEveryDecisionWithMatchingDecisionID(t *testing.T) {
	base := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	clock := base
	dir := t.TempDir()
	ledgerPath := filepath.Join(dir, "audit.jsonl")
	cpPath := filepath.Join(dir, "checkpoint.json")

	lw, err := ledger.Open(ledger.Options{
		Path:               ledgerPath,
		CheckpointPath:     cpPath,
		CheckpointInterval: 5,
		LedgerID:           "asm-audit-test",
		Now:                func() time.Time { return clock },
	})
	if err != nil {
		t.Fatalf("ledger.Open: %v", err)
	}
	sink, err := NewLedgerSink(lw, "")
	if err != nil {
		t.Fatalf("NewLedgerSink: %v", err)
	}
	res := &fakeResolver{res: Resolution{IPs: []net.IP{net.ParseIP("203.0.113.10")}}}
	var seq int
	newID := func() (string, error) {
		seq++
		return fmt.Sprintf("dec_%d", seq), nil
	}
	g, _ := newTestGate(t, newTestGateOpts{now: &clock, resolver: res, audit: sink, newID: newID})

	ctx := context.Background()
	type want struct {
		event     string
		code      string
		allowed   bool
		session   string
		host      string
		canonical string
		rateKey   string
	}
	call := func(req ConnectRequest, wantAllow bool, wantErr error) *ConnectGrant {
		t.Helper()
		grant, err := g.AuthorizeConnect(ctx, req)
		if wantAllow {
			if err != nil {
				t.Fatalf("request %+v: unexpected error %v", req, err)
			}
			if grant == nil {
				t.Fatalf("request %+v: nil grant", req)
			}
			return grant
		}
		if grant != nil {
			t.Fatalf("request %+v: denied call returned non-nil grant %+v", req, grant)
		}
		if !errors.Is(err, wantErr) {
			t.Fatalf("request %+v: error = %v, want %v", req, err, wantErr)
		}
		return nil
	}

	// 1. allow (canonicalized host, custom session correlation)
	grant1 := call(ConnectRequest{Host: "Example.COM.", Port: 443, Scheme: "https", SessionID: "sess_1"}, true, nil)
	if grant1.DecisionID != "dec_1" {
		t.Fatalf("grant1 decision id = %q, want dec_1", grant1.DecisionID)
	}
	// 2. rate-limited deny at the same instant
	clock = base
	call(ConnectRequest{Host: "example.com", Port: 443, Scheme: "https"}, false, ErrRateLimited)
	// 3. port denied
	clock = base.Add(time.Second)
	call(ConnectRequest{Host: "example.com", Port: 22, Scheme: "https"}, false, ErrPortDenied)
	// 4. scheme denied
	call(ConnectRequest{Host: "example.com", Port: 443, Scheme: "ftp"}, false, ErrSchemeDenied)
	// 5. hard-denied metadata IP literal
	call(ConnectRequest{Host: "169.254.169.254", Port: 443, Scheme: "https"}, false, ErrIPDenied)
	// 6. host outside scope
	call(ConnectRequest{Host: "evil.example.net", Port: 443, Scheme: "https"}, false, ErrHostDenied)
	// 7. allow second host after rate bucket refills
	clock = base.Add(2 * time.Second)
	grant7 := call(ConnectRequest{Host: "sub.example.org", Port: 443, Scheme: "https", SessionID: "sess_2"}, true, nil)
	if grant7.DecisionID != "dec_7" {
		t.Fatalf("grant7 decision id = %q, want dec_7", grant7.DecisionID)
	}
	// 8. resolver failure
	clock = base.Add(3 * time.Second)
	res.err = errors.New("NXDOMAIN")
	call(ConnectRequest{Host: "example.com", Port: 443, Scheme: "https"}, false, ErrResolveFailed)
	// 9. expired manifest
	clock = base.Add(time.Hour)
	call(ConnectRequest{Host: "example.com", Port: 443, Scheme: "https"}, false, ErrManifestExpired)
	// 10. not-yet-valid manifest
	clock = base.Add(-2 * time.Minute)
	call(ConnectRequest{Host: "example.com", Port: 443, Scheme: "https"}, false, ErrManifestNotYet)

	if seq != 10 {
		t.Fatalf("newID calls = %d, want 10", seq)
	}
	if err := lw.Close(); err != nil {
		t.Fatalf("ledger close: %v", err)
	}

	verify, err := ledger.VerifyFile(ledgerPath)
	if err != nil {
		t.Fatalf("VerifyFile: %v", err)
	}
	if verify.Entries != 11 || verify.LastSeq != 10 || verify.LedgerID != "asm-audit-test" {
		t.Fatalf("verify = %+v, want 11 entries (genesis + 10 decisions) last seq 10", verify)
	}

	raw, err := os.ReadFile(ledgerPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 11 {
		t.Fatalf("ledger lines = %d, want 11", len(lines))
	}
	var entries []ledger.Entry
	for _, line := range lines {
		var e ledger.Entry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("unmarshal entry: %v", err)
		}
		entries = append(entries, e)
	}
	if entries[0].EventType != "ledger.genesis" {
		t.Fatalf("entry 0 event = %q", entries[0].EventType)
	}

	wants := []want{
		{event: EventScopeAllow, allowed: true, session: "sess_1", host: "Example.COM.", canonical: "example.com", rateKey: "mf_test_001|example.com"},
		{event: EventScopeDeny, code: "rate_limited", host: "example.com", canonical: "example.com", rateKey: "mf_test_001|example.com"},
		{event: EventScopeDeny, code: "port_denied", host: "example.com", canonical: "", rateKey: ""},
		{event: EventScopeDeny, code: "scheme_denied", host: "example.com", canonical: "", rateKey: ""},
		{event: EventScopeDeny, code: "ip_denied", host: "169.254.169.254", canonical: "169.254.169.254", rateKey: "mf_test_001|169.254.169.254"},
		{event: EventScopeDeny, code: "host_denied", host: "evil.example.net", canonical: "evil.example.net", rateKey: "mf_test_001|evil.example.net"},
		{event: EventScopeAllow, allowed: true, session: "sess_2", host: "sub.example.org", canonical: "sub.example.org", rateKey: "mf_test_001|sub.example.org"},
		{event: EventScopeDeny, code: "resolve_failed", host: "example.com", canonical: "example.com", rateKey: "mf_test_001|example.com"},
		{event: EventScopeDeny, code: "manifest_expired", host: "example.com"},
		{event: EventScopeDeny, code: "manifest_not_yet_valid", host: "example.com"},
	}
	seenIDs := map[string]bool{}
	for i, w := range wants {
		e := entries[i+1]
		decID := fmt.Sprintf("dec_%d", i+1)
		if e.EventType != w.event {
			t.Errorf("entry %d event_type = %q, want %q", i+1, e.EventType, w.event)
		}
		if e.DecisionID != decID {
			t.Errorf("entry %d top-level decision_id = %q, want %q", i+1, e.DecisionID, decID)
		}
		if seenIDs[e.DecisionID] {
			t.Errorf("duplicate decision_id %q in ledger", e.DecisionID)
		}
		seenIDs[e.DecisionID] = true
		if e.Actor != "asm-scopegate" {
			t.Errorf("entry %d actor = %q, want asm-scopegate", i+1, e.Actor)
		}
		if e.ManifestID != "mf_test_001" || e.ManifestHash != g.ManifestHash() {
			t.Errorf("entry %d manifest correlation mismatch: id=%q hash=%q", i+1, e.ManifestID, e.ManifestHash)
		}
		if e.SessionID != w.session {
			t.Errorf("entry %d session_id = %q, want %q", i+1, e.SessionID, w.session)
		}
		var rec DecisionRecord
		if err := json.Unmarshal(e.Payload, &rec); err != nil {
			t.Fatalf("entry %d payload: %v", i+1, err)
		}
		if rec.DecisionID != decID || rec.DecisionID != e.DecisionID {
			t.Errorf("entry %d payload decision_id = %q, top-level = %q, want %q", i+1, rec.DecisionID, e.DecisionID, decID)
		}
		if rec.Allowed != w.allowed {
			t.Errorf("entry %d payload allowed = %v, want %v", i+1, rec.Allowed, w.allowed)
		}
		if rec.ManifestID != e.ManifestID || rec.ManifestHash != e.ManifestHash {
			t.Errorf("entry %d payload manifest correlation mismatch", i+1)
		}
		if rec.RequestedHost != w.host || rec.CanonicalHost != w.canonical || rec.RateKey != w.rateKey {
			t.Errorf("entry %d payload host/canonical/rate_key = %q/%q/%q, want %q/%q/%q",
				i+1, rec.RequestedHost, rec.CanonicalHost, rec.RateKey, w.host, w.canonical, w.rateKey)
		}
		if rec.SessionID != w.session {
			t.Errorf("entry %d payload session = %q, want %q", i+1, rec.SessionID, w.session)
		}
		if rec.DecidedAt.IsZero() {
			t.Errorf("entry %d payload missing decided_at", i+1)
		}
		if rec.Grant != nil && rec.Grant.gate != nil {
			t.Errorf("entry %d payload leaked unexported gate state", i+1)
		}
		if w.allowed {
			if rec.ReasonCode != "" || rec.Reason != "" {
				t.Errorf("entry %d allow has deny reason: code=%q reason=%q", i+1, rec.ReasonCode, rec.Reason)
			}
			if rec.Grant == nil {
				t.Fatalf("entry %d allow payload missing grant", i+1)
			}
			if rec.Grant.DecisionID != e.DecisionID {
				t.Errorf("entry %d payload grant decision_id = %q, top-level = %q", i+1, rec.Grant.DecisionID, e.DecisionID)
			}
			if len(rec.Grant.PinnedIPs) != 1 || rec.Grant.PinnedIPs[0] != "203.0.113.10" {
				t.Errorf("entry %d payload grant pinned_ips = %v", i+1, rec.Grant.PinnedIPs)
			}
			if rec.Grant.ManifestID != e.ManifestID || rec.Grant.ManifestHash != e.ManifestHash {
				t.Errorf("entry %d payload grant manifest correlation mismatch", i+1)
			}
		} else {
			if rec.ReasonCode != w.code {
				t.Errorf("entry %d reason_code = %q, want %q", i+1, rec.ReasonCode, w.code)
			}
			if rec.Reason == "" {
				t.Errorf("entry %d deny missing human-readable reason", i+1)
			}
			if rec.Grant != nil {
				t.Errorf("entry %d deny payload unexpectedly carries a grant", i+1)
			}
		}
	}

	// Every ConnectGrant issued above must have exactly one ledger entry with
	// that decision_id and a matching manifest hash.
	for _, gnt := range []*ConnectGrant{grant1, grant7} {
		found := 0
		for _, e := range entries {
			if e.DecisionID == gnt.DecisionID {
				found++
				if e.EventType != EventScopeAllow || e.ManifestHash != gnt.ManifestHash || e.ManifestID != gnt.ManifestID {
					t.Errorf("grant %s ledger entry mismatch: %+v", gnt.DecisionID, e)
				}
			}
		}
		if found != 1 {
			t.Errorf("grant %s has %d ledger entries, want exactly 1", gnt.DecisionID, found)
		}
	}

	// Checkpoint interval was 5: the final checkpoint must anchor seq 10.
	cpRaw, err := os.ReadFile(cpPath)
	if err != nil {
		t.Fatalf("read checkpoint: %v", err)
	}
	var cp ledger.Checkpoint
	if err := json.Unmarshal(cpRaw, &cp); err != nil {
		t.Fatalf("parse checkpoint: %v", err)
	}
	last := entries[len(entries)-1]
	if cp.Seq != 10 || cp.Hash != last.Hash || cp.LedgerID != "asm-audit-test" {
		t.Fatalf("checkpoint = %+v, want seq 10 hash %s", cp, last.Hash)
	}
	// Reopening validates the ledger + checkpoint together.
	lw2, err := ledger.Open(ledger.Options{Path: ledgerPath, CheckpointPath: cpPath, LedgerID: "asm-audit-test"})
	if err != nil {
		t.Fatalf("reopen ledger with checkpoint: %v", err)
	}
	if err := lw2.Close(); err != nil {
		t.Fatal(err)
	}
}

type failingSink struct {
	mu      sync.Mutex
	records []DecisionRecord
	err     error
}

func (s *failingSink) RecordDecision(_ context.Context, rec DecisionRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.records = append(s.records, rec)
	return s.err
}

func (s *failingSink) Records() []DecisionRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]DecisionRecord(nil), s.records...)
}

func TestGateAuditFailureFailsClosed(t *testing.T) {
	base := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	clock := base
	boom := errors.New("audit disk full")
	sink := &failingSink{err: boom}
	res := &fakeResolver{res: Resolution{IPs: []net.IP{net.ParseIP("203.0.113.10")}}}
	var seq int
	newID := func() (string, error) {
		seq++
		return fmt.Sprintf("dec_fail_%d", seq), nil
	}
	g, _ := newTestGate(t, newTestGateOpts{now: &clock, resolver: res, audit: sink, newID: newID})
	ctx := context.Background()

	// Allow + audit failure: no grant may escape the Gate.
	grant, err := g.AuthorizeConnect(ctx, ConnectRequest{Host: "example.com", Port: 443, Scheme: "https"})
	if grant != nil {
		t.Fatalf("grant returned despite audit failure: %+v", grant)
	}
	if !errors.Is(err, ErrAuditFailed) || !errors.Is(err, boom) {
		t.Fatalf("allow audit error = %v, want ErrAuditFailed wrapping boom", err)
	}
	if !strings.Contains(err.Error(), "dec_fail_1") {
		t.Errorf("error does not name the decision id: %v", err)
	}

	// Deny + audit failure: the deny reason must remain matchable AND the audit
	// failure must be surfaced.
	clock = base.Add(time.Second)
	grant, err = g.AuthorizeConnect(ctx, ConnectRequest{Host: "169.254.169.254", Port: 443, Scheme: "https"})
	if grant != nil {
		t.Fatalf("deny returned a grant: %+v", grant)
	}
	if !errors.Is(err, ErrIPDenied) || !errors.Is(err, ErrAuditFailed) || !errors.Is(err, boom) {
		t.Fatalf("deny audit error = %v, want ErrIPDenied + ErrAuditFailed + boom", err)
	}
	if strings.Contains(err.Error(), "dec_fail_2") == false {
		t.Errorf("deny audit error does not name the decision id: %v", err)
	}

	recs := sink.Records()
	if len(recs) != 2 {
		t.Fatalf("sink calls = %d, want 2 (one allow attempt + one deny attempt)", len(recs))
	}
	if !recs[0].Allowed || recs[0].DecisionID != "dec_fail_1" || recs[0].Grant == nil || recs[0].Grant.DecisionID != "dec_fail_1" {
		t.Errorf("allow record = %+v", recs[0])
	}
	if recs[1].Allowed || recs[1].DecisionID != "dec_fail_2" || recs[1].ReasonCode != "ip_denied" || recs[1].Grant != nil {
		t.Errorf("deny record = %+v", recs[1])
	}

	// Real ledger closed underneath the Gate: append fails with ErrClosed and
	// the Gate still fails closed without issuing a grant.
	dir := t.TempDir()
	lw, err := ledger.Open(ledger.Options{Path: filepath.Join(dir, "audit.jsonl")})
	if err != nil {
		t.Fatal(err)
	}
	realSink, err := NewLedgerSink(lw, "test-actor")
	if err != nil {
		t.Fatal(err)
	}
	if err := lw.Close(); err != nil {
		t.Fatal(err)
	}
	g2, _ := newTestGate(t, newTestGateOpts{now: &clock, resolver: res, audit: realSink, newID: func() (string, error) { return "dec_closed", nil }})
	grant, err = g2.AuthorizeConnect(ctx, ConnectRequest{Host: "example.com", Port: 443, Scheme: "https"})
	if grant != nil {
		t.Fatalf("grant returned with closed ledger: %+v", grant)
	}
	if !errors.Is(err, ErrAuditFailed) || !errors.Is(err, ledger.ErrClosed) {
		t.Fatalf("closed-ledger error = %v, want ErrAuditFailed + ledger.ErrClosed", err)
	}
	verify, verr := ledger.VerifyFile(filepath.Join(dir, "audit.jsonl"))
	if verr != nil || verify.Entries != 1 {
		t.Fatalf("closed ledger verify = %+v err=%v, want genesis-only", verify, verr)
	}

	// Deterministic ID generation failure happens before any decision exists.
	g3, _ := newTestGate(t, newTestGateOpts{now: &clock, resolver: res, audit: sink, newID: func() (string, error) { return "", errors.New("entropy unavailable") }})
	if grant, err := g3.AuthorizeConnect(ctx, ConnectRequest{Host: "example.com", Port: 443, Scheme: "https"}); grant != nil || err == nil || !strings.Contains(err.Error(), "entropy unavailable") {
		t.Fatalf("newID failure: grant=%v err=%v", grant, err)
	}
}

func TestLedgerSinkValidation(t *testing.T) {
	if _, err := NewLedgerSink(nil, "x"); err == nil {
		t.Fatal("NewLedgerSink(nil) should fail")
	}
	ctx := context.Background()
	var nilSink *LedgerSink
	if err := nilSink.RecordDecision(ctx, DecisionRecord{DecisionID: "d"}); err == nil {
		t.Fatal("nil *LedgerSink should fail")
	}
	if err := (&LedgerSink{}).RecordDecision(ctx, DecisionRecord{DecisionID: "d"}); err == nil {
		t.Fatal("zero-value LedgerSink should fail")
	}
	dir := t.TempDir()
	lw, err := ledger.Open(ledger.Options{Path: filepath.Join(dir, "audit.jsonl")})
	if err != nil {
		t.Fatal(err)
	}
	defer lw.Close()
	sink, err := NewLedgerSink(lw, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := sink.RecordDecision(ctx, DecisionRecord{}); err == nil || !strings.Contains(err.Error(), "decision_id") {
		t.Fatalf("empty decision_id error = %v", err)
	}
	// A deny record with missing optional fields still appends with the
	// default actor and no payload grant.
	if err := sink.RecordDecision(ctx, DecisionRecord{DecisionID: "dec_min", ReasonCode: "error", Reason: "x"}); err != nil {
		t.Fatalf("RecordDecision: %v", err)
	}
	last := lw.Last()
	if last.EventType != EventScopeDeny || last.DecisionID != "dec_min" || last.Actor != "asm-scopegate" {
		t.Fatalf("last entry = %+v", last)
	}
}
