package ledger

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func fixedClock() time.Time {
	return time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
}

func newTestWriter(t *testing.T, dir string, interval int64) (*Writer, *time.Time) {
	t.Helper()
	now := fixedClock()
	w, err := Open(Options{
		Path:               filepath.Join(dir, "audit.jsonl"),
		CheckpointPath:     filepath.Join(dir, "checkpoint.json"),
		CheckpointInterval: interval,
		LedgerID:           "test-ledger",
		Now:                func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return w, &now
}

func TestLedgerGenesisAppendVerifyAndCheckpoint(t *testing.T) {
	dir := t.TempDir()
	w, now := newTestWriter(t, dir, 2)
	defer w.Close()

	g := w.Last()
	if g.Seq != 0 || g.EventType != genesisEventType || g.PrevHash != zeroHash || len(g.Hash) != 64 {
		t.Fatalf("bad genesis: %+v", g)
	}
	if w.LedgerID() != "test-ledger" {
		t.Fatalf("ledger id = %q", w.LedgerID())
	}
	cp, err := loadCheckpoint(filepath.Join(dir, "checkpoint.json"))
	if err != nil {
		t.Fatalf("genesis checkpoint: %v", err)
	}
	if cp.Seq != 0 || cp.Hash != g.Hash || cp.LedgerID != "test-ledger" {
		t.Fatalf("bad genesis checkpoint: %+v", cp)
	}

	*now = now.Add(time.Second)
	e1, err := w.Append(AppendInput{
		EventType:    "scope.allow",
		Actor:        "scope-gate",
		ManifestID:   "mf_1",
		ManifestHash: "sha256:abc",
		SessionID:    "sess_1",
		DecisionID:   "dec_1",
		Payload:      map[string]any{"host": "example.com", "ips": []string{"203.0.113.10"}},
	})
	if err != nil {
		t.Fatalf("append 1: %v", err)
	}
	if e1.Seq != 1 || e1.PrevHash != g.Hash {
		t.Fatalf("bad entry 1: %+v", e1)
	}
	*now = now.Add(time.Second)
	e2, err := w.Append(AppendInput{EventType: "scope.deny", Payload: map[string]any{"reason": "out_of_scope"}})
	if err != nil {
		t.Fatalf("append 2: %v", err)
	}
	if e2.Seq != 2 || e2.PrevHash != e1.Hash {
		t.Fatalf("bad entry 2: %+v", e2)
	}
	// Checkpoint interval 2: checkpoint must now point at entry 2.
	cp, err = loadCheckpoint(filepath.Join(dir, "checkpoint.json"))
	if err != nil {
		t.Fatal(err)
	}
	if cp.Seq != 2 || cp.Hash != e2.Hash {
		t.Fatalf("checkpoint after seq2 = %+v", cp)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	vr, err := VerifyFile(filepath.Join(dir, "audit.jsonl"))
	if err != nil {
		t.Fatalf("VerifyFile: %v", err)
	}
	if vr.Entries != 3 || vr.LastSeq != 2 || vr.LastHash != e2.Hash || vr.LedgerID != "test-ledger" {
		t.Fatalf("unexpected verify result: %+v", vr)
	}

	// Reopen: chain and checkpoint must verify; next append continues at seq 3.
	w2, err := Open(Options{
		Path:               filepath.Join(dir, "audit.jsonl"),
		CheckpointPath:     filepath.Join(dir, "checkpoint.json"),
		CheckpointInterval: 2,
		LedgerID:           "test-ledger",
		Now:                func() time.Time { return *now },
	})
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer w2.Close()
	if w2.Last().Seq != 2 {
		t.Fatalf("reopened last seq = %d", w2.Last().Seq)
	}
	e3, err := w2.Append(AppendInput{EventType: "scope.deny"})
	if err != nil {
		t.Fatal(err)
	}
	if e3.Seq != 3 || e3.PrevHash != e2.Hash {
		t.Fatalf("entry 3 chain wrong: %+v", e3)
	}
}

func TestLedgerSingleWriterLock(t *testing.T) {
	dir := t.TempDir()
	w, _ := newTestWriter(t, dir, 0)
	defer w.Close()
	if _, err := Open(Options{Path: filepath.Join(dir, "audit.jsonl")}); !errors.Is(err, ErrSingleWriter) {
		t.Fatalf("second writer error = %v, want ErrSingleWriter", err)
	}
}

func TestLedgerDetectsTamperedCompleteRecord(t *testing.T) {
	dir := t.TempDir()
	w, _ := newTestWriter(t, dir, 0)
	if _, err := w.Append(AppendInput{EventType: "scope.allow", Payload: map[string]any{"host": "example.com", "ok": true}}); err != nil {
		t.Fatal(err)
	}
	w.Close()

	path := filepath.Join(dir, "audit.jsonl")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// Flip a byte inside the payload while keeping valid JSON and same length
	// (true -> fals? keep valid by changing host string). Simpler: replace
	// "example.com" with "example.org" (same length).
	tampered := strings.Replace(string(raw), "example.com", "example.org", 1)
	if tampered == string(raw) {
		t.Fatal("test setup failed: payload not found")
	}
	if err := os.WriteFile(path, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(Options{Path: path}); !errors.Is(err, ErrChainBroken) {
		t.Fatalf("tampered ledger open error = %v, want ErrChainBroken", err)
	}
	if _, err := VerifyFile(path); !errors.Is(err, ErrChainBroken) {
		t.Fatalf("tampered VerifyFile error = %v, want ErrChainBroken", err)
	}
}

func TestLedgerRecoversTornTailOnly(t *testing.T) {
	dir := t.TempDir()
	w, _ := newTestWriter(t, dir, 0)
	e1, err := w.Append(AppendInput{EventType: "scope.allow", Payload: map[string]any{"a": 1}})
	if err != nil {
		t.Fatal(err)
	}
	w.Close()

	path := filepath.Join(dir, "audit.jsonl")
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(`{"version":1,"seq":2,"timestamp":"2026-`); err != nil {
		t.Fatal(err)
	}
	f.Close()

	w2, err := Open(Options{Path: path, Now: fixedClock})
	if err != nil {
		t.Fatalf("reopen with torn tail: %v", err)
	}
	if w2.Last().Seq != e1.Seq || w2.Last().Hash != e1.Hash {
		t.Fatalf("after recovery last = %+v", w2.Last())
	}
	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), `"seq":2,"timestamp":"2026-`) {
		t.Fatalf("torn tail was not truncated")
	}
	e2, err := w2.Append(AppendInput{EventType: "scope.deny", Payload: map[string]any{"reason": "denied"}})
	if err != nil {
		t.Fatal(err)
	}
	if e2.Seq != 2 || e2.PrevHash != e1.Hash {
		t.Fatalf("append after recovery wrong: %+v", e2)
	}
	w2.Close()
	if _, err := VerifyFile(path); err != nil {
		t.Fatalf("VerifyFile after recovery: %v", err)
	}
}

func TestLedgerRejectsCompleteCorruptLine(t *testing.T) {
	dir := t.TempDir()
	w, _ := newTestWriter(t, dir, 0)
	if _, err := w.Append(AppendInput{EventType: "scope.allow"}); err != nil {
		t.Fatal(err)
	}
	w.Close()
	path := filepath.Join(dir, "audit.jsonl")
	f, _ := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	_, _ = f.WriteString("{not-json}\n")
	f.Close()
	if _, err := Open(Options{Path: path}); !errors.Is(err, ErrChainBroken) {
		t.Fatalf("corrupt complete line error = %v, want ErrChainBroken", err)
	}
}

func TestLedgerRejectsCheckpointMismatch(t *testing.T) {
	dir := t.TempDir()
	w, _ := newTestWriter(t, dir, 2)
	_, _ = w.Append(AppendInput{EventType: "a"})
	_, _ = w.Append(AppendInput{EventType: "b"})
	w.Close()

	cpPath := filepath.Join(dir, "checkpoint.json")
	raw, _ := os.ReadFile(cpPath)
	var cp Checkpoint
	if err := json.Unmarshal(raw, &cp); err != nil {
		t.Fatal(err)
	}
	cp.Hash = strings.Repeat("0", 64)
	out, _ := json.Marshal(cp)
	if err := os.WriteFile(cpPath, out, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(Options{Path: filepath.Join(dir, "audit.jsonl"), CheckpointPath: cpPath}); !errors.Is(err, ErrCheckpointMismatch) {
		t.Fatalf("checkpoint mismatch error = %v, want ErrCheckpointMismatch", err)
	}

	// Checkpoint ahead of ledger must also fail closed.
	cp.Seq = 99
	cp.Hash = strings.Repeat("a", 64)
	out, _ = json.Marshal(cp)
	_ = os.WriteFile(cpPath, out, 0o600)
	if _, err := Open(Options{Path: filepath.Join(dir, "audit.jsonl"), CheckpointPath: cpPath}); !errors.Is(err, ErrCheckpointMismatch) {
		t.Fatalf("checkpoint ahead error = %v, want ErrCheckpointMismatch", err)
	}
}

func TestLedgerRejectsWrongLedgerID(t *testing.T) {
	dir := t.TempDir()
	w, _ := newTestWriter(t, dir, 0)
	w.Close()
	if _, err := Open(Options{Path: filepath.Join(dir, "audit.jsonl"), LedgerID: "other-ledger"}); err == nil {
		t.Fatal("expected ledger_id mismatch error")
	}
}
