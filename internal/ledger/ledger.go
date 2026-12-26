// Package ledger implements the ASM append-only, single-writer, hash-chained
// audit ledger with an fsynced JSONL mirror and periodic checkpoints.
package ledger

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/hamzza7/scopewatch/pkg/canonicaljson"
)

const (
	Version          = 1
	DefaultLedgerID  = "asm-ledger"
	genesisEventType = "ledger.genesis"
	hashAlgorithm    = "SHA-256"
	zeroHash         = "0000000000000000000000000000000000000000000000000000000000000000"
)

var (
	ErrChainBroken        = errors.New("ledger: hash chain broken")
	ErrCheckpointMismatch = errors.New("ledger: checkpoint mismatch")
	ErrSingleWriter       = errors.New("ledger: another writer holds the lock")
	ErrClosed             = errors.New("ledger: writer is closed")
	ErrInvalidAppend      = errors.New("ledger: invalid append input")
)

// Entry is one immutable record in the audit ledger. Hash is SHA-256 over the
// canonical JSON of all other fields.
type Entry struct {
	Version      int             `json:"version"`
	Seq          int64           `json:"seq"`
	Timestamp    string          `json:"timestamp"`
	PrevHash     string          `json:"prev_hash"`
	Hash         string          `json:"hash"`
	EventType    string          `json:"event_type"`
	Actor        string          `json:"actor,omitempty"`
	ManifestID   string          `json:"manifest_id,omitempty"`
	ManifestHash string          `json:"manifest_hash,omitempty"`
	SessionID    string          `json:"session_id,omitempty"`
	DecisionID   string          `json:"decision_id,omitempty"`
	Payload      json.RawMessage `json:"payload,omitempty"`
}

// ComputeHash returns the hex SHA-256 hash of the canonical entry content
// (everything except the Hash field).
func (e Entry) ComputeHash() (string, error) {
	m := map[string]any{
		"version":    e.Version,
		"seq":        e.Seq,
		"timestamp":  e.Timestamp,
		"prev_hash":  e.PrevHash,
		"event_type": e.EventType,
	}
	if e.Actor != "" {
		m["actor"] = e.Actor
	}
	if e.ManifestID != "" {
		m["manifest_id"] = e.ManifestID
	}
	if e.ManifestHash != "" {
		m["manifest_hash"] = e.ManifestHash
	}
	if e.SessionID != "" {
		m["session_id"] = e.SessionID
	}
	if e.DecisionID != "" {
		m["decision_id"] = e.DecisionID
	}
	if len(e.Payload) > 0 {
		canon, err := canonicaljson.Canonicalize(e.Payload)
		if err != nil {
			return "", fmt.Errorf("ledger: canonical payload: %w", err)
		}
		m["payload"] = json.RawMessage(canon)
	}
	canon, err := canonicaljson.CanonicalizeValue(m)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canon)
	return hex.EncodeToString(sum[:]), nil
}

func (e Entry) Verify() error {
	if e.Version != Version {
		return fmt.Errorf("%w: unsupported version %d", ErrChainBroken, e.Version)
	}
	want, err := e.ComputeHash()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrChainBroken, err)
	}
	if !strings.EqualFold(want, e.Hash) {
		return fmt.Errorf("%w: seq %d hash mismatch", ErrChainBroken, e.Seq)
	}
	return nil
}

func newGenesis(ledgerID, timestamp string) (Entry, error) {
	payload, err := json.Marshal(map[string]any{
		"chain_version":  Version,
		"hash_algorithm": hashAlgorithm,
		"ledger_id":      ledgerID,
	})
	if err != nil {
		return Entry{}, err
	}
	e := Entry{
		Version:   Version,
		Seq:       0,
		Timestamp: timestamp,
		PrevHash:  zeroHash,
		EventType: genesisEventType,
		Payload:   payload,
	}
	h, err := e.ComputeHash()
	if err != nil {
		return Entry{}, err
	}
	e.Hash = h
	return e, nil
}

func genesisLedgerID(e Entry) (string, error) {
	if e.EventType != genesisEventType || e.Seq != 0 || e.PrevHash != zeroHash {
		return "", fmt.Errorf("%w: invalid genesis block", ErrChainBroken)
	}
	var p struct {
		LedgerID string `json:"ledger_id"`
	}
	if err := json.Unmarshal(e.Payload, &p); err != nil {
		return "", fmt.Errorf("%w: invalid genesis payload: %v", ErrChainBroken, err)
	}
	if p.LedgerID == "" {
		return "", fmt.Errorf("%w: genesis missing ledger_id", ErrChainBroken)
	}
	return p.LedgerID, nil
}

// Checkpoint is an external anchor for the ledger's current height and hash.
type Checkpoint struct {
	Version   int    `json:"version"`
	LedgerID  string `json:"ledger_id"`
	Seq       int64  `json:"seq"`
	Hash      string `json:"hash"`
	Timestamp string `json:"timestamp"`
}

// AppendInput describes one audit record to append.
type AppendInput struct {
	EventType    string
	Actor        string
	ManifestID   string
	ManifestHash string
	SessionID    string
	DecisionID   string
	Payload      any
}

type Options struct {
	Path               string
	CheckpointPath     string
	CheckpointInterval int64
	LedgerID           string
	Now                func() time.Time
}

// Writer is the single-writer handle for a ledger JSONL file.
type Writer struct {
	mu                 sync.Mutex
	path               string
	checkpointPath     string
	checkpointInterval int64
	ledgerID           string
	now                func() time.Time
	f                  *os.File
	offset             int64
	last               Entry
	closed             bool
}

// Open opens or creates the ledger, enforces single-writer exclusion with
// flock, verifies the existing chain and recovers a torn (non-newline
// terminated) tail left by a crash. Corruption of any complete record fails
// closed with ErrChainBroken.
func Open(opts Options) (*Writer, error) {
	if strings.TrimSpace(opts.Path) == "" {
		return nil, errors.New("ledger: empty path")
	}
	if opts.CheckpointInterval < 0 {
		return nil, errors.New("ledger: negative checkpoint interval")
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if dir := filepath.Dir(opts.Path); dir != "." {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return nil, err
		}
	}
	f, err := os.OpenFile(opts.Path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("%w: %v", ErrSingleWriter, err)
	}
	cleanup := func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}

	var cp *Checkpoint
	if opts.CheckpointPath != "" {
		cp, err = loadCheckpoint(opts.CheckpointPath)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			cleanup()
			return nil, err
		}
		if errors.Is(err, os.ErrNotExist) {
			cp = nil
		}
	}

	scan, err := scanFile(f, cp)
	if err != nil {
		cleanup()
		return nil, err
	}
	// Recover a torn tail: only bytes after the last complete valid entry are
	// discarded. A complete line that fails validation is never discarded.
	if scan.truncatedTail {
		if err := f.Truncate(scan.validOffset); err != nil {
			cleanup()
			return nil, err
		}
		if err := f.Sync(); err != nil {
			cleanup()
			return nil, err
		}
	}
	if _, err := f.Seek(scan.validOffset, io.SeekStart); err != nil {
		cleanup()
		return nil, err
	}

	var last Entry
	var ledgerID string
	switch {
	case scan.count > 0:
		last = scan.last
		ledgerID = scan.ledgerID
		if opts.LedgerID != "" && opts.LedgerID != ledgerID {
			cleanup()
			return nil, fmt.Errorf("ledger: ledger_id mismatch: disk=%q requested=%q", ledgerID, opts.LedgerID)
		}
		if cp != nil {
			if cp.LedgerID != "" && cp.LedgerID != ledgerID {
				cleanup()
				return nil, fmt.Errorf("%w: checkpoint ledger_id %q != %q", ErrCheckpointMismatch, cp.LedgerID, ledgerID)
			}
			if cp.Seq > last.Seq {
				cleanup()
				return nil, fmt.Errorf("%w: checkpoint seq %d ahead of ledger seq %d", ErrCheckpointMismatch, cp.Seq, last.Seq)
			}
		}
	case scan.truncatedTail || scan.validOffset == 0:
		// Empty file or only a torn first record: start a fresh chain.
		ledgerID = opts.LedgerID
		if ledgerID == "" {
			ledgerID = DefaultLedgerID
		}
		g, err := newGenesis(ledgerID, opts.Now().UTC().Format(time.RFC3339Nano))
		if err != nil {
			cleanup()
			return nil, err
		}
		line, err := json.Marshal(g)
		if err != nil {
			cleanup()
			return nil, err
		}
		line = append(line, '\n')
		if _, err := f.WriteAt(line, 0); err != nil {
			cleanup()
			return nil, err
		}
		if err := f.Sync(); err != nil {
			cleanup()
			return nil, err
		}
		if dir := filepath.Dir(opts.Path); dir != "." {
			_ = syncDir(dir)
		}
		if cp != nil {
			cleanup()
			return nil, fmt.Errorf("%w: checkpoint exists but ledger is empty", ErrCheckpointMismatch)
		}
		last = g
		scan.validOffset = int64(len(line))
	default:
		cleanup()
		return nil, fmt.Errorf("%w: no genesis block found", ErrChainBroken)
	}

	w := &Writer{
		path:               opts.Path,
		checkpointPath:     opts.CheckpointPath,
		checkpointInterval: opts.CheckpointInterval,
		ledgerID:           ledgerID,
		now:                opts.Now,
		f:                  f,
		offset:             scan.validOffset,
		last:               last,
	}
	if w.checkpointPath != "" {
		// Ensure a checkpoint exists for a brand-new ledger, and immediately
		// verify an existing checkpoint against the last scanned record.
		if cp == nil {
			if _, err := w.writeCheckpointLocked(); err != nil {
				_ = w.Close()
				return nil, err
			}
		} else if cp.Seq == last.Seq && cp.Hash != last.Hash {
			_ = w.Close()
			return nil, fmt.Errorf("%w: checkpoint hash mismatch at seq %d", ErrCheckpointMismatch, cp.Seq)
		}
	}
	return w, nil
}

type scanResult struct {
	count         int64
	last          Entry
	ledgerID      string
	validOffset   int64
	truncatedTail bool
}

func scanFile(f *os.File, cp *Checkpoint) (scanResult, error) {
	var res scanResult
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return res, err
	}
	reader := bufio.NewReaderSize(f, 128*1024)
	offset := int64(0)
	sawCheckpointEntry := false

	for {
		line, err := reader.ReadBytes('\n')
		if len(line) > 0 {
			if line[len(line)-1] != '\n' {
				// Torn tail from an interrupted append; recoverable.
				res.truncatedTail = true
				break
			}
			complete := line[:len(line)-1]
			complete = bytes.TrimSuffix(complete, []byte{'\r'})
			if len(bytes.TrimSpace(complete)) == 0 {
				return res, fmt.Errorf("%w: blank line at offset %d", ErrChainBroken, offset)
			}
			var e Entry
			dec := json.NewDecoder(bytes.NewReader(complete))
			dec.DisallowUnknownFields()
			if derr := dec.Decode(&e); derr != nil {
				return res, fmt.Errorf("%w: invalid json at offset %d: %v", ErrChainBroken, offset, derr)
			}
			if verr := e.Verify(); verr != nil {
				return res, verr
			}
			if res.count == 0 {
				if e.Version != Version {
					return res, fmt.Errorf("%w: unsupported ledger version %d", ErrChainBroken, e.Version)
				}
				lid, gerr := genesisLedgerID(e)
				if gerr != nil {
					return res, gerr
				}
				res.ledgerID = lid
			} else {
				if e.Seq != res.last.Seq+1 {
					return res, fmt.Errorf("%w: seq gap: got %d want %d", ErrChainBroken, e.Seq, res.last.Seq+1)
				}
				if e.PrevHash != res.last.Hash {
					return res, fmt.Errorf("%w: prev_hash mismatch at seq %d", ErrChainBroken, e.Seq)
				}
			}
			if cp != nil && cp.Seq == e.Seq {
				sawCheckpointEntry = true
				if cp.Hash != e.Hash {
					return res, fmt.Errorf("%w: checkpoint hash mismatch at seq %d", ErrCheckpointMismatch, e.Seq)
				}
			}
			res.last = e
			res.count++
			offset += int64(len(line))
			res.validOffset = offset
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return res, err
		}
	}
	if cp != nil {
		if cp.Seq > res.last.Seq || !sawCheckpointEntry {
			if !(res.count == 0 && res.truncatedTail && cp.Seq >= 0) {
				return res, fmt.Errorf("%w: checkpoint seq %d not found in ledger (last=%d)", ErrCheckpointMismatch, cp.Seq, res.last.Seq)
			}
		}
	}
	return res, nil
}

// Last returns a copy of the most recently committed entry.
func (w *Writer) Last() Entry {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.last
}

func (w *Writer) LedgerID() string { return w.ledgerID }
func (w *Writer) Offset() int64    { return w.offset }

// Append writes exactly one hash-chained entry and fsyncs the JSONL mirror
// before returning. A checkpoint is written atomically when the sequence hits
// the configured interval.
func (w *Writer) Append(in AppendInput) (*Entry, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return nil, ErrClosed
	}
	if strings.TrimSpace(in.EventType) == "" {
		return nil, fmt.Errorf("%w: empty event_type", ErrInvalidAppend)
	}
	var payload json.RawMessage
	if in.Payload != nil {
		switch p := in.Payload.(type) {
		case json.RawMessage:
			payload = p
		case []byte:
			payload = p
		default:
			raw, err := json.Marshal(p)
			if err != nil {
				return nil, fmt.Errorf("%w: payload: %v", ErrInvalidAppend, err)
			}
			payload = raw
		}
		canon, err := canonicaljson.Canonicalize(payload)
		if err != nil {
			return nil, fmt.Errorf("%w: payload not valid JSON: %v", ErrInvalidAppend, err)
		}
		payload = canon
	}
	e := Entry{
		Version:      Version,
		Seq:          w.last.Seq + 1,
		Timestamp:    w.now().UTC().Format(time.RFC3339Nano),
		PrevHash:     w.last.Hash,
		EventType:    in.EventType,
		Actor:        in.Actor,
		ManifestID:   in.ManifestID,
		ManifestHash: in.ManifestHash,
		SessionID:    in.SessionID,
		DecisionID:   in.DecisionID,
		Payload:      payload,
	}
	h, err := e.ComputeHash()
	if err != nil {
		return nil, err
	}
	e.Hash = h
	line, err := json.Marshal(e)
	if err != nil {
		return nil, err
	}
	line = append(line, '\n')

	start := w.offset
	n, werr := w.f.WriteAt(line, start)
	if werr != nil || n != len(line) {
		// Best-effort truncate back to the last committed offset so the file
		// never contains a partial committed record for this writer.
		_ = w.f.Truncate(start)
		_ = w.f.Sync()
		if werr == nil {
			werr = io.ErrShortWrite
		}
		return nil, werr
	}
	if err := w.f.Sync(); err != nil {
		_ = w.f.Truncate(start)
		_ = w.f.Sync()
		return nil, err
	}
	w.offset = start + int64(len(line))
	w.last = e

	if w.checkpointPath != "" && w.checkpointInterval > 0 && e.Seq > 0 && e.Seq%w.checkpointInterval == 0 {
		if _, err := w.writeCheckpointLocked(); err != nil {
			return &e, err
		}
	}
	out := e
	return &out, nil
}

func (w *Writer) writeCheckpointLocked() (*Checkpoint, error) {
	cp := &Checkpoint{
		Version:   Version,
		LedgerID:  w.ledgerID,
		Seq:       w.last.Seq,
		Hash:      w.last.Hash,
		Timestamp: w.last.Timestamp,
	}
	if err := writeCheckpointAtomic(w.checkpointPath, cp); err != nil {
		return nil, err
	}
	return cp, nil
}

// Checkpoint writes a checkpoint immediately.
func (w *Writer) Checkpoint() (*Checkpoint, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return nil, ErrClosed
	}
	if w.checkpointPath == "" {
		return nil, errors.New("ledger: checkpoint path not configured")
	}
	return w.writeCheckpointLocked()
}

func writeCheckpointAtomic(path string, cp *Checkpoint) error {
	dir := filepath.Dir(path)
	if dir != "." {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return err
		}
	}
	raw, err := json.MarshalIndent(cp, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	tmp, err := os.CreateTemp(dir, ".checkpoint-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	if dir != "." {
		_ = syncDir(dir)
	}
	return nil
}

func loadCheckpoint(path string) (*Checkpoint, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cp Checkpoint
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cp); err != nil {
		return nil, fmt.Errorf("%w: invalid checkpoint JSON: %v", ErrCheckpointMismatch, err)
	}
	if cp.Version != Version || cp.Seq < 0 || len(cp.Hash) != 64 {
		return nil, fmt.Errorf("%w: malformed checkpoint", ErrCheckpointMismatch)
	}
	return &cp, nil
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func (w *Writer) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return nil
	}
	w.closed = true
	var firstErr error
	if err := w.f.Sync(); err != nil {
		firstErr = err
	}
	if err := syscall.Flock(int(w.f.Fd()), syscall.LOCK_UN); err != nil && firstErr == nil {
		firstErr = err
	}
	if err := w.f.Close(); err != nil && firstErr == nil {
		firstErr = err
	}
	return firstErr
}

// VerifyResult summarizes an offline ledger verification.
type VerifyResult struct {
	Entries  int64
	LastSeq  int64
	LastHash string
	LedgerID string
}

// VerifyFile strictly verifies every record in a ledger JSONL file. A torn
// trailing line is reported as ErrChainBroken; run Open first to recover.
func VerifyFile(path string) (*VerifyResult, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	reader := bufio.NewReaderSize(f, 128*1024)
	res := &VerifyResult{LastSeq: -1}
	var prev Entry
	for {
		line, err := reader.ReadBytes('\n')
		if len(line) > 0 {
			if line[len(line)-1] != '\n' {
				return res, fmt.Errorf("%w: truncated trailing record", ErrChainBroken)
			}
			raw := bytes.TrimSuffix(line[:len(line)-1], []byte{'\r'})
			if len(bytes.TrimSpace(raw)) == 0 {
				return res, fmt.Errorf("%w: blank line", ErrChainBroken)
			}
			var e Entry
			dec := json.NewDecoder(bytes.NewReader(raw))
			dec.DisallowUnknownFields()
			if derr := dec.Decode(&e); derr != nil {
				return res, fmt.Errorf("%w: invalid json: %v", ErrChainBroken, derr)
			}
			if verr := e.Verify(); verr != nil {
				return res, verr
			}
			if res.Entries == 0 {
				lid, gerr := genesisLedgerID(e)
				if gerr != nil {
					return res, gerr
				}
				res.LedgerID = lid
			} else {
				if e.Seq != prev.Seq+1 {
					return res, fmt.Errorf("%w: seq gap at %d", ErrChainBroken, e.Seq)
				}
				if e.PrevHash != prev.Hash {
					return res, fmt.Errorf("%w: prev_hash mismatch at seq %d", ErrChainBroken, e.Seq)
				}
			}
			prev = e
			res.Entries++
			res.LastSeq = e.Seq
			res.LastHash = e.Hash
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return res, err
		}
	}
	if res.Entries == 0 {
		return res, fmt.Errorf("%w: empty ledger", ErrChainBroken)
	}
	return res, nil
}
