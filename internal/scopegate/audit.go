package scopegate

import (
	"context"
	"errors"
	"time"

	"github.com/hamzza7/scopewatch/internal/ledger"
)

const (
	EventScopeAllow = "scope.allow"
	EventScopeDeny  = "scope.deny"
)

// ErrAuditFailed is wrapped whenever a decision cannot be durably recorded.
// An allow decision that fails to audit is never turned into a ConnectGrant.
var ErrAuditFailed = errors.New("scopegate: audit write failed")

// DecisionRecord is the immutable audit payload for one Scope Gate decision.
// DecisionID is the same identifier returned on ConnectGrant for allows, and
// is also stored in the ledger entry's top-level decision_id column.
type DecisionRecord struct {
	DecisionID    string        `json:"decision_id"`
	Allowed       bool          `json:"allowed"`
	ManifestID    string        `json:"manifest_id"`
	ManifestHash  string        `json:"manifest_hash"`
	SessionID     string        `json:"session_id,omitempty"`
	RequestedHost string        `json:"requested_host"`
	CanonicalHost string        `json:"canonical_hostname,omitempty"`
	Port          int           `json:"port"`
	Scheme        string        `json:"scheme"`
	RateKey       string        `json:"rate_key,omitempty"`
	ReasonCode    string        `json:"reason_code,omitempty"`
	Reason        string        `json:"reason,omitempty"`
	Grant         *ConnectGrant `json:"grant,omitempty"`
	DecidedAt     time.Time     `json:"decided_at"`
}

// DecisionSink receives exactly one record for every AuthorizeConnect call
// that reaches a decision. Implementations must be safe for concurrent use
// and must return an error when the record is not durably persisted.
type DecisionSink interface {
	RecordDecision(ctx context.Context, rec DecisionRecord) error
}

// LedgerSink appends every Scope Gate decision to the hash-chained audit
// ledger. It is the production DecisionSink: Gate calls it synchronously and
// fails closed if the append (including fsync) fails.
type LedgerSink struct {
	writer *ledger.Writer
	actor  string
}

// NewLedgerSink wraps a single-writer ledger.Writer. actor identifies the
// component in ledger entries (defaults to "asm-scopegate").
func NewLedgerSink(w *ledger.Writer, actor string) (*LedgerSink, error) {
	if w == nil {
		return nil, errors.New("scopegate: nil ledger writer")
	}
	if actor == "" {
		actor = "asm-scopegate"
	}
	return &LedgerSink{writer: w, actor: actor}, nil
}

func (s *LedgerSink) RecordDecision(_ context.Context, rec DecisionRecord) error {
	if s == nil || s.writer == nil {
		return errors.New("scopegate: ledger sink not initialized")
	}
	if rec.DecisionID == "" {
		return errors.New("scopegate: decision record missing decision_id")
	}
	eventType := EventScopeDeny
	if rec.Allowed {
		eventType = EventScopeAllow
	}
	_, err := s.writer.Append(ledger.AppendInput{
		EventType:    eventType,
		Actor:        s.actor,
		ManifestID:   rec.ManifestID,
		ManifestHash: rec.ManifestHash,
		SessionID:    rec.SessionID,
		DecisionID:   rec.DecisionID,
		Payload:      rec,
	})
	if err != nil {
		return err
	}
	return nil
}
