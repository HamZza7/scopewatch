package diff

import (
	"encoding/json"
	"errors"
	"reflect"
	"testing"
)

func mustObserve(t *testing.T, e *Engine, asset string, snapshot string) Result {
	t.Helper()
	res, err := e.Observe(asset, json.RawMessage(snapshot))
	if err != nil {
		t.Fatalf("Observe(%s, %s): %v", asset, snapshot, err)
	}
	return res
}

func mustRaw(t *testing.T, s string) json.RawMessage {
	t.Helper()
	// Validate the expected literal is JSON, then return it.
	if !json.Valid([]byte(s)) {
		t.Fatalf("test literal is not JSON: %s", s)
	}
	return json.RawMessage(s)
}

func TestFlattenJSONPointersAndEmptyContainers(t *testing.T) {
	got, err := Flatten([]byte(`{"b":[10,{"x/y":true,"til~de":null}],"a":{"":1},"empty_obj":{},"empty_arr":[],"num":1.0}`))
	if err != nil {
		t.Fatalf("Flatten: %v", err)
	}
	want := map[string]json.RawMessage{
		"/a/":          json.RawMessage(`1`),
		"/b/0":         json.RawMessage(`10`),
		"/b/1/til~0de": json.RawMessage(`null`),
		"/b/1/x~1y":    json.RawMessage(`true`),
		"/empty_arr":   json.RawMessage(`[]`),
		"/empty_obj":   json.RawMessage(`{}`),
		"/num":         json.RawMessage(`1`),
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Flatten =\n%#v\nwant\n%#v", got, want)
	}
	// Whitespace, key order and numeric spelling are normalized.
	a, err := Flatten([]byte(`{"x": 1.0,"y": {"b": true, "a": false}}`))
	if err != nil {
		t.Fatal(err)
	}
	b, err := Flatten([]byte(`{"y":{"a":false,"b":true},"x":1}`))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(a, b) {
		t.Fatalf("equivalent JSON flattened differently: %#v vs %#v", a, b)
	}
	if _, err := Flatten([]byte(`{bad`)); !errors.Is(err, ErrInvalidSnapshot) {
		t.Fatalf("invalid JSON error = %v, want ErrInvalidSnapshot", err)
	}
	if _, err := Flatten(nil); !errors.Is(err, ErrInvalidSnapshot) {
		t.Fatalf("nil snapshot error = %v, want ErrInvalidSnapshot", err)
	}
}

func TestTwoObservationConfirmation(t *testing.T) {
	e, err := NewEngine(Options{})
	if err != nil {
		t.Fatal(err)
	}
	obs1 := mustObserve(t, e, "asset-1", `{"title":"A","nested":{"count":1},"tags":["a","b"],"gone":"soon"}`)
	if !obs1.BaselineEstablished || obs1.ObservationSeq != 1 || len(obs1.Changes) != 0 || len(obs1.Pending) != 0 {
		t.Fatalf("obs1 = %+v", obs1)
	}

	changed := `{"title":"B","nested":{"count":2},"tags":["a","c"],"fresh":{"x":1}}`
	obs2 := mustObserve(t, e, "asset-1", changed)
	if obs2.BaselineEstablished || len(obs2.Changes) != 0 || len(obs2.Flakes) != 0 {
		t.Fatalf("obs2 should only stage candidates: %+v", obs2)
	}
	if len(obs2.Pending) != 5 {
		t.Fatalf("obs2 pending = %+v, want 5 candidates", obs2.Pending)
	}
	wantPending := []PendingChange{
		{Path: "/fresh/x", Kind: KindAdded, Candidate: mustRaw(t, `1`), Observations: 1, FirstSeenSeq: 2},
		{Path: "/gone", Kind: KindRemoved, Observations: 1, FirstSeenSeq: 2},
		{Path: "/nested/count", Kind: KindModified, Candidate: mustRaw(t, `2`), Observations: 1, FirstSeenSeq: 2},
		{Path: "/tags/1", Kind: KindModified, Candidate: mustRaw(t, `"c"`), Observations: 1, FirstSeenSeq: 2},
		{Path: "/title", Kind: KindModified, Candidate: mustRaw(t, `"B"`), Observations: 1, FirstSeenSeq: 2},
	}
	if !reflect.DeepEqual(obs2.Pending, wantPending) {
		t.Fatalf("obs2 pending =\n%+v\nwant\n%+v", obs2.Pending, wantPending)
	}

	obs3 := mustObserve(t, e, "asset-1", changed)
	wantChanges := []Change{
		{Path: "/fresh/x", Kind: KindAdded, NewValue: json.RawMessage(`1`), FirstSeenSeq: 2, ConfirmedAtSeq: 3},
		{Path: "/gone", Kind: KindRemoved, OldValue: json.RawMessage(`"soon"`), FirstSeenSeq: 2, ConfirmedAtSeq: 3},
		{Path: "/nested/count", Kind: KindModified, OldValue: json.RawMessage(`1`), NewValue: json.RawMessage(`2`), FirstSeenSeq: 2, ConfirmedAtSeq: 3},
		{Path: "/tags/1", Kind: KindModified, OldValue: json.RawMessage(`"b"`), NewValue: json.RawMessage(`"c"`), FirstSeenSeq: 2, ConfirmedAtSeq: 3},
		{Path: "/title", Kind: KindModified, OldValue: json.RawMessage(`"A"`), NewValue: json.RawMessage(`"B"`), FirstSeenSeq: 2, ConfirmedAtSeq: 3},
	}
	if !reflect.DeepEqual(obs3.Changes, wantChanges) {
		t.Fatalf("obs3 changes =\n%+v\nwant\n%+v", obs3.Changes, wantChanges)
	}
	if len(obs3.Pending) != 0 || len(obs3.Flakes) != 0 || len(obs3.Volatile) != 0 {
		t.Fatalf("obs3 should leave only confirmed changes: %+v", obs3)
	}

	// Baseline advanced, so a third identical observation is quiet.
	obs4 := mustObserve(t, e, "asset-1", changed)
	if len(obs4.Changes) != 0 || len(obs4.Pending) != 0 || len(obs4.Flakes) != 0 || obs4.ObservationSeq != 4 {
		t.Fatalf("obs4 = %+v, want quiet observation", obs4)
	}
}

func TestConfirmationsGreaterThanTwo(t *testing.T) {
	e, err := NewEngine(Options{Confirmations: 3})
	if err != nil {
		t.Fatal(err)
	}
	mustObserve(t, e, "a", `{"x":1}`)
	obs2 := mustObserve(t, e, "a", `{"x":2}`)
	obs3 := mustObserve(t, e, "a", `{"x":2}`)
	if len(obs2.Changes) != 0 || len(obs3.Changes) != 0 {
		t.Fatalf("change confirmed before 3 observations: obs2=%+v obs3=%+v", obs2, obs3)
	}
	if len(obs3.Pending) != 1 || obs3.Pending[0].Observations != 2 {
		t.Fatalf("obs3 pending = %+v, want observations=2", obs3.Pending)
	}
	obs4 := mustObserve(t, e, "a", `{"x":2}`)
	if len(obs4.Changes) != 1 || obs4.Changes[0].FirstSeenSeq != 2 || obs4.Changes[0].ConfirmedAtSeq != 4 {
		t.Fatalf("obs4 = %+v, want confirmation at seq 4", obs4)
	}
}

func TestFlakesRevertedAndSuperseded(t *testing.T) {
	// A high volatility threshold keeps /a from being suppressed as volatile
	// while this test exercises flake resolution across several transitions.
	e, err := NewEngine(Options{VolatilityThreshold: 100})
	if err != nil {
		t.Fatal(err)
	}
	mustObserve(t, e, "a", `{"a":"A","b":"B"}`) // seq 1 baseline

	// Revert to baseline before confirmation -> flake, no change.
	mustObserve(t, e, "a", `{"a":"T","b":"B"}`)         // seq 2
	obs3 := mustObserve(t, e, "a", `{"a":"A","b":"B"}`) // seq 3
	wantFlakes := []Flake{{
		Path:             "/a",
		Reason:           FlakeReverted,
		BaselinePresent:  true,
		Baseline:         json.RawMessage(`"A"`),
		TransientPresent: true,
		Transient:        json.RawMessage(`"T"`),
		ObservedPresent:  true,
		Observed:         json.RawMessage(`"A"`),
		FirstSeenSeq:     2,
		ResolvedSeq:      3,
	}}
	if !reflect.DeepEqual(obs3.Flakes, wantFlakes) {
		t.Fatalf("revert flakes = %+v, want %+v", obs3.Flakes, wantFlakes)
	}
	if len(obs3.Changes) != 0 || len(obs3.Pending) != 0 {
		t.Fatalf("revert result = %+v", obs3)
	}

	// Candidate replaced by a different value before confirmation -> flake
	// (superseded) and a new candidate is staged.
	mustObserve(t, e, "a", `{"a":"T1","b":"B"}`)         // seq 4
	obs5 := mustObserve(t, e, "a", `{"a":"T2","b":"B"}`) // seq 5
	if len(obs5.Flakes) != 1 || obs5.Flakes[0].Reason != FlakeSuperseded ||
		string(obs5.Flakes[0].Transient) != `"T1"` || string(obs5.Flakes[0].Observed) != `"T2"` ||
		obs5.Flakes[0].FirstSeenSeq != 4 || obs5.Flakes[0].ResolvedSeq != 5 {
		t.Fatalf("superseded flake = %+v", obs5.Flakes)
	}
	if len(obs5.Changes) != 0 || len(obs5.Pending) != 1 || obs5.Pending[0].Candidate == nil ||
		string(obs5.Pending[0].Candidate) != `"T2"` || obs5.Pending[0].FirstSeenSeq != 5 {
		t.Fatalf("superseded pending = %+v changes=%+v", obs5.Pending, obs5.Changes)
	}
	obs6 := mustObserve(t, e, "a", `{"a":"T2","b":"B"}`) // seq 6
	if len(obs6.Changes) != 1 || obs6.Changes[0].OldValue == nil || string(obs6.Changes[0].OldValue) != `"A"` ||
		string(obs6.Changes[0].NewValue) != `"T2"` || obs6.Changes[0].FirstSeenSeq != 5 || obs6.Changes[0].ConfirmedAtSeq != 6 {
		t.Fatalf("after supersede confirmed = %+v", obs6.Changes)
	}

	// Reverted removal and addition flakes preserve presence flags.
	mustObserve(t, e, "a", `{"a":"T2","b":"B"}`) // seq 7, quiet
	obs8 := mustObserve(t, e, "a", `{}`)         // seq 8, stage removals of /a and /b
	if len(obs8.Pending) != 2 {
		t.Fatalf("removal pending = %+v", obs8.Pending)
	}
	obs9 := mustObserve(t, e, "a", `{"a":"T2","b":"B"}`) // seq 9
	if len(obs9.Flakes) != 2 {
		t.Fatalf("reverted removals flakes = %+v", obs9.Flakes)
	}
	for _, f := range obs9.Flakes {
		if f.Reason != FlakeReverted || !f.ObservedPresent || f.TransientPresent {
			t.Errorf("reverted removal flake = %+v", f)
		}
	}
	obs10 := mustObserve(t, e, "a", `{"a":"T2","b":"B","c":"C"}`) // seq 10
	if len(obs10.Pending) != 1 || obs10.Pending[0].Kind != KindAdded || obs10.Pending[0].Candidate == nil {
		t.Fatalf("addition pending = %+v", obs10.Pending)
	}
	obs11 := mustObserve(t, e, "a", `{"a":"T2","b":"B"}`) // seq 11
	if len(obs11.Flakes) != 1 {
		t.Fatalf("reverted addition flakes = %+v", obs11.Flakes)
	}
	f := obs11.Flakes[0]
	if f.Path != "/c" || f.Reason != FlakeReverted || f.BaselinePresent || !f.TransientPresent ||
		string(f.Transient) != `"C"` || f.ObservedPresent || f.Observed != nil {
		t.Fatalf("reverted addition flake = %+v", f)
	}
}

func TestVolatileSuppressionAndRecovery(t *testing.T) {
	e, err := NewEngine(Options{Confirmations: 2, VolatilityThreshold: 2, VolatilityWindow: 4})
	if err != nil {
		t.Fatal(err)
	}
	mustObserve(t, e, "asset", `{"title":"v0","stable":"s"}`)

	obs2 := mustObserve(t, e, "asset", `{"title":"v1","stable":"s"}`)
	if len(obs2.Pending) != 1 || len(obs2.Volatile) != 0 {
		t.Fatalf("obs2 = %+v", obs2)
	}
	obs3 := mustObserve(t, e, "asset", `{"title":"v2","stable":"s"}`)
	if len(obs3.Flakes) != 1 || obs3.Flakes[0].Reason != FlakeSuperseded || len(obs3.Volatile) != 0 || len(obs3.Pending) != 1 {
		t.Fatalf("obs3 = %+v", obs3)
	}
	// Third transition inside the 4-observation window exceeds threshold 2.
	obs4 := mustObserve(t, e, "asset", `{"title":"v3","stable":"s"}`)
	if len(obs4.Changes) != 0 || len(obs4.Flakes) != 0 || len(obs4.Pending) != 0 {
		t.Fatalf("volatile path must not emit changes/flakes/pending: %+v", obs4)
	}
	if len(obs4.Volatile) != 1 || obs4.Volatile[0] != (VolatilePath{Path: "/title", Transitions: 3, Window: 4}) {
		t.Fatalf("obs4 volatile = %+v", obs4.Volatile)
	}

	obs5 := mustObserve(t, e, "asset", `{"title":"v4","stable":"s"}`)
	if len(obs5.Changes) != 0 || len(obs5.Pending) != 0 || len(obs5.Volatile) != 1 || obs5.Volatile[0].Transitions != 4 {
		t.Fatalf("obs5 volatile = %+v", obs5)
	}
	// No transition at seq 6 and 7: the sliding window drains.
	obs6 := mustObserve(t, e, "asset", `{"title":"v4","stable":"s"}`)
	if len(obs6.Volatile) != 1 || obs6.Volatile[0].Transitions != 3 {
		t.Fatalf("obs6 volatile = %+v", obs6)
	}
	obs7 := mustObserve(t, e, "asset", `{"title":"v4","stable":"s"}`)
	if len(obs7.Volatile) != 0 || len(obs7.Changes) != 0 || len(obs7.Pending) != 0 || len(obs7.Flakes) != 0 {
		t.Fatalf("obs7 should cool down and rebase silently: %+v", obs7)
	}

	// After cooling, a normal two-observation confirmation works from v4.
	obs8 := mustObserve(t, e, "asset", `{"title":"v5","stable":"s"}`)
	if len(obs8.Pending) != 1 || string(obs8.Pending[0].Candidate) != `"v5"` || obs8.Pending[0].FirstSeenSeq != 8 || len(obs8.Volatile) != 0 {
		t.Fatalf("obs8 pending = %+v volatile=%+v", obs8.Pending, obs8.Volatile)
	}
	obs9 := mustObserve(t, e, "asset", `{"title":"v5","stable":"s"}`)
	if len(obs9.Changes) != 1 || obs9.Changes[0].Path != "/title" ||
		string(obs9.Changes[0].OldValue) != `"v4"` || string(obs9.Changes[0].NewValue) != `"v5"` ||
		obs9.Changes[0].FirstSeenSeq != 8 || obs9.Changes[0].ConfirmedAtSeq != 9 {
		t.Fatalf("obs9 changes = %+v", obs9.Changes)
	}
}

func TestImmediateConfirmationWhenConfirmationsIsOne(t *testing.T) {
	e, err := NewEngine(Options{Confirmations: 1, VolatilityThreshold: 5, VolatilityWindow: 10})
	if err != nil {
		t.Fatal(err)
	}
	mustObserve(t, e, "a", `{"a":1}`)
	obs2 := mustObserve(t, e, "a", `{"a":2,"b":3}`)
	want := []Change{
		{Path: "/a", Kind: KindModified, OldValue: json.RawMessage(`1`), NewValue: json.RawMessage(`2`), FirstSeenSeq: 2, ConfirmedAtSeq: 2},
		{Path: "/b", Kind: KindAdded, NewValue: json.RawMessage(`3`), FirstSeenSeq: 2, ConfirmedAtSeq: 2},
	}
	if !reflect.DeepEqual(obs2.Changes, want) || len(obs2.Pending) != 0 {
		t.Fatalf("confirmations=1 obs2 = %+v, want %+v", obs2, want)
	}
	obs3 := mustObserve(t, e, "a", `{"a":2}`)
	if len(obs3.Changes) != 1 || obs3.Changes[0].Path != "/b" || obs3.Changes[0].Kind != KindRemoved || string(obs3.Changes[0].OldValue) != `3` {
		t.Fatalf("confirmations=1 removal = %+v", obs3.Changes)
	}
}

func TestIndependentAssetsInvalidInputAndOptions(t *testing.T) {
	for _, opts := range []Options{
		{Confirmations: -1},
		{VolatilityThreshold: -1},
		{VolatilityWindow: -1},
	} {
		if _, err := NewEngine(opts); !errors.Is(err, ErrInvalidOptions) {
			t.Errorf("NewEngine(%+v) error = %v, want ErrInvalidOptions", opts, err)
		}
	}
	e, err := NewEngine(Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Observe("", json.RawMessage(`{}`)); !errors.Is(err, ErrInvalidSnapshot) {
		t.Fatalf("empty asset error = %v", err)
	}
	mustObserve(t, e, "asset-A", `{"x":1}`)
	mustObserve(t, e, "asset-B", `{"x":100}`)
	// Invalid snapshot must not consume a sequence number.
	if _, err := e.Observe("asset-A", json.RawMessage(`{bad`)); !errors.Is(err, ErrInvalidSnapshot) {
		t.Fatalf("invalid snapshot error = %v", err)
	}
	// Assets are independent: B changes do not affect A, sequences are per asset.
	obsB := mustObserve(t, e, "asset-B", `{"x":101}`)
	if obsB.ObservationSeq != 2 || len(obsB.Pending) != 1 || obsB.Pending[0].Kind != KindModified {
		t.Fatalf("asset-B obs2 = %+v", obsB)
	}
	obsA := mustObserve(t, e, "asset-A", `{"x":1}`)
	if obsA.ObservationSeq != 2 || len(obsA.Changes) != 0 || len(obsA.Pending) != 0 || obsA.BaselineEstablished {
		t.Fatalf("asset-A obs2 = %+v", obsA)
	}
	// Change to JSON null is distinct from absence.
	obsNull := mustObserve(t, e, "asset-B", `{"x":null}`)
	if len(obsNull.Flakes) != 1 || obsNull.Flakes[0].Reason != FlakeSuperseded || len(obsNull.Pending) != 1 ||
		obsNull.Pending[0].Kind != KindModified || string(obsNull.Pending[0].Candidate) != `null` {
		t.Fatalf("null change handling = %+v", obsNull)
	}
}

func TestResultJSONShape(t *testing.T) {
	e, err := NewEngine(Options{})
	if err != nil {
		t.Fatal(err)
	}
	mustObserve(t, e, "a", `{"x":1}`)
	res := mustObserve(t, e, "a", `{"x":2}`)
	raw, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"asset_id", "observation_seq", "confirmed_changes", "flakes", "pending_changes", "volatile_paths"} {
		if _, ok := decoded[key]; !ok {
			t.Errorf("result JSON missing %q: %s", key, raw)
		}
	}
	if decoded["asset_id"] != "a" || decoded["observation_seq"].(float64) != 2 {
		t.Errorf("decoded result = %v", decoded)
	}
}
