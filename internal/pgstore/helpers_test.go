package pgstore

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestNormalizeSnapshotInput(t *testing.T) {
	fixed := time.Date(2026, 2, 3, 4, 5, 6, 0, time.FixedZone("x", 3600))
	in, canon, hash, err := normalizeSnapshotInput(SnapshotInput{
		TenantID:   " t1 ",
		AssetType:  " host ",
		AssetKey:   " host:Example.com ",
		AssetName:  " Example ",
		Data:       json.RawMessage(`{ "b": 2, "a": 1 }`),
		ManifestID: "mf1",
		ObservedAt: fixed,
	})
	if err != nil {
		t.Fatalf("normalizeSnapshotInput: %v", err)
	}
	if in.TenantID != "t1" || in.AssetType != "host" || in.AssetKey != "host:Example.com" || in.AssetName != "Example" {
		t.Fatalf("normalized input = %+v", in)
	}
	if string(canon) != `{"a":1,"b":2}` {
		t.Fatalf("canonical data = %s", canon)
	}
	if len(hash) != 64 || !strings.Contains("0123456789abcdef", hash[:1]) {
		t.Fatalf("hash = %q", hash)
	}
	if in.ObservedAt.Location() != time.UTC || in.ObservedAt.Hour() != 3 {
		t.Fatalf("ObservedAt = %v, want UTC 03:05:06", in.ObservedAt)
	}
	_, canon2, hash2, err := normalizeSnapshotInput(SnapshotInput{
		TenantID: "t1", AssetType: "host", AssetKey: "k", Data: json.RawMessage(`{"a":1,"b":2}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	if string(canon2) != string(canon) || hash2 != hash {
		t.Fatalf("equivalent observations must canonicalize identically: %s/%s vs %s/%s", canon2, hash2, canon, hash)
	}

	bad := []SnapshotInput{
		{AssetType: "host", AssetKey: "k", Data: json.RawMessage(`{}`)},
		{TenantID: "t", AssetKey: "k", Data: json.RawMessage(`{}`)},
		{TenantID: "t", AssetType: "host", Data: json.RawMessage(`{}`)},
		{TenantID: "t", AssetType: "host", AssetKey: "k"},
		{TenantID: "t", AssetType: "host", AssetKey: "k", Data: json.RawMessage(`{bad`)},
		{TenantID: "t", AssetType: "host", AssetKey: "k", Data: json.RawMessage(`{"a":1} trailing`)},
		{TenantID: strings.Repeat("t", 129), AssetType: "host", AssetKey: "k", Data: json.RawMessage(`{}`)},
		{TenantID: "t", AssetType: "host", AssetKey: "k", AssetName: strings.Repeat("n", 513), Data: json.RawMessage(`{}`)},
		{TenantID: "t", AssetType: "host", AssetKey: "k", Data: json.RawMessage(`"` + strings.Repeat("x", MaxSnapshotBytes) + `"`)},
	}
	for i, in := range bad {
		if _, _, _, err := normalizeSnapshotInput(in); !errors.Is(err, ErrInvalidSnapshot) {
			t.Errorf("bad input %d: err = %v, want ErrInvalidSnapshot", i, err)
		}
	}
}

func TestRetentionPolicyValidationWithoutDatabase(t *testing.T) {
	s := &Store{}
	if _, err := s.ApplyRetention(t.Context(), RetentionPolicy{}); !errors.Is(err, ErrInvalidRetention) {
		t.Fatalf("zero max age error = %v", err)
	}
	if _, err := s.ApplyRetention(t.Context(), RetentionPolicy{MaxAge: time.Hour, KeepLast: -1}); !errors.Is(err, ErrInvalidRetention) {
		t.Fatalf("negative keep_last error = %v", err)
	}
	if _, err := s.RecordSnapshot(t.Context(), SnapshotInput{}); err == nil {
		t.Fatal("closed store should reject RecordSnapshot")
	}
	if _, err := s.ApplyRetention(t.Context(), RetentionPolicy{MaxAge: time.Hour}); err == nil {
		t.Fatal("closed store should reject ApplyRetention")
	}
}

func TestNormalizeGraphObjects(t *testing.T) {
	n, err := normalizeGraphNode(GraphNode{TenantID: "t1", Key: "host:a", Kind: "host", Props: json.RawMessage(`{"z":1, "a":2}`)})
	if err != nil {
		t.Fatalf("normalizeGraphNode: %v", err)
	}
	if n.Name != "host:a" || string(n.Props) != `{"a":2,"z":1}` {
		t.Fatalf("normalized node = %+v props=%s", n, n.Props)
	}
	n, err = normalizeGraphNode(GraphNode{TenantID: "t1", Key: "k", Kind: "kind"})
	if err != nil || string(n.Props) != `{}` {
		t.Fatalf("nil props should default to {}: %+v err=%v", n, err)
	}
	badNodes := []GraphNode{
		{TenantID: "t", Key: "k", Kind: "kind", Props: json.RawMessage(`[1,2]`)},
		{TenantID: "t", Key: "k", Kind: "kind", Props: json.RawMessage(`"str"`)},
		{TenantID: "t", Key: "k", Kind: "kind", Props: json.RawMessage(`{bad`)},
		{TenantID: "t", Key: "k", Kind: "kind", Props: json.RawMessage(`{"x":"` + strings.Repeat("y", MaxGraphPropsBytes) + `"}`)},
		{TenantID: "t", Key: "k"},
		{TenantID: "t", Kind: "kind"},
		{TenantID: "t", Key: "k", Kind: "kind", Name: strings.Repeat("n", 513)},
	}
	for i, n := range badNodes {
		if _, err := normalizeGraphNode(n); !errors.Is(err, ErrInvalidGraphObject) {
			t.Errorf("bad node %d: err = %v, want ErrInvalidGraphObject", i, err)
		}
	}
	e, err := normalizeGraphEdge(GraphEdge{TenantID: "t1", Key: "e1", Kind: "cname", Src: "a", Dst: "b"})
	if err != nil || string(e.Props) != `{}` {
		t.Fatalf("normalizeGraphEdge = %+v err=%v", e, err)
	}
	badEdges := []GraphEdge{
		{TenantID: "t", Key: "e", Kind: "k", Src: "a"},
		{TenantID: "t", Key: "e", Kind: "k", Dst: "b"},
		{TenantID: "t", Key: "e", Kind: "k", Src: "a", Dst: "b", Props: json.RawMessage(`[1]`)},
	}
	for i, e := range badEdges {
		if _, err := normalizeGraphEdge(e); !errors.Is(err, ErrInvalidGraphObject) {
			t.Errorf("bad edge %d: err = %v, want ErrInvalidGraphObject", i, err)
		}
	}
	if _, err := (&Store{}).UpsertNode(t.Context(), GraphNode{}); !errors.Is(err, ErrInvalidGraphObject) {
		t.Fatalf("invalid node before DB check: %v", err)
	}
	if _, err := (&Store{}).SetBudget(t.Context(), "", 1, 1); !errors.Is(err, ErrInvalidGraphObject) {
		t.Fatalf("empty tenant budget error: %v", err)
	}
	if _, err := (&Store{}).UpsertNode(t.Context(), GraphNode{TenantID: "t", Key: "k", Kind: "kind"}); err == nil {
		t.Fatal("closed store should reject valid node")
	}
}

func TestAGTypeDecoders(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want string
	}{
		{`"host:example.com"`, "host:example.com"},
		{`"quoted \"x\""`, `quoted "x"`},
	} {
		got, err := agString([]byte(tc.raw))
		if err != nil || got != tc.want {
			t.Errorf("agString(%s) = %q, %v; want %q", tc.raw, got, err, tc.want)
		}
	}
	if _, err := agString([]byte(`123`)); err == nil {
		t.Fatal("agString on number should fail")
	}
	for _, tc := range []struct {
		raw  string
		want int
	}{
		{"0", 0}, {"3", 3}, {" 42 ", 42}, {"5.0", 5},
	} {
		got, err := agCount([]byte(tc.raw))
		if err != nil || got != tc.want {
			t.Errorf("agCount(%q) = %d, %v; want %d", tc.raw, got, err, tc.want)
		}
	}
	for _, raw := range []string{"", "abc", "-1", "1.5", "null"} {
		if _, err := agCount([]byte(raw)); err == nil {
			t.Errorf("agCount(%q) should fail", raw)
		}
	}
}
