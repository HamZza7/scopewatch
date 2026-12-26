package canonicaljson

import (
	"testing"
)

func TestCanonicalizeSortsKeysAndRemovesWhitespace(t *testing.T) {
	in := `{ "b": 1, "a": { "z": "x", "y": true }, "arr": [ 3, { "b": 2, "a": 1 } ] }`
	got, err := Canonicalize([]byte(in))
	if err != nil {
		t.Fatalf("Canonicalize: %v", err)
	}
	want := `{"a":{"y":true,"z":"x"},"arr":[3,{"a":1,"b":2}],"b":1}`
	if string(got) != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}

func TestCanonicalizeStringEscaping(t *testing.T) {
	in := "{\"s\":\"<>&é\\n\\u0001\\\"\\\\\"}"
	got, err := Canonicalize([]byte(in))
	if err != nil {
		t.Fatalf("Canonicalize: %v", err)
	}
	want := "{\"s\":\"<>&é\\n\\u0001\\\"\\\\\"}"
	if string(got) != want {
		t.Fatalf("got  %q\nwant %q", got, want)
	}
}

func TestCanonicalizeNumbers(t *testing.T) {
	in := `{"a":1.0,"b":1e2,"c":0.000001,"d":1e21,"e":1e-7,"f":-0,"g":9007199254740991}`
	got, err := Canonicalize([]byte(in))
	if err != nil {
		t.Fatalf("Canonicalize: %v", err)
	}
	want := `{"a":1,"b":100,"c":0.000001,"d":1e+21,"e":1e-7,"f":0,"g":9007199254740991}`
	if string(got) != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}

func TestCanonicalizeRejectsInvalidInput(t *testing.T) {
	for _, in := range []string{`{"a":1} {"b":2}`, `{"a":`, ``, `{"a":NaN}`} {
		if _, err := Canonicalize([]byte(in)); err == nil {
			t.Errorf("expected error for %q", in)
		}
	}
}

func TestCanonicalizeValueDeterministic(t *testing.T) {
	a, err := CanonicalizeValue(map[string]any{"z": 1, "a": []int{3, 2, 1}, "nested": map[string]string{"b": "x", "a": "y"}})
	if err != nil {
		t.Fatal(err)
	}
	b, err := CanonicalizeValue(map[string]any{"nested": map[string]string{"a": "y", "b": "x"}, "a": []int{3, 2, 1}, "z": 1})
	if err != nil {
		t.Fatal(err)
	}
	if string(a) != string(b) {
		t.Fatalf("non-deterministic output:\n%s\n%s", a, b)
	}
	if string(a) != `{"a":[3,2,1],"nested":{"a":"y","b":"x"},"z":1}` {
		t.Fatalf("unexpected canonical form: %s", a)
	}
}
