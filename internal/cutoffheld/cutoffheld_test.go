package cutoffheld

import (
	"encoding/json"
	"errors"
	"slices"
	"testing"
)

type rec struct {
	ID string `json:"id"`
}

// fromJSON is the only way a test outside Add gets a list with creates:
// the way a state file or a report is read.
func fromJSON(t *testing.T, s string) Records[rec] {
	t.Helper()
	var r Records[rec]
	if err := json.Unmarshal([]byte(s), &r); err != nil {
		t.Fatal(err)
	}
	return r
}

// TestAddRefusesWithoutAccounting: while Accounting is false, Add refuses
// every create and hands back the list it was given.
func TestAddRefusesWithoutAccounting(t *testing.T) {
	if Accounting {
		t.Fatal("Accounting is on: replace this test with tests of the old-generation accounting (cut-off note 10.1, 14.2)")
	}
	for _, tc := range []struct {
		name string
		in   Records[rec]
	}{
		{"empty", Records[rec]{}},
		{"two creates", fromJSON(t, `[{"id":"a"},{"id":"b"}]`)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.in.Add(rec{ID: "c"})
			if !errors.Is(err, ErrNeedAccounting) {
				t.Fatalf("Add = %v, want %v", err, ErrNeedAccounting)
			}
			if !slices.Equal(got.Items(), tc.in.Items()) {
				t.Fatalf("Add changed the list: %v, want %v", got.Items(), tc.in.Items())
			}
		})
	}
}

// TestRecordsRead: Len, Items and IsZero, and that Items is a copy.
func TestRecordsRead(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   Records[rec]
		want []rec
	}{
		{"zero", Records[rec]{}, nil},
		{"null", fromJSON(t, `null`), nil},
		{"empty array", fromJSON(t, `[]`), []rec{}},
		{"two", fromJSON(t, `[{"id":"a"},{"id":"b"}]`), []rec{{"a"}, {"b"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.in.Len() != len(tc.want) || tc.in.IsZero() != (len(tc.want) == 0) || !slices.Equal(tc.in.Items(), tc.want) {
				t.Fatalf("Len %d, IsZero %v, Items %v; want %v", tc.in.Len(), tc.in.IsZero(), tc.in.Items(), tc.want)
			}
			if items := tc.in.Items(); len(items) > 0 {
				items[0].ID = "changed"
				if tc.in.Items()[0].ID == "changed" {
					t.Fatal("Items handed out the list itself")
				}
			}
		})
	}
}

// TestRecordsJSON: the field reads and writes the JSON of the slice it
// replaced, so state files and reports of older builds still read, and an
// empty list is left out under omitzero as omitempty left out an empty
// slice.
func TestRecordsJSON(t *testing.T) {
	type holder struct {
		Records Records[rec] `json:"records,omitzero"`
	}
	for _, tc := range []struct {
		name, in, out string
	}{
		{"absent", `{}`, `{}`},
		{"null", `{"records":null}`, `{}`},
		{"empty", `{"records":[]}`, `{}`},
		{"two", `{"records":[{"id":"a"},{"id":"b"}]}`, `{"records":[{"id":"a"},{"id":"b"}]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var h holder
			if err := json.Unmarshal([]byte(tc.in), &h); err != nil {
				t.Fatal(err)
			}
			b, err := json.Marshal(h)
			if err != nil {
				t.Fatal(err)
			}
			if string(b) != tc.out {
				t.Fatalf("round trip of %s = %s, want %s", tc.in, b, tc.out)
			}
		})
	}
	if b, err := json.Marshal(Records[rec]{}); err != nil || string(b) != "null" {
		t.Fatalf("a bare empty list = %s, %v; want null", b, err)
	}
	var r Records[rec]
	if err := json.Unmarshal([]byte(`{"id":"a"}`), &r); err == nil {
		t.Fatal("an object read as a list")
	}
}
