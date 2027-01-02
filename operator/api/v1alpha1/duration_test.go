package v1alpha1

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// durationPattern is the CRD pattern every metav1.Duration field carries
// (#2825): a plain 0, or Go duration units only, largest first, each once,
// up to six digits, so a value is refused at apply time unless
// time.ParseDuration reads it. Units may repeat in Go, so only their order
// and a bound on each keep a sum from passing Go's limit (about
// 2,562,047h): the largest value this allows is about 1,017,000h. A plain
// 0 stays, as Go reads it and a drainWindow of 0 starts the moves at once.
const durationPattern = "^(0|([0-9]{1,6}(\\.[0-9]{1,9})?h)?([0-9]{1,6}(\\.[0-9]{1,9})?m)?([0-9]{1,6}(\\.[0-9]{1,9})?s)?([0-9]{1,6}(\\.[0-9]{1,9})?ms)?([0-9]{1,6}(\\.[0-9]{1,9})?(us|µs))?([0-9]{1,6}(\\.[0-9]{1,9})?ns)?)$"

// durationMarkers are the markers every metav1.Duration field carries: the
// pattern, a length (which also bounds the CEL rule's cost), and a CEL
// rule that parses the value, for a second guard.
var durationMarkers = []string{
	"+kubebuilder:validation:Type=string",
	"+kubebuilder:validation:Pattern=`" + durationPattern + "`",
	"+kubebuilder:validation:MinLength=1",
	"+kubebuilder:validation:MaxLength=64",
	"+kubebuilder:validation:XValidation:rule=\"duration(self) >= duration('0s')\"",
}

// Every metav1.Duration field in the API types, pointer or not, carries
// the markers: a new one without them fails here.
func TestDurationFieldsCarryThePattern(t *testing.T) {
	files, err := filepath.Glob("*_types.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("no API types: %v", err)
	}
	found := 0
	for _, path := range files {
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ParseComments)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			field, ok := n.(*ast.Field)
			if !ok {
				return true
			}
			kind := durationKind(field.Type)
			if kind == "" {
				return true
			}
			found++
			name := "(embedded)"
			if len(field.Names) > 0 {
				name = field.Names[0].Name
			}
			if kind == "list" {
				t.Errorf("%s: %s is a list or map of metav1.Duration: give its items the markers (+kubebuilder:validation:items:...) and cover it in this test", path, name)
				return true
			}
			for _, m := range durationMarkers {
				if field.Doc == nil || !strings.Contains(field.Doc.Text(), m) {
					t.Errorf("%s: %s is a metav1.Duration without %s", path, name, m)
				}
			}
			return true
		})
	}
	if found < 3 {
		t.Fatalf("found %d duration fields, want at least maxMachineAge, drainWindow and deadline", found)
	}
}

// What the pattern takes, time.ParseDuration reads, the largest value it
// takes included; what would overflow, or is not a Go duration, it refuses.
func TestDurationPatternNeverOverflows(t *testing.T) {
	re := regexp.MustCompile(durationPattern)
	largest := strings.Repeat("9", 6) + "." + strings.Repeat("9", 9)
	for _, v := range []string{"720h", "72h", "15m", "90s", "1h30m", "1h30m15s", "1.5h", "500ms", "10us", "10µs", "5ns", "0s", "0",
		largest + "h" + largest + "m" + largest + "s" + largest + "ms" + largest + "us" + largest + "ns"} {
		if !re.MatchString(v) || len(v) < 1 {
			t.Errorf("%q refused", v)
			continue
		}
		if len(v) <= 64 {
			if _, err := time.ParseDuration(v); err != nil {
				t.Errorf("%q passes the pattern, and Go refuses it: %v", v, err)
			}
		} else if _, err := time.ParseDuration(v); err != nil {
			// Longer than the CRD's maxLength, but still never an overflow.
			t.Errorf("the pattern's largest value %q overflows: %v", v, err)
		}
	}
	for _, v := range []string{"", "00", "0h0", "3d", "72", "1w", "-5m", "15 m", "h", "100000000000h", "2562048h", "999999h999999h999999h", "30s1m", "1h1h"} {
		if re.MatchString(v) && len(v) >= 1 {
			t.Errorf("%q passed", v)
		}
	}
	for _, v := range []string{"100000000000h", "2562048h", "999999h999999h999999h"} {
		if _, err := time.ParseDuration(v); err == nil {
			t.Errorf("%q: Go reads it, so the test's overflow case is wrong", v)
		}
	}
}

// durationKind is "field" for a metav1.Duration (pointer or not), "list"
// for a slice, array or map of them, and "" for anything else.
func durationKind(e ast.Expr) string {
	switch t := e.(type) {
	case *ast.StarExpr:
		return durationKind(t.X)
	case *ast.ArrayType:
		if durationKind(t.Elt) != "" {
			return "list"
		}
	case *ast.MapType:
		if durationKind(t.Value) != "" {
			return "list"
		}
	case *ast.SelectorExpr:
		if pkg, ok := t.X.(*ast.Ident); ok && pkg.Name == "metav1" && t.Sel.Name == "Duration" {
			return "field"
		}
	}
	return ""
}

func TestDurationKind(t *testing.T) {
	for src, want := range map[string]string{
		"metav1.Duration": "field", "*metav1.Duration": "field",
		"[]metav1.Duration": "list", "[]*metav1.Duration": "list", "[2]metav1.Duration": "list",
		"map[string]metav1.Duration": "list", "map[string][]metav1.Duration": "list",
		"metav1.Time": "", "time.Duration": "", "string": "", "map[metav1.Duration]string": "",
	} {
		e, err := parser.ParseExpr(src)
		if err != nil {
			t.Fatal(err)
		}
		if got := durationKind(e); got != want {
			t.Errorf("%s: %q, want %q", src, got, want)
		}
	}
}
