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
// (#2825): Go duration units only, largest first, each once, up to six
// digits, so a value is refused at apply time unless time.ParseDuration
// reads it. Units may repeat in Go, so only their order and a bound on
// each keep a sum from passing Go's limit (about 2,562,047h): the largest
// value this allows is about 1,017,000h.
const durationPattern = "^([0-9]{1,6}(\\.[0-9]{1,9})?h)?([0-9]{1,6}(\\.[0-9]{1,9})?m)?([0-9]{1,6}(\\.[0-9]{1,9})?s)?([0-9]{1,6}(\\.[0-9]{1,9})?ms)?([0-9]{1,6}(\\.[0-9]{1,9})?(us|µs))?([0-9]{1,6}(\\.[0-9]{1,9})?ns)?$"

// durationMarkers are the markers every metav1.Duration field carries: the
// pattern, a length (which also bounds the CEL rule's cost), and a CEL
// rule that parses the value, for a second guard.
var durationMarkers = []string{
	"+kubebuilder:validation:Type=string",
	"+kubebuilder:validation:Pattern=`" + durationPattern + "`",
	"+kubebuilder:validation:MinLength=2",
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
			if !ok || !isDuration(field.Type) {
				return true
			}
			found++
			name := "(embedded)"
			if len(field.Names) > 0 {
				name = field.Names[0].Name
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
	for _, v := range []string{"720h", "72h", "15m", "90s", "1h30m", "1h30m15s", "1.5h", "500ms", "10us", "10µs", "5ns", "0s",
		largest + "h" + largest + "m" + largest + "s" + largest + "ms" + largest + "us" + largest + "ns"} {
		if !re.MatchString(v) || len(v) < 2 {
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
	for _, v := range []string{"3d", "72", "1w", "-5m", "15 m", "h", "100000000000h", "2562048h", "999999h999999h999999h", "30s1m", "1h1h"} {
		if re.MatchString(v) && len(v) >= 2 {
			t.Errorf("%q passed", v)
		}
	}
	for _, v := range []string{"100000000000h", "2562048h", "999999h999999h999999h"} {
		if _, err := time.ParseDuration(v); err == nil {
			t.Errorf("%q: Go reads it, so the test's overflow case is wrong", v)
		}
	}
}

func isDuration(e ast.Expr) bool {
	if star, ok := e.(*ast.StarExpr); ok {
		e = star.X
	}
	sel, ok := e.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	return ok && pkg.Name == "metav1" && sel.Sel.Name == "Duration"
}
