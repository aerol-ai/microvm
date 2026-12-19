package netrules

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/coreos/go-iptables/iptables"
)

// writeBootstrapIPTables is like writeFakeIPTables but also handles chain
// bootstrap (-S for ChainExists, -N for NewChain) so execBackend can be
// exercised offline.
func writeBootstrapIPTables(t *testing.T) (scriptPath, statePath string) {
	t.Helper()
	dir := t.TempDir()
	statePath = filepath.Join(dir, "rules.txt")
	chainsPath := filepath.Join(dir, "chains.txt")
	scriptPath = filepath.Join(dir, "iptables")
	script := `#!/bin/sh
set -eu
state="${FAKE_IPTABLES_STATE:?}"
chains="${FAKE_IPTABLES_CHAINS:?}"
if [ "${1:-}" = "--version" ]; then
  echo "iptables v1.8.9 (nf_tables)"
  exit 0
fi
fail="${FAKE_IPTABLES_FAIL:-}"
table=""
op=""
chain=""
spec=""
while [ $# -gt 0 ]; do
  case "$1" in
    --wait)
      shift
      if [ $# -gt 0 ] && [ "${1#-}" != "$1" ]; then
        :
      elif [ $# -gt 0 ] && [ "$1" -eq "$1" ] 2>/dev/null; then
        shift
      fi
      ;;
    -t)
      table="$2"
      shift 2
      ;;
    -N)
      chain="$2"
      if [ "$fail" = "new" ]; then
        echo "$fail failed" >&2
        exit 2
      fi
      touch "$chains"
      if ! grep -Fxq "$table|$chain" "$chains"; then
        printf '%s\n' "$table|$chain" >> "$chains"
      fi
      exit 0
      ;;
    -S)
      chain="$2"
      if [ "$fail" = "chain" ]; then
        echo "$fail failed" >&2
        exit 2
      fi
      touch "$chains" "$state"
      if grep -Fxq "$table|$chain" "$chains"; then
        printf '%s\n' "-N $chain"
        grep -F "$table|$chain|" "$state" | while IFS= read -r line; do
          printf '%s\n' "-A $chain ${line#"$table|$chain|"}"
        done
        exit 0
      fi
      echo "iptables: No chain/target/match by that name." >&2
      exit 1
      ;;
    -C|-I|-D|-A)
      op="$1"
      chain="$2"
      shift 2
      if [ "$op" = "-I" ]; then
        shift
      fi
      spec="$*"
      case "$spec" in
        *" --wait") spec=${spec%" --wait"} ;;
      esac
      break
      ;;
    *)
      shift
      ;;
  esac
done
key="$table|$chain|$spec"
case "$fail:$op" in
  check:-C|insert:-I|append:-A|delete:-D|chain:-S|new:-N)
    echo "$fail failed" >&2
    exit 2
    ;;
esac
touch "$state"
case "$op" in
  -C)
    if grep -Fxq "$key" "$state"; then
      exit 0
    fi
    exit 1
    ;;
  -I)
    if ! grep -Fxq "$key" "$state"; then
      printf '%s\n' "$key" >> "$state"
    fi
    ;;
  -A)
    printf '%s\n' "$key" >> "$state"
    printf '%s\n' "-A $spec" >> "$state.ops"
    ;;
  -D)
    if ! grep -Fxq "$key" "$state"; then
      echo "No chain/target/match by that name." >&2
      exit 1
    fi
    printf '%s\n' "-D $spec" >> "$state.ops"
    awk -v key="$key" 'BEGIN{removed=0} { if (!removed && $0 == key) { removed=1; next } print }' "$state" > "$state.tmp"
    mv "$state.tmp" "$state"
    ;;
  *)
    echo "unsupported args: $*" >&2
    exit 2
    ;;
esac
`
	if err := os.WriteFile(scriptPath, []byte(script), 0o755); err != nil {
		t.Fatalf("WriteFile(script): %v", err)
	}
	t.Setenv("FAKE_IPTABLES_STATE", statePath)
	t.Setenv("FAKE_IPTABLES_CHAINS", chainsPath)
	return scriptPath, statePath
}

func TestExecBackendBootstrapAndRules(t *testing.T) {
	script, state := writeBootstrapIPTables(t)
	t.Setenv("FAKE_IPTABLES_FAIL", "") // isolate from PropagatesErrors env leakage
	ipt, err := iptables.New(iptables.Path(script))
	if err != nil {
		t.Fatalf("iptables.New: %v", err)
	}
	be := newExecBackend(ipt)

	if err := be.EnsureUserChain(ChainAerolvmUser); err != nil {
		t.Fatalf("EnsureUserChain(create): %v", err)
	}
	if err := be.EnsureUserChain(ChainAerolvmUser); err != nil {
		t.Fatalf("EnsureUserChain(idempotent): %v", err)
	}
	if err := be.EnsureForwardJump(ChainAerolvmUser); err != nil {
		t.Fatalf("EnsureForwardJump: %v", err)
	}
	if err := be.EnsureForwardJump(ChainAerolvmUser); err != nil {
		t.Fatalf("EnsureForwardJump(idempotent): %v", err)
	}

	spec := []string{"-s", "10.0.0.1", "-j", "DROP"}
	ok, err := be.Exists("filter", ChainAerolvmUser, spec...)
	if err != nil {
		t.Fatalf("Exists(before): %v", err)
	}
	if ok {
		t.Fatal("rule should not exist yet")
	}
	if err := be.Insert("filter", ChainAerolvmUser, 1, spec...); err != nil {
		t.Fatalf("Insert: %v", err)
	}
	ok, err = be.Exists("filter", ChainAerolvmUser, spec...)
	if err != nil || !ok {
		t.Fatalf("Exists(after) = %v, %v", ok, err)
	}
	if err := be.Delete("filter", ChainAerolvmUser, spec...); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if got := readStateFile(t, state); len(got) != 1 || !stringsContains(got[0], "FORWARD") || !stringsContains(got[0], ChainAerolvmUser) {
		t.Fatalf("rules after delete = %v", got)
	}
}

// TestExecKeepLast: the exec backend lists the chain once, puts the copies
// it adds in at the bottom (-A) before any -D, keeps the lowest copy of
// each spec, and writes nothing to a chain in order. Failures are
// reported.
func TestExecKeepLast(t *testing.T) {
	script, state := writeBootstrapIPTables(t)
	t.Setenv("FAKE_IPTABLES_FAIL", "")
	ipt, err := iptables.New(iptables.Path(script))
	if err != nil {
		t.Fatal(err)
	}
	be := newExecBackend(ipt)
	if err := be.EnsureUserChain(ChainAerolvmUser); err != nil {
		t.Fatal(err)
	}
	const s, d, drop = "-s 10.88.0.0/16 -j ACCEPT", "-d 10.88.0.0/16 -j ACCEPT", "-s 10.88.0.5/32 -j DROP"
	specs := [][]string{strings.Fields(s), strings.Fields(d)}
	// set writes the chain (the fake lists it in file order) and clears
	// the write log.
	set := func(rules ...string) {
		var b strings.Builder
		for _, r := range rules {
			b.WriteString("filter|" + ChainAerolvmUser + "|" + r + "\n")
		}
		if err := os.WriteFile(state, []byte(b.String()), 0o644); err != nil {
			t.Fatal(err)
		}
		_ = os.Remove(state + ".ops")
	}
	chain := func() []string {
		var out []string
		for _, l := range readStateFile(t, state) {
			out = append(out, strings.TrimPrefix(l, "filter|"+ChainAerolvmUser+"|"))
		}
		return out
	}
	ops := func() []string {
		if _, err := os.Stat(state + ".ops"); err != nil {
			return nil
		}
		return readStateFile(t, state+".ops")
	}
	for _, tc := range []struct {
		name        string
		chain, want []string
		ops         []string
	}{
		{"an older daemon's top copies", []string{d, s, drop}, []string{drop, s, d}, []string{"-A " + s, "-A " + d, "-D " + d, "-D " + s}},
		{"duplicates at the bottom", []string{drop, s, d, s, d}, []string{drop, s, d}, []string{"-D " + s, "-D " + d}},
		{"in order", []string{drop, s, d}, []string{drop, s, d}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			set(tc.chain...)
			if err := be.KeepLast(ChainAerolvmUser, specs); err != nil {
				t.Fatal(err)
			}
			if got := chain(); !slices.Equal(got, tc.want) {
				t.Fatalf("chain %q, want %q", got, tc.want)
			}
			if got := ops(); !slices.Equal(got, tc.ops) {
				t.Fatalf("writes %q, want %q", got, tc.ops)
			}
		})
	}
	for _, tc := range []struct {
		fail  string
		chain []string
	}{
		{"chain", []string{drop, s, d}},
		{"append", []string{s, drop}},
		{"delete", []string{s, drop, s, d}},
	} {
		set(tc.chain...)
		t.Setenv("FAKE_IPTABLES_FAIL", tc.fail)
		if err := be.KeepLast(ChainAerolvmUser, specs); err == nil {
			t.Fatalf("%s failure hidden", tc.fail)
		}
	}
}

func TestExecBackendValidationErrors(t *testing.T) {
	script, _ := writeBootstrapIPTables(t)
	ipt, err := iptables.New(iptables.Path(script))
	if err != nil {
		t.Fatalf("iptables.New: %v", err)
	}
	be := newExecBackend(ipt)

	if err := be.EnsureUserChain("  "); err == nil {
		t.Fatal("expected empty chain error")
	}
	if err := be.EnsureForwardJump(""); err == nil {
		t.Fatal("expected empty jump chain error")
	}
}

func TestExecBackendPropagatesErrors(t *testing.T) {
	script, _ := writeBootstrapIPTables(t)
	t.Setenv("FAKE_IPTABLES_FAIL", "new")
	ipt, err := iptables.New(iptables.Path(script))
	if err != nil {
		t.Fatalf("iptables.New: %v", err)
	}
	be := newExecBackend(ipt)
	if err := be.EnsureUserChain(ChainAerolvmUser); err == nil {
		t.Fatal("expected NewChain error")
	}

	t.Setenv("FAKE_IPTABLES_FAIL", "insert")
	ipt, err = iptables.New(iptables.Path(script))
	if err != nil {
		t.Fatalf("iptables.New: %v", err)
	}
	be = newExecBackend(ipt)
	if err := be.EnsureUserChain(ChainAerolvmUser); err != nil {
		t.Fatalf("EnsureUserChain: %v", err)
	}
	if err := be.EnsureForwardJump(ChainAerolvmUser); err == nil {
		t.Fatal("expected forward jump error")
	}
}

func stringsContains(s, sub string) bool {
	return strings.Contains(s, sub)
}
