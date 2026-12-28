# soak/lib.sh: helpers the soak's machines share (soak.sh, issue #84).
# Sourced by driver.sh, server.sh and workers.sh; never run on its own.
# The functions read files or stdin and print, so the safety tests run them
# on fixtures (integration-tests/safety/soak_test.go).

soak_line() { echo "SOAK $*"; }

# alive_ids: the node ids of the live members in a /v1/cluster/members
# answer on stdin, sorted, one per line.
alive_ids() { jq -r '(.members // .)[] | select(.alive) | .node_id' 2>/dev/null | sort; }

# buckets <metric>: "<label> <count>" for each bucket of one duration
# histogram in a /v1/metrics answer on stdin. The histograms are expvar
# maps: aerolvm_x_bucket{key="le_25ms"} 12 (one count per bucket, not
# cumulative; see internal/scaleobs).
buckets() {
  awk -v m="$1" 'index($1, m "{key=\"") == 1 {
    l = substr($1, length(m) + 7); sub(/"}$/, "", l); print l, $2 }'
}

# gauge <metric>: the value of one plain metric in a /v1/metrics answer on
# stdin ("" when it is not there).
gauge() { awk -v m="$1" '$1 == m { print $2; exit }'; }

# bucket_ms <label>: a bucket's upper bound in ms (le_inf is 999999999).
bucket_ms() {
  case "$1" in
    le_inf) echo 999999999 ;;
    le_*ms) echo "${1#le_}" | sed 's/ms$//' ;;
    le_*ns) awk -v n="$(echo "${1#le_}" | sed 's/ns$//')" 'BEGIN { printf "%g\n", n / 1000000 }' ;;
    le_*s) echo $(( $(echo "${1#le_}" | sed 's/s$//') * 1000 )) ;;
    *) echo 999999999 ;;
  esac
}

# bucket_accum <before> <after> <total>: adds what one server's histogram
# counted between two reads ("<label> <count>" files) to the running total
# file. A count that went down means the process restarted between the
# reads: what it counted since the restart is the after counts.
bucket_accum() {
  [ -f "$3" ] || : > "$3"
  awk 'FILENAME == ARGV[1] { b[$1] = $2; next }
       FILENAME == ARGV[2] { a[$1] = $2; if ($2 + 0 < b[$1] + 0) reset = 1; next }
       { t[$1] = $2 }
       END { for (l in a) t[l] += reset ? a[l] : a[l] - b[l]; for (l in t) print l, t[l] }' \
    "$1" "$2" "$3" > "$3.tmp" && mv "$3.tmp" "$3"
}

# bucket_quantile <q>: "<label> <count>" lines on stdin (any order, a label
# may repeat); prints the upper bound in ms of the bucket where the share of
# observations reaches q (0 to 1), or "none" when there are none.
bucket_quantile() {
  local l c
  while read -r l c; do [ -n "$l" ] && echo "$(bucket_ms "$l") $c"; done |
    awk '{ c[$1] += $2; t += $2 } END { for (v in c) print v, c[v], t }' | sort -n |
    awk -v q="$1" '{ t = $3; s += $2; if (!done && t > 0 && s >= q * t) { print $1; done = 1 } }
      END { if (!done) print "none" }'
}

# ops_stats <file> <c|d>: from op lines "<c|d> <http code> <ms> <id>",
# prints "<ok> <total> <p50 ms> <p99 ms>" (nearest rank over the ok ones;
# "-" when none was ok). ok is a 2xx answer; a delete's 404 is ok too (the
# sandbox is gone, which is what the delete asked for).
ops_stats() {
  local ok total p
  total=$(awk -v k="$2" '$1 == k' "$1" | grep -c .)
  ok=$(awk -v k="$2" '$1 == k && ($2 ~ /^2/ || (k == "d" && $2 == 404))' "$1" | grep -c .)
  p=$(awk -v k="$2" '$1 == k && $2 ~ /^2/ { print $3 }' "$1" | sort -n | awk '{ v[NR] = $1 }
    function rank(q,  i) { i = int(q * NR); if (i < q * NR) i++; if (i < 1) i = 1; return v[i] }
    END { if (NR == 0) print "- -"; else print rank(0.5), rank(0.99) }')
  echo "$ok $total $p"
}

# pct <ok> <total>: ok as a percent of total to 3 places (100 when total is 0).
pct() { awk -v o="$1" -v t="$2" 'BEGIN { if (t == 0) print "100.000"; else printf "%.3f\n", 100 * o / t }'; }

# at_least <a> <b>: true when the number a is at least b.
at_least() { awk -v a="$1" -v b="$2" 'BEGIN { exit !(a + 0 >= b + 0) }'; }

# grew_too_much <first> <last> <pct> <slack>: true when last is more than
# pct percent and more than slack above first (both, so a small number that
# doubles is not a leak).
grew_too_much() {
  awk -v f="$1" -v l="$2" -v p="$3" -v s="$4" 'BEGIN { exit !(l - f > s && l > f * (1 + p / 100)) }'
}

# new_kills <file> <last seq>: the lines of a kill file ("<seq> <node id>
# <restart after s, or -1 for never>") with a seq past the last one applied.
new_kills() { awk -v last="$2" 'NF >= 3 && $1 + 0 > last + 0' "$1" 2>/dev/null; }
