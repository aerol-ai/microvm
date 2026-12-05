#!/usr/bin/env bash
# spb-move.sh: the two-machine live proof of disk-only moves for KMS
# confidential sandboxes (plans/security-gaps-m1-m4.md D19). Two
# m7i.xlarge machines with Nitro Enclaves on, each set up the way spb.sh
# sets up its one (spb-userdata.sh, spb-run.sh, spb-setup.sh, the guest
# files checked against the commit's pins), each running AerolVM's sandboxd
# from the staged commit in confidential mode with the run's KMS key and
# issuer and the open profile (spb-sandboxd.sh move). Machine A (move-a)
# starts a cluster as a mixed server with servers signing, at cluster
# version 23 or later; machine B (move-b) joins it as a worker. Then
# spb_move.py: a KMS sandbox made on B, data written in it, stopped; B
# evacuated; on A a new attestation and a release=attested token, the same
# wrapped key, the disk's parts byte-identical, the data there, and B
# empty. Then B is restarted with another KMS key and A evacuated: B
# refuses the import and the sandbox starts again on A.
#
#   spb-move.sh --dry-run                     print the cost and every AWS call; make none
#   M2_SPB_GUEST_DIR=<dir> spb-move.sh --i-have-owner-approval
#                                             run it (real AWS money: the owner says yes first)
#   options: --run <name>  --ceiling <dollars, default 2>
#
# The cost gates are spb.sh's: cost.py first (both machines running to
# their ttl plus 10 minutes, and the KMS key's at most $0.25, must fit the
# ceiling), no AWS call without the approval, and a dry run prints every
# call and makes none. Each machine is tagged for the run and its ttl,
# powers itself off when done or at its
# deadline (powering off terminates it), and this script terminates both
# on any exit, deletes the group and the kit, removes the KMS pieces
# (spb_kms_aws.py down) and runs the leak check, over the run's tag and
# both machines' IDs.
#
# What else is made, after the approval:
#   - the KMS pieces (spb_kms_aws.py up --profile open), whose key policy
#     pins the open profile's PCR17 for this run's key only: a sealed guest
#     refuses the host's commands, so no data could be written in it and
#     read back after the move;
#   - a join token, random and made here, that both machines get in the
#     kit: A's sandboxd init registers it and B's sandboxd join uses it;
#   - an S3 mailbox: two objects under spike-m2/<run>/mail/, kept with the
#     results (they hold facts, never a token or a link), and four
#     presigned links to them in the kit's move.env (0600; the PUT links
#     are SigV4, signed for application/json);
#   - one security group whose only inbound rule's source is the group
#     itself: the two machines reach each other (Raft 7000, gossip 7001,
#     the internal link 7002, the join 7003, the API 21212), and nothing
#     outside the run reaches either.
#
# Settings: AEROL_BUILD_REF (default HEAD), AEROL_PYTHON (a Python with
# boto3), M2_SPB_TYPE (m7i.xlarge), M2_SPB_POOL (6G@0), M2_PRICE_<TYPE>,
# and M2_SPB_GUEST_DIR (required): AerolVM's guest files, as for spb.sh's
# sandboxd-kms step.
# Results: integration-tests/k8s/.state/<run>/ (report.txt, move-a.txt,
# move-b.txt, move-a-results.tgz, move-b-results.tgz). Go: both machines
# print "SPB VERDICT SP-B: go". A's verdict is the proof's (spb_move.py
# verdict_a); B's says it answered every phase and left nothing.
# Exit: 0 go; 5 the run finished without a go; 3 past the ceiling; 4 not
# approved; 2 a bad setting (or guest files that are not the pinned ones);
# 130/143/129 Ctrl-C/TERM/hangup; 1 something left.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
. "$here/lib.sh"

usage() { sed -n '2,/^set -euo pipefail$/p' "$0" | sed -e '$d' -e 's/^# \{0,1\}//'; }

run="m2-mv-$(date -u +%m%d%H%M)"
ceiling=2
m2_parse_flags "$@"
[[ -z "$legs_arg" ]] || { echo "spb-move.sh has two fixed legs; --legs is for spa.sh" >&2; exit 2; }
itype="${M2_SPB_TYPE:-m7i.xlarge}"
pool="${M2_SPB_POOL:-6G@0}"
[[ "$pool" =~ ^[0-9]+[GM](@[0-9]+)?(,[0-9]+[GM](@[0-9]+)?)*$ ]] || { echo "M2_SPB_POOL looks wrong: $pool" >&2; exit 2; }
guest_dir="${M2_SPB_GUEST_DIR:-}"
[[ -n "$guest_dir" ]] || { echo "spb-move.sh boots AerolVM's measured guest: set M2_SPB_GUEST_DIR (see --help)" >&2; exit 2; }
# spb_kms_aws.py and launch.py run as "$M2_PY -I", which skips the user
# site. Checked before any AWS call; a dry run imports no boto3.
if [[ "$dry" != 1 ]] && ! "$M2_PY" -I -c 'import boto3' >/dev/null 2>&1; then
  echo "spb-move.sh needs boto3, and \"$M2_PY -I -c 'import boto3'\" fails (-I skips the user site): set AEROL_PYTHON to a Python that has boto3 itself, such as a venv's python" >&2
  exit 2
fi
# Planned: about 25 minutes of setup on each machine, then the proof
# (signing comes on a few minutes after B joins; the refusal waits out the
# move's 5-minute fence). The ttl leaves room for slow setups; the step
# itself stops after 100 minutes (spb-run.sh).
ttl=150 plan=60 disk=30

sha="$(git -C "$REPO" rev-parse "${AEROL_BUILD_REF:-HEAD}^{commit}")"
sd="$M2_STATE/$run"
mkdir -p "$sd"
report="$sd/report.txt"
: >"$report"
say "move proof $run: two $itype with Nitro Enclaves, pool $pool; source ${sha:0:12}"
# The KMS key AWS keeps 7 days after down: at most about $0.25.
m2_gate --leg "move-a:$itype:$plan:$ttl:$disk" --leg "move-b:$itype:$plan:$ttl:$disk" --fixed kms-key:0.25
m2_guest_check "$guest_dir"

trap m2_finish EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP
m2_kms_up "$guest_i/nitro-guest_x86_64.pcrs.json" disk open ||
  { say "spb_kms_aws.py up failed (above); nothing was launched"; exit 1; }
m2_bucket="aerol-itest-artifacts-$(m2_account)"
# move.env: the join token, the run's nonce and the mailbox's links, next
# to kms.env (a folder only this user reads). Bearer links: never printed.
mail="spike-m2/$run/mail"
token="$(python3 -I -c 'import secrets, string
a = string.ascii_lowercase + string.digits
print("".join(secrets.choice(a) for _ in range(6)) + "." + "".join(secrets.choice(a) for _ in range(32)))')"
nonce="$(python3 -I -c 'import secrets; print(secrets.token_hex(16))')"
# The PUT links are signed for application/json, the Content-Type
# spb_move.py's Mailbox.post and a failed first boot (spb-userdata.sh tell)
# send: S3 takes a PUT only with the type its link was signed for.
a_put="$(m2_put_url "$mail/a.json" application/json)"
a_get="$(m2_get_url "$mail/a.json")"
b_put="$(m2_put_url "$mail/b.json" application/json)"
b_get="$(m2_get_url "$mail/b.json")"
(
  umask 077
  printf '# spb-move.sh: the join token and the mailbox links (bearer links, 4 h): keep this file private.\n'
  printf 'TOKEN=%s\nNONCE=%s\nA_PUT=%s\nA_GET=%s\nB_PUT=%s\nB_GET=%s\n' "$token" "$nonce" "$a_put" "$a_get" "$b_put" "$b_get"
) >"$sd/kms/move.env"
chmod 600 "$sd/kms/move.env"
say "move.env: a join token and the mailbox's four links (spike-m2/$run/mail/), not printed"

m2_stage_src "$sha"
src_sum="$M2_SUM"
src_url="$(m2_get_url "$M2_KEY")"
# spb-setup.sh builds the sealed env spike's tool on every run, so the
# spike's files ride along although this run does not use them.
m2_stage_kit kit "$here" spb-run.sh spb-setup.sh spb.py spb_attest.py nsm-attest.go spb-sandboxd.sh spb_sandboxd.py \
  spb_guest.py spb-attest-init.sh spb_confidential.py spb_kms.py spb_move.py spb_ecdh.py kms-ecdh-spike.go spb-ecdh-init.sh envbox-seal.go \
  -C "$sd/kms" kms.env move.env
kit_sum="$M2_SUM"
kit_url="$(m2_get_url "$M2_KEY")"
m2_guest_stage
m2_sg_create "M2 spike $run: inbound only from this group"
m2_sg_allow_self
for leg in a b; do
  results_url="$(m2_put_url "spike-m2/$run/move-$leg-results.tgz")"
  ud="$sd/userdata-move-$leg.sh"
  # MAIL_*: a first boot that fails tells the other machine through its
  # own mailbox object, so the other does not wait out its time.
  mail_put="$a_put"
  [[ "$leg" == a ]] || mail_put="$b_put"
  m2_render "$here/spb-userdata.sh" "$ud" SRC_URL="$src_url" SRC_SHA="$src_sum" KIT_URL="$kit_url" KIT_SHA="$kit_sum" \
    RESULTS_URL="$results_url" TTL_MIN="$ttl" POOL="$pool" STEPS="move-$leg" GUEST_URL="$guest_url" GUEST_SHA="$guest_sum" \
    MAIL_PUT="$mail_put" MAIL_ROLE="$leg" MAIL_NONCE="$nonce"
  m2_launch "move-$leg" "$itype" /aws/service/ami-amazon-linux-latest/al2023-ami-kernel-6.18-x86_64 "$ud" /dev/xvda "$disk" 0 1 "$ttl" SPB
done

m2_follow $((ttl + 5))
for leg in a b; do
  x aws s3 cp --only-show-errors --region "$M2_REGION" "s3://$m2_bucket/spike-m2/$run/move-$leg-results.tgz" "$sd/move-$leg-results.tgz" ||
    say "no results from move-$leg in S3"
done
if [[ "$dry" != 1 ]]; then
  go=1
  for leg in a b; do
    verdicts="$(grep -h '^SPB VERDICT' "$sd/move-$leg.txt" 2>/dev/null || true)"
    while IFS= read -r line; do [[ -z "$line" ]] || m2_out "[move-$leg] $line"; done <<<"$verdicts"
    [[ -n "$verdicts" ]] || say "move-$leg: no verdict lines: the run did not finish"
    grep -q '^SPB VERDICT SP-B: go$' <<<"$verdicts" || go=0
  done
  # m2_finish reports this code (5: the run finished without a go).
  [[ "$go" == 1 ]] || exit 5
fi
