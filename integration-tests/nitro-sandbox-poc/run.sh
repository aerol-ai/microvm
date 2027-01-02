#!/usr/bin/env bash
# run.sh: proof of concept for AWS Nitro Sandboxes (launched 2026-11-09).
# Launches one EC2 instance with Nitro Enclaves on, starts a Nitro Sandbox
# on it with upstream Firecracker (direct mode, then confidential mode),
# runs Python code inside each one, prints what came back, and deletes
# everything it made.
#
#   ./run.sh --dry-run   free: local checks, the rendered user data, the AWS calls it would make
#   ./run.sh --run       costs real AWS money: about $0.05, at most about $0.16
#
# No SSH, no inbound rule, no S3. The kit travels in the user data; the
# results come back as "POC <n> ..." lines on the serial console, read
# with aws ec2 get-console-output. The machine powers itself off by its
# deadline (POC_TTL_MIN), which terminates it, and this script terminates
# it on any exit.
#
# Settings: POC_TYPE (m7i.xlarge), POC_REGION (us-east-1), POC_POOL
# (2G@0, the Nitro memory pool), POC_TTL_MIN (40), POC_PRICE (on-demand
# $/h of POC_TYPE in POC_REGION: 0.2016).
# Results: results/<run>/ (run.log, poc.txt, console.txt, userdata.sh).
# Exit: 0 the direct-mode sandbox ran the code; 1 it did not, or something
# was left behind; 2 a local check failed.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
usage() { sed -n '2,/^set -euo pipefail$/p' "$0" | sed -e '$d' -e 's/^# \{0,1\}//'; }
case "${1:-}" in
  --dry-run) dry=1 ;;
  --run) dry=0 ;;
  *) usage; exit 2 ;;
esac
itype="${POC_TYPE:-m7i.xlarge}"
region="${POC_REGION:-us-east-1}"
pool="${POC_POOL:-2G@0}"
ttl="${POC_TTL_MIN:-40}"
price="${POC_PRICE:-0.2016}"
run="nitro-poc-$(date -u +%Y%m%d-%H%M%S)"
out="$here/results/$run"
mkdir -p "$out"
log() { echo "[$(date -u +%T)] $*" | tee -a "$out/run.log" >&2; }
die() { log "$*"; exit 2; }

# ---- 1. Local checks: free, and run in a dry run too -------------------
log "run $run: $itype in $region, Nitro pool $pool, deadline $ttl min"
for f in "$here/run.sh" "$here"/parent/*.sh; do bash -n "$f" || die "syntax: $f"; done
sh -n "$here/guest/init" || die "syntax: guest/init"
for f in "$here/parent/spawn.py" "$here/guest/agent.py"; do
  python3 -I -c 'import ast, sys; ast.parse(open(sys.argv[1]).read(), sys.argv[1])' "$f" || die "syntax: $f"
done
python3 -I "$here/parent/spawn.py" --self-test >"$out/self-test.txt" 2>&1 ||
  { cat "$out/self-test.txt" >&2; die "self-test failed (vsock client + guest agent, on this machine)"; }
log "self-test on this machine: $(tail -1 "$out/self-test.txt")"
# The same self-test in the guest's own image (Alpine, musl, busybox sh),
# when Docker is here.
if docker info >/dev/null 2>&1; then
  docker run --rm --platform linux/amd64 -v "$here:/poc:ro" public.ecr.aws/docker/library/python:3.12-alpine \
    python3 /poc/parent/spawn.py --self-test --agent /poc/guest/agent.py >"$out/self-test-alpine.txt" 2>&1 ||
    { cat "$out/self-test-alpine.txt" >&2; die "self-test failed in the guest image"; }
  log "self-test in the guest image: $(tail -1 "$out/self-test-alpine.txt")"
else
  log "self-test in the guest image: skipped (no Docker here)"
fi
# The kit: parent/ and guest/, as a tarball inside the user data.
kit="$out/kit.b64"
# gzip apart from tar: macOS tar pads its own gzip output to 10 KiB.
COPYFILE_DISABLE=1 tar --format ustar --exclude parent/userdata.sh -cf - -C "$here" parent guest | gzip -9n | base64 | fold -w 76 >"$kit"
awk -v kit="$kit" '$0 == "@KIT@" { while ((getline l < kit) > 0) print l; next } { print }' "$here/parent/userdata.sh" |
  sed -e "s/@TTL_MIN@/$ttl/g" -e "s/@POOL@/$pool/g" >"$out/userdata.sh"
grep -q '@[A-Z_]*@' "$out/userdata.sh" && die "user data still has a @MARKER@"
ud_bytes=$(wc -c <"$out/userdata.sh" | tr -d ' ')
((ud_bytes <= 16384)) || die "user data is $ud_bytes bytes; EC2 takes 16384"
# What the machine will unpack, checked the way it unpacks it.
want="guest/agent.py guest/init parent/console.sh parent/second-boot.sh parent/setup.sh parent/spawn.py"
got="$(sed -n "/<<'KIT' |/,/^KIT$/p" "$out/userdata.sh" | sed -e '1d' -e '$d' | base64 -d | tar -tzf - | grep -v '/$' | sort | tr '\n' ' ')"
[[ "$got" == "$want " ]] || die "kit holds \"$got\", want \"$want\""
log "user data: $ud_bytes bytes (limit 16384); kit: $want"

# ---- 2. AWS checks: free calls only ------------------------------------
aws sts get-caller-identity --query Arn --output text >/dev/null || die "no AWS credentials"
ami="$(aws ssm get-parameter --region "$region" --name /aws/service/ami-amazon-linux-latest/al2023-ami-kernel-6.18-x86_64 \
  --query Parameter.Value --output text)" || die "cannot resolve the AL2023 kernel-6.18 AMI"
vpc="$(aws ec2 describe-vpcs --region "$region" --filters Name=is-default,Values=true --query 'Vpcs[0].VpcId' --output text)"
[[ "$vpc" == vpc-* ]] || die "no default VPC in $region"
log "AMI $ami (Amazon Linux 2023, kernel 6.18); default VPC $vpc"
expect=$(awk -v p="$price" 'BEGIN { printf "%.2f", p * 15 / 60 }')
worst=$(awk -v p="$price" -v t="$ttl" 'BEGIN { printf "%.2f", p * (t + 5) / 60 + 0.01 }')
log "cost: $itype at \$$price/h; about \$$expect for ~15 min, at most about \$$worst (deadline $ttl min); sandboxes cost nothing extra"

tags="{Key=Name,Value=$run},{Key=owner,Value=aerolvm-poc},{Key=poc-run,Value=$run}"
# shellcheck disable=SC2054 # the commas are inside AWS shorthand values
launch=(aws ec2 run-instances --region "$region" --image-id "$ami" --instance-type "$itype"
  --enclave-options Enabled=true
  --instance-initiated-shutdown-behavior terminate
  --metadata-options HttpTokens=required,HttpEndpoint=enabled
  --block-device-mappings "DeviceName=/dev/xvda,Ebs={VolumeSize=16,VolumeType=gp3,DeleteOnTermination=true}"
  --user-data "file://$out/userdata.sh"
  --client-token "$run"
  --tag-specifications "ResourceType=instance,Tags=[$tags]" "ResourceType=volume,Tags=[$tags]" "ResourceType=network-interface,Tags=[$tags]"
  --query 'Instances[0].InstanceId' --output text)
if [[ "$dry" == 1 ]]; then
  log "dry run: would create security group $run (no inbound rule) in $vpc, then:"
  log "  ${launch[*]} --security-group-ids <sg>"
  log "dry run: would read POC lines with aws ec2 get-console-output --latest every 10 s, then terminate and check for leaks"
  exit 0
fi

# ---- 3. The run: real AWS money from here on ---------------------------
iid="" sg=""
cleanup() {
  local rc=$? left=0 x
  trap '' INT TERM HUP
  set +e
  if [[ -n "$iid" ]]; then
    aws ec2 get-console-output --region "$region" --instance-id "$iid" --latest --query Output --output text 2>/dev/null |
      tr -d '\r' >"$out/console.txt"
    aws ec2 terminate-instances --region "$region" --instance-ids "$iid" >/dev/null || log "terminate FAILED: $iid"
    aws ec2 wait instance-terminated --region "$region" --instance-ids "$iid" || log "wait for termination failed"
  fi
  if [[ -n "$sg" ]]; then
    # A terminated machine's network interface holds the group for a while.
    for _ in $(seq 12); do
      aws ec2 delete-security-group --region "$region" --group-id "$sg" 2>/dev/null && { sg=""; break; }
      sleep 10
    done
  fi
  # Leak check: anything of this run still there?
  x="$(aws ec2 describe-instances --region "$region" --filters "Name=tag:poc-run,Values=$run" \
    Name=instance-state-name,Values=pending,running,stopping,stopped,shutting-down \
    --query 'Reservations[].Instances[].InstanceId' --output text)"
  [[ -z "$x" ]] || { log "LEFT: instances $x"; left=1; }
  x="$(aws ec2 describe-volumes --region "$region" --filters "Name=tag:poc-run,Values=$run" --query 'Volumes[].VolumeId' --output text)"
  [[ -z "$x" ]] || { log "LEFT: volumes $x"; left=1; }
  x="$(aws ec2 describe-security-groups --region "$region" --filters "Name=tag:poc-run,Values=$run" \
    --query 'SecurityGroups[].GroupId' --output text)"
  [[ -z "$x" ]] || { log "LEFT: security groups $x (aws ec2 delete-security-group --region $region --group-id $x)"; left=1; }
  if ((left == 0)); then log "leak check: nothing of $run is left"; elif ((rc == 0)); then rc=1; fi
  log "ended (exit $rc); results in $out"
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP
# The Mac must stay awake while AWS bills.
[[ "$(uname)" != Darwin ]] || { caffeinate -dimsu -w $$ & }

sg="$(aws ec2 create-security-group --region "$region" --vpc-id "$vpc" --group-name "$run" \
  --description "Nitro Sandbox POC $run: no inbound rule" \
  --tag-specifications "ResourceType=security-group,Tags=[$tags]" --query GroupId --output text)"
log "security group $sg (no inbound rule)"
iid="$("${launch[@]}" --security-group-ids "$sg")"
log "instance $iid launched ($itype, Nitro Enclaves on); it powers itself off within $ttl min"

last=0 finished=0 start=$(date +%s)
while ((finished == 0)); do
  sleep 10
  console="$(aws ec2 get-console-output --region "$region" --instance-id "$iid" --latest --query Output --output text 2>/dev/null || true)"
  while IFS= read -r line; do
    n=$((10#${line:4:4}))
    ((n > last)) || continue
    last=$n
    echo "$line" >>"$out/poc.txt"
    log "${line:9}"
    # An if, not "[[ ]] && ...": a false last test would end the loop with
    # status 1, and set -e would stop the script.
    if [[ "${line:9}" == DONE ]]; then finished=1; fi
  done < <(tr -d '\r' <<<"$console" | grep -E '^POC [0-9]{4} ' | sort -s -n -k2,2 -u || true)
  state="$(aws ec2 describe-instances --region "$region" --instance-ids "$iid" \
    --query 'Reservations[0].Instances[0].State.Name' --output text 2>/dev/null || true)"
  if ((finished == 0)) && [[ "$state" == shutting-down || "$state" == terminated ]]; then
    log "the instance is $state before DONE"
    break
  fi
  if (($(date +%s) - start > (ttl + 5) * 60)); then
    log "no DONE after $((ttl + 5)) min"
    break
  fi
done
grep -q 'RESULT direct mode: PASS' "$out/poc.txt" 2>/dev/null || exit 1
