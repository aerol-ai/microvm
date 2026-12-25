#!/usr/bin/env bash
# Live check of the one-click EKS stack's inputs (packaging/eks/aerolvm-eks.yaml).
#
# Each case makes a stack with one wrong input, the way the console's form
# sends it, and expects CloudFormation to stop it within minutes with the
# given words in its reason. Before the input check answers, the stack has
# made only free things (a VPC, roles, the helper Lambda: see
# TestEKSStackPaidResourcesWaitForTheInputCheck), so a run costs about
# nothing. Every stack it makes is deleted, also on Ctrl-C.
#
#   integration-tests/k8s/eks-stack-inputs/run.sh [--template FILE] [--bucket NAME] [--only a,b]
#
# Needs the AWS CLI with rights to make and delete the stack, and to write
# the template to the bucket (default aerol-itest-artifacts-<account>).
# Results: integration-tests/k8s/.state/eks-stack-inputs/<run>.txt
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../../.." && pwd)"
template="$root/packaging/eks/aerolvm-eks.yaml"
region="${AWS_REGION:-us-east-1}"
bucket=""
only=""
while [ $# -gt 0 ]; do
  case "$1" in
    --template) template="$2"; shift 2 ;;
    --bucket) bucket="$2"; shift 2 ;;
    --only) only=",$2,"; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

# The laptop's DNS drops for seconds at a time: retry a call that did not
# reach AWS, but not one AWS answered with an error.
awsr() {
  local out i
  for i in 1 2 3 4 5 6; do
    if out="$(aws --region "$region" "$@" 2>&1)"; then
      printf '%s\n' "$out"
      return 0
    fi
    case "$out" in
      *"Could not connect"*|*"Could not resolve"*|*"Connection was closed"*|*"Read timeout"*) sleep 5 ;;
      *) printf '%s\n' "$out"; return 1 ;;
    esac
  done
  printf '%s\n' "$out"
  return 1
}

account="$(awsr sts get-caller-identity --query Account --output text)"
bucket="${bucket:-aerol-itest-artifacts-$account}"
run="$(date -u +%m%d%H%M)"
state="$root/integration-tests/k8s/.state/eks-stack-inputs"
mkdir -p "$state"
results="$state/$run.txt"
: >"$results"

# Three zones EKS runs in, a fourth for the too-many case, and a zone EKS
# does not run in (by zone ID; a name maps to a different ID per account).
zones="$(awsr ec2 describe-availability-zones \
  --filters Name=zone-type,Values=availability-zone Name=state,Values=available \
  --query 'AvailabilityZones[].[ZoneName,ZoneId]' --output text)"
read -r z1 z2 z3 z4 _ <<<"$(printf '%s\n' "$zones" | awk '$2 !~ /^(use1-az3|usw1-az2|cac1-az3)$/ {print $1}' | xargs)"
noeks="$(printf '%s\n' "$zones" | awk '$2 ~ /^(use1-az3|usw1-az2|cac1-az3)$/ {print $1; exit}')"
if [ -z "${z4:-}" ]; then
  echo "need four Availability Zones EKS runs in, in $region" >&2
  exit 1
fi

key="eks-stack-inputs/$run/aerolvm-eks.yaml"
awsr s3 cp "$template" "s3://$bucket/$key" >/dev/null
url="https://$bucket.s3.$region.amazonaws.com/$key"
long="aerolvm-in-$(printf 'x%.0s' $(seq 1 90))"
# make integration-reap finds a stack this run leaves behind.
# shellcheck disable=SC2054 # the commas are the AWS CLI's Key=...,Value=... form
tags=(Key=aerol:purpose,Value=eks-stack-inputs Key=aerol:owner,Value=itest
  "Key=aerol:ttl,Value=$(python3 -I -c 'import datetime; print((datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=3)).strftime("%Y-%m-%dT%H:%M:%SZ"))')")

# name | stack name ('-' for aerolvm-in-<name>-<run>) | parameters | words
# that must be in the reason (;; between, one of several with ^^) | words
# that must not be. A case that sets no Zones gets three good ones.
cases=(
  "no-zones|-|Zones=|parameter name Zones does not exist|Fn::Select"
  "one-zone|-|Zones=$z1|Input check: Pick exactly three zones;;1 picked: $z1|"
  "two-zones|-|Zones=$z1,$z2|Input check: Pick exactly three zones;;2 picked|"
  "four-zones|-|Zones=$z1,$z2,$z3,$z4|Input check: Pick exactly three zones;;4 picked|"
  "no-such-zone|-|Zones=$z1,$z2,${region}z|parameter name Zones does not exist|"
  "no-such-release|-|AerolvmVersion=0.7.99|Input check: AerolVM 0.7.99 does not exist|"
  "nitro-old-release|-|AerolvmVersion=0.7.7 NitroSandboxes=Enabled|Input check: AerolVM 0.7.7 has no Nitro worker pools|"
  "fractional-workers|-|MaxWorkers=3.5|Input check: MaxWorkers must be a whole number|"
  "cidr-host-bits|-|ApiAccessCidr=203.0.113.5/24|Input check: ApiAccessCidr 203.0.113.5/24;;use 203.0.113.0/24|"
  "no-such-admin|-|AdminPrincipalArn=arn:aws:iam::$account:role/aerolvm-no-such-role|Input check: AdminPrincipalArn names role aerolvm-no-such-role, which does not exist|"
  "nitro-pool-too-big|-|NitroSandboxes=Enabled NitroMemoryPoolGiB=12|Input check: A 12 GiB Nitro pool is more than three quarters of an m7i.xlarge's memory;;11 or less|has no Nitro worker pools"
  "both-firecracker|-|NitroSandboxes=Enabled NestedVirtSandboxes=Enabled|cannot both be Enabled|"
  # CloudFormation's early validation stops this one itself (2026-12-16);
  # the input check is there for when it does not.
  "long-name|$long|-|Cluster/Properties/Name;;expected maxLength: 100^^Input check: The stack name is 101 characters|"
  "leading-zero|-|MaxWorkers=010|Input check: MaxWorkers must be a whole number;;not 010|"
  "several|-|Zones=$z1 ApiAccessCidr=10.1.2.3/16|Input check: ;;1 picked;;use 10.1.0.0/16|"
  # Managed mode. The rule refuses a missing token at submit; the input
  # check refuses a token alone, and managed mode itself until the
  # installer installs a remote cell. The token is a stand-in.
  "managed-no-token|-|ApiUrl=https://api.cell-1.example JoinUrl=https://join.cell-1.example:443 LinkEndpoints=link.cell-1.example:443 EnrollUrl=https://enroll.link.example|Managed mode (ApiUrl set) needs JoinUrl, LinkEndpoints, EnrollUrl and EnrollmentToken too|"
  "token-alone|-|EnrollmentToken=aerol-stand-in-token|Input check: Managed mode needs ApiUrl, JoinUrl, LinkEndpoints, EnrollUrl and EnrollmentToken together;;ApiUrl, JoinUrl, LinkEndpoints, EnrollUrl are empty|"
  "managed-not-ready|-|ApiUrl=https://api.cell-1.example JoinUrl=https://join.cell-1.example:443 LinkEndpoints=link.cell-1.example:443 EnrollUrl=https://enroll.link.example EnrollmentToken=aerol-stand-in-token|Input check: This template cannot install managed mode yet|"
)
if [ -n "$noeks" ]; then
  cases+=("zone-eks-refuses|-|Zones=$z1,$z2,$noeks|Input check: EKS does not run in $noeks|")
fi

made=()
cleanup() {
  local s
  for s in ${made[@]+"${made[@]}"}; do
    awsr cloudformation delete-stack --stack-name "$s" >/dev/null 2>&1 || true
  done
}
trap cleanup EXIT

status_of() {
  local s
  if s="$(awsr cloudformation describe-stacks --stack-name "$1" --query 'Stacks[0].StackStatus' --output text)"; then
    echo "$s"
  else
    echo GONE
  fi
}

# Every failure reason the stack's events carry, oldest first.
# shellcheck disable=SC2016 # the backquotes are JMESPath literals
reasons_of() {
  local r
  if r="$(awsr cloudformation describe-stack-events --stack-name "$1" \
    --query 'reverse(StackEvents)[?ends_with(ResourceStatus, `FAILED`) || ResourceStatus==`ROLLBACK_IN_PROGRESS`].ResourceStatusReason' \
    --output text)"; then
    printf '%s\n' "$r" | tr '\t' '\n'
  fi
  # CloudFormation's early validation lists its findings only here.
  if r="$(awsr cloudformation describe-events --stack-name "$1" \
    --query 'OperationEvents[?ValidationStatusReason!=null].[ValidationName,ValidationPath,ValidationStatusReason]' \
    --output text)"; then
    printf '%s\n' "$r" | tr '\t' ' '
  fi
}

judge() {
  local name="$1" reason="$2" want="$3" refuse="$4" verdict=FAIL alt w ok
  local IFS=$'\n'
  for alt in ${want//^^/$'\n'}; do
    ok=1
    for w in ${alt//;;/$'\n'}; do
      case "$reason" in *"$w"*) ;; *) ok=0 ;; esac
    done
    [ "$ok" = 1 ] && verdict=PASS
  done
  if [ -n "$refuse" ]; then
    case "$reason" in *"$refuse"*) verdict=FAIL ;; esac
  fi
  printf '%s %s: %s\n' "$verdict" "$name" "$(printf '%s' "$reason" | tr '\n' ' ' | cut -c1-400)" | tee -a "$results"
}

# One batch at a time: each stack holds a VPC until it is deleted, and an
# account has 5 by default, the default VPC one of them.
batch="${BATCH:-4}"
i=0
while [ "$i" -lt "${#cases[@]}" ]; do
  names=() stacks=() wants=() refuses=() sync=()
  j=0
  while [ "$j" -lt "$batch" ] && [ "$i" -lt "${#cases[@]}" ]; do
    IFS='|' read -r name stack params want refuse <<<"${cases[$i]}"
    i=$((i + 1))
    case "$only" in ""|*",$name,"*) ;; *) continue ;; esac
    [ "$stack" = - ] && stack="aerolvm-in-$name-$run"
    [ "$params" = - ] && params=""
    case " $params" in *" Zones="*) ;; *) params="Zones=$z1,$z2,$z3 $params" ;; esac
    # JSON, so a zone list keeps its commas.
    json=""
    for p in $params; do
      v="${p#*=}"
      json="$json${json:+,}{\"ParameterKey\":\"${p%%=*}\",\"ParameterValue\":\"$v\"}"
    done
    if out="$(awsr cloudformation create-stack --stack-name "$stack" --template-url "$url" \
      --capabilities CAPABILITY_IAM --parameters "[$json]" --tags "${tags[@]}")"; then
      made+=("$stack")
      sync+=("")
    else
      sync+=("$out")
    fi
    names+=("$name") stacks+=("$stack") wants+=("$want") refuses+=("$refuse")
    j=$((j + 1))
  done
  [ "${#names[@]}" -eq 0 ] && continue
  for k in "${!names[@]}"; do
    reason="${sync[$k]}"
    if [ -z "$reason" ]; then
      for _ in $(seq 1 90); do
        st="$(status_of "${stacks[$k]}")"
        case "$st" in *_COMPLETE|*_FAILED|GONE) break ;; esac
        # Every case is a wrong input. If the check lets one through, stop
        # here: what waits for InputCheck (the NAT gateway, the cluster) is
        # slow and paid.
        if [ "$(awsr cloudformation describe-stack-resource --stack-name "${stacks[$k]}" --logical-resource-id InputCheck \
          --query StackResourceDetail.ResourceStatus --output text 2>/dev/null)" = CREATE_COMPLETE ]; then
          st=INPUT_CHECK_PASSED
          break
        fi
        sleep 10
      done
      reason="$(reasons_of "${stacks[$k]}")"
      [ "$st" = INPUT_CHECK_PASSED ] && reason="InputCheck passed (the wrong input got through; the stack is deleted before anything paid starts) $reason"
      [ "$st" = CREATE_COMPLETE ] && reason="CREATE_COMPLETE (the stack was made: the wrong input got through) $reason"
      awsr cloudformation delete-stack --stack-name "${stacks[$k]}" >/dev/null || true
    fi
    judge "${names[$k]}" "$reason" "${wants[$k]}" "${refuses[$k]}"
  done
  for k in "${!names[@]}"; do
    [ -n "${sync[$k]}" ] && continue
    # A stack that got as far as its cluster takes about 25 minutes to go.
    for _ in $(seq 1 180); do
      st="$(status_of "${stacks[$k]}")"
      case "$st" in GONE|DELETE_COMPLETE) break ;; DELETE_FAILED) echo "DELETE_FAILED: ${stacks[$k]}" | tee -a "$results"; break ;; esac
      sleep 10
    done
  done
done

awsr s3 rm "s3://$bucket/$key" >/dev/null || true
echo "results: $results"
! grep -q '^FAIL ' "$results"
