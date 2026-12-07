#!/usr/bin/env bash
# leak-check.sh: lists what is left of an M1 drill run, or an M4 pod-mode run
# (m4/m4-eks.sh), in AWS. Read-only: describe, list and get calls only; it
# deletes nothing.
#
#   leak-check.sh [--ids <file>] <run name> [vm name]   # exit 1 if anything is left
#   leak-check.sh --cli-check                           # exit 2 if this AWS CLI is too old, or perl does not work
#   DRY_RUN=1 leak-check.sh <run name>                  # print the calls, make none
#
# <run name> is m1-eks.sh's or m4-eks.sh's; [vm name] is vm-n1.sh's
# (default <run name>-vm). Besides the run's own tags (aerol:run), it looks
# by the names and tags Kubernetes and EKS put on what they make, because
# those carry no aerol:* tag: the VPC CNI's network interfaces, the EBS CSI
# driver's volumes (24 such volumes were found by hand on 2026-11-19), EKS's
# cluster security group and its log group, and on an Auto Mode cluster
# (M4) the machines, network interfaces, load balancers and security groups
# EKS tags eks:eks-cluster-name. Instance profiles carry no tag a list call
# returns: it lists those that hold one of the run's roles (<run name>-*),
# which keep the role from being deleted.
#
# EKS Auto Mode's machines are EC2 managed instances. EC2 leaves them, and
# their volumes and network interfaces, out of a filtered list unless the
# call asks for them (--include-managed-resources); in an account that had
# no managed resources before that setting came, they are hidden by
# default. Every EC2 list here asks. AWS CLI 2.34.35 is the first that can.
# An older one rejects the option, so each of those lists would fail
# ("could not list") and the check would report a leak it never looked
# for. So on an older CLI the check refuses to run (exit 2) and says why.
# --cli-check checks only that, so a run can refuse to start on such a CLI
# instead of failing here at the end.
#
# --ids <file>: machine, volume and network interface IDs the run recorded
# (m4-eks.sh writes them, one per line), each also asked for by ID, which
# EC2 answers whatever the visibility setting. A machine counts as left
# unless it is terminated; one shutting down gets the CLI's own wait (up
# to 10 minutes) first. A volume or network interface counts as left until
# EC2 no longer knows it. EC2 no longer knows an ID when it answers with
# that kind's NotFound code (InvalidInstanceID.NotFound,
# InvalidVolume.NotFound, InvalidNetworkInterfaceID.NotFound; a deleted
# volume or interface answers so), or with an empty answer: a terminated
# machine drops out of EC2's answers about an hour after it ends (run
# m2e-1207b's KVM machines, ended at kvm-off, answered
# {"Reservations": []} at down). Those are listed as gone, not left. Any
# other error (throttling, a timeout, access) counts as left. Each ask by
# ID has a 10 s connect and a 30 s read timeout, and asks for managed
# resources too (--include-managed-resources, as the lists do): an empty
# answer then never means only "hidden", for an Auto Mode machine, volume
# or interface that still runs (EC2's model documents the flag for all
# three calls; the CLI this check requires has it). The wait for a machine
# to end asks for managed resources too: its waiter polls DescribeInstances
# (the CLI's waiters-2.json), which takes the flag.
#
# To delete what it finds:
# integration-tests/k8s/cluster.sh down <name> again, then
# integration-tests/k8s/reap.sh once the TTL has passed (DRY_RUN=1 first);
# a VM left running: aws ec2 terminate-instances, or `make integration-reap`
# after its 3 h ttl tag.
set -uo pipefail
region=us-east-1
case "${DRY_RUN:-0}" in 0|1) dry="${DRY_RUN:-0}" ;; *) echo "DRY_RUN must be 0 or 1" >&2; exit 2 ;; esac

need_cli=2.34.35
# cli_ok: the AWS CLI on PATH is $need_cli or newer; if not, why, on stderr.
cli_ok() {
  local raw v a b c x y z
  raw="$(aws --version 2>&1)"
  raw="${raw%%$'\n'*}"
  v="$(sed -n 's|^aws-cli/\([0-9][0-9]*\)\.\([0-9][0-9]*\)\.\([0-9][0-9]*\).*|\1 \2 \3|p' <<<"$raw")"
  read -r a b c <<<"$v"
  IFS=. read -r x y z <<<"$need_cli"
  if [[ -n "$v" ]] && (( a > x || (a == x && (b > y || (b == y && c >= z))) )); then return 0; fi
  echo "leak-check: needs AWS CLI $need_cli or newer to see EKS Auto Mode's machines (this is: ${raw:0:80}); nothing was checked" >&2
  return 1
}
# masked: stdin to stdout, with each 12-digit number (the form of an AWS
# account ID) written as <account>, the same mask as m1-lib.sh's. What this
# check prints goes into the run's log, and a log is quoted in reports.
# AWS's error text can name the account (a permission or assume-role error
# does), and so can what it finds (a load balancer's or an OIDC provider's
# ARN). Text is masked before it is cut: an ID cut in two is too short for
# the mask, and its first digits would show.
masked() {
  perl -pe 's/(?<![0-9])[0-9]{12}(?![0-9])/<account>/g'
}
# perl_ok: masked works here. It runs it once on a known line, so a perl
# that is missing, fails or prints nothing is refused before any call to
# AWS. This message goes out with no mask: it holds no AWS text, and the
# mask is what does not work.
perl_ok() {
  [[ "$(masked <<<'a111122223333b' 2>/dev/null)" == 'a<account>b' ]] && return 0
  echo "leak-check: needs a working perl, to mask the account ID in what it prints; nothing was checked" >&2
  return 1
}

ids=""
case "${1:-}" in
  --cli-check) { cli_ok && perl_ok; } || exit 2; exit 0 ;;
  --ids) ids="${2:-}"; [[ -n "$ids" ]] || { echo "usage: leak-check.sh [--ids <file>] <run name> [vm name]" >&2; exit 2; }; shift 2 ;;
esac
name="${1:?usage: leak-check.sh [--ids <file>] <run name> [vm name]}"
vm="${2:-$name-vm}"
[[ "$name" =~ ^[a-z][a-z0-9-]{2,30}$ ]] || { echo "leak-check: bad run name" >&2; exit 2; }
# The recorded IDs, checked before any call: a line that is not one is a
# file this check cannot trust.
recorded=""
if [[ -n "$ids" && ( -e "$ids" || "$dry" != 1 ) ]]; then
  [[ -f "$ids" && -r "$ids" ]] || { echo "leak-check: cannot read $ids" >&2; exit 2; }
  while read -r l || [[ -n "$l" ]]; do
    [[ -n "$l" ]] || continue
    [[ "$l" =~ ^(i|vol|eni)-[0-9a-f]{8,17}$ ]] ||
      { echo "leak-check: $ids: \"${l:0:40}\" is not a machine, volume or network interface ID" >&2; exit 2; }
    recorded+=" $l"
  done < "$ids"
fi
[[ "$dry" == 1 ]] || { cli_ok && perl_ok; } || exit 2

left=0
# The rule for everything below: whether something is left is decided in
# bash, from AWS's own answer, never from the output of a helper (the mask,
# tr, sed). A helper that fails, or prints nothing, comes out as an empty
# string, and an empty string must never read as "none".
#
# report <what> <found>: one line; anything found (besides "None", which
# the CLI prints for an empty answer) counts as left. The line is masked.
# A mask that fails, or prints nothing for something, gives a line that
# says so, and the find still counts.
report() {
  local t="$2" shown
  while [[ "$t" == [[:space:]]* ]]; do t="${t#?}"; done
  while [[ "$t" == *[[:space:]] ]]; do t="${t%?}"; done
  if [[ -z "$t" || "$t" == None ]]; then echo "$1: none"; return 0; fi
  left=1
  if shown="$(masked <<<"$t" 2>/dev/null | tr -s '\t\n ' ' ')" && [[ -n "${shown// /}" ]]; then
    echo "$1: ${shown% }"
  else
    echo "$1: could not mask what was found; counted as left"
  fi
}
# check <what> <shell>: a list that fails counts as left, whatever its
# error text says or whether it can be masked. The shell runs with -e and
# pipefail: any call in it that fails, even one that prints nothing (the
# first of two lists, or the call a loop reads), fails the list. Without
# them, such a call's empty output reads as "none".
check() {
  local got
  if [[ "$dry" == 1 ]]; then echo "dry-run: $1: $2"; return 0; fi
  if got="$(bash -c "set -eo pipefail; $2" 2>&1)"; then report "$1" "$got"; return 0; fi
  left=1
  if [[ -z "$got" ]]; then
    got="(it gave no error text)"
  elif ! got="$(masked <<<"$got" 2>/dev/null)" || [[ -z "$got" ]]; then
    got="(its error could not be masked)"
  fi
  echo "$1: could not list: $(tr -s '\t\n ' ' ' <<<"${got:0:160}" | sed 's/ $//')"
}
r="--region $region"
m="--include-managed-resources"
acct="$( [[ "$dry" == 1 ]] && echo 111122223333 || aws sts get-caller-identity --query Account --output text 2>/dev/null)"

# still_there <id>: "<id> (<state>)" while EC2 still has it; nothing for a
# machine that is terminated; "GONE <id>" once EC2 no longer knows it (its
# kind's NotFound code, or an empty answer). Another answer, or an error,
# is reported and counts as left.
still_there() {
  local id="$1" out rc=0 notfound
  case "$id" in
    i-*) notfound=InvalidInstanceID.NotFound
      out="$(aws ec2 describe-instances --cli-connect-timeout 10 --cli-read-timeout 30 --include-managed-resources --region "$region" --instance-ids "$id" --query 'Reservations[].Instances[].State.Name' --output text 2>&1)" || rc=$? ;;
    vol-*) notfound=InvalidVolume.NotFound
      out="$(aws ec2 describe-volumes --cli-connect-timeout 10 --cli-read-timeout 30 --include-managed-resources --region "$region" --volume-ids "$id" --query 'Volumes[].State' --output text 2>&1)" || rc=$? ;;
    *) notfound=InvalidNetworkInterfaceID.NotFound
      out="$(aws ec2 describe-network-interfaces --cli-connect-timeout 10 --cli-read-timeout 30 --include-managed-resources --region "$region" --network-interface-ids "$id" --query 'NetworkInterfaces[].Status' --output text 2>&1)" || rc=$? ;;
  esac
  if [[ "$rc" != 0 ]]; then
    # The error code itself, not any text that holds NotFound.
    [[ "$out" == *"An error occurred ($notfound)"* ]] && { echo "GONE $id"; return 0; }
    if [[ -z "$out" ]]; then
      out="(it gave no error text)"
    elif ! out="$(masked <<<"$out" 2>/dev/null)" || [[ -z "$out" ]]; then
      out="(its error could not be masked)"
    fi
    echo "$id (could not ask: $(tr -s '\t\n ' ' ' <<<"${out:0:160}" | sed 's/ $//'))"
    return 0
  fi
  out="$(tr -s '\t\n ' ' ' <<<"$out" | sed -e 's/^ //' -e 's/ $//' -e 's/^None$//')"
  # Asked by ID, EC2 answered with nothing: it no longer knows it.
  [[ -n "$out" ]] || { echo "GONE $id"; return 0; }
  if [[ "$id" == i-* && "$out" == shutting-down ]] &&
     aws ec2 wait instance-terminated --cli-connect-timeout 10 --cli-read-timeout 30 --include-managed-resources --region "$region" --instance-ids "$id" >/dev/null 2>&1; then
    out=terminated
  fi
  [[ "$id" == i-* && "$out" == terminated ]] || echo "$id ($out)"
}

[[ "$dry" == 1 ]] && echo "dry-run: (AWS CLI $need_cli or newer, checked first: every EC2 list asks for managed resources too)"
check "EKS cluster" "aws eks list-clusters $r --query \"clusters[?@ == '$name']\" --output text"
check "instances (run, cluster, VM)" "aws ec2 describe-instances $r $m --filters Name=instance-state-name,Values=pending,running,stopping,stopped --query \"Reservations[].Instances[?Tags[?(Key=='aerol:run' && (Value=='$name' || Value=='$vm')) || ((Key=='eks:cluster-name' || Key=='eks:eks-cluster-name') && Value=='$name') || (Key=='Name' && Value=='$vm')]].InstanceId\" --output text"
check "volumes (run tag)" "aws ec2 describe-volumes $r $m --filters Name=tag:aerol:run,Values=$name,$vm --query 'Volumes[].VolumeId' --output text"
check "volumes (Kubernetes cluster tag)" "aws ec2 describe-volumes $r $m --filters Name=tag-key,Values=kubernetes.io/cluster/$name --query 'Volumes[].VolumeId' --output text"
check "network interfaces (VPC CNI, Auto Mode)" "aws ec2 describe-network-interfaces $r $m --filters Name=tag:cluster.k8s.amazonaws.com/name,Values=$name --query 'NetworkInterfaces[].NetworkInterfaceId' --output text; aws ec2 describe-network-interfaces $r $m --filters Name=tag:eks:eks-cluster-name,Values=$name --query 'NetworkInterfaces[].NetworkInterfaceId' --output text"
if [[ -n "$ids" ]]; then
  if [[ "$dry" == 1 ]]; then
    echo "dry-run: recorded IDs (by ID, from $ids): aws ec2 describe-instances $r --instance-ids <id> (left unless terminated); aws ec2 describe-volumes $r --volume-ids <id>, aws ec2 describe-network-interfaces $r --network-interface-ids <id> (left until EC2 no longer knows it: its NotFound code, or an empty answer); each with $m --cli-connect-timeout 10 --cli-read-timeout 30"
  else
    found="" gone=""
    for id in $recorded; do
      s="$(still_there "$id")"
      case "$s" in "GONE "*) gone+=" ${s#GONE }" ;; *) found+=" $s" ;; esac
    done
    report "recorded IDs (by ID, $(wc -w <<<"$recorded" | tr -d ' ') in $ids)" "$found"
    [[ -z "${gone// /}" ]] || echo "leak-check: recorded IDs EC2 no longer knows (NotFound, or no longer in its answers: ended or deleted, then purged), not left:$gone"
  fi
fi
check "security groups" "aws ec2 describe-security-groups $r --filters Name=tag:aws:eks:cluster-name,Values=$name --query 'SecurityGroups[].GroupId' --output text; aws ec2 describe-security-groups $r --filters Name=tag:eks:eks-cluster-name,Values=$name --query 'SecurityGroups[].GroupId' --output text; aws ec2 describe-security-groups $r --filters Name=tag:aerol:run,Values=$name,$vm --query 'SecurityGroups[].GroupId' --output text"
check "VPC" "aws ec2 describe-vpcs $r --filters Name=tag:aerol:run,Values=$name --query 'Vpcs[].VpcId' --output text"
# The list of all load balancers is read into lbs first: a loop over a
# failed command's output would just run no times, and -e does not see it.
check "load balancers" "lbs=\$(aws elbv2 describe-load-balancers $r --query 'LoadBalancers[].LoadBalancerArn' --output text); for a in \$lbs; do aws elbv2 describe-tags $r --resource-arns \$a --query \"TagDescriptions[?Tags[?(Key=='elbv2.k8s.aws/cluster' || Key=='eks:eks-cluster-name' || Key=='aerol:run') && Value=='$name']].ResourceArn\" --output text; done"
check "ECR repositories" "aws ecr describe-repositories $r --query \"repositories[?starts_with(repositoryName, '$name/')].repositoryName\" --output text"
check "IAM roles" "aws iam list-roles --query \"Roles[?starts_with(RoleName, '$name-')].RoleName\" --output text"
check "instance profiles (holding the run's roles)" "aws iam list-instance-profiles --query \"InstanceProfiles[?Roles[?starts_with(RoleName, '$name-')]].InstanceProfileName\" --output text"
# Each provider's tags are read into t, so a call that fails fails the list
# (-e) and a provider is named only when its tag is there.
check "OIDC providers" "aws iam list-open-id-connect-providers --query 'OpenIDConnectProviderList[].Arn' --output text | tr '\t' '\n' | while read -r p; do [ -n \"\$p\" ] || continue; t=\$(aws iam list-open-id-connect-provider-tags --open-id-connect-provider-arn \"\$p\" --query \"Tags[?Key=='aerol:run' && Value=='$name'].Value\" --output text); [ -z \"\$t\" ] || echo \"\$p\"; done"
check "teardown Lambda" "aws lambda list-functions $r --query \"Functions[?FunctionName == '$name-teardown'].FunctionName\" --output text"
check "schedules" "aws scheduler list-schedules $r --name-prefix $name- --query 'Schedules[].Name' --output text"
check "log groups" "aws logs describe-log-groups $r --log-group-name-prefix /aws/eks/$name/ --query 'logGroups[].logGroupName' --output text; aws logs describe-log-groups $r --log-group-name-prefix /aws/lambda/$name- --query 'logGroups[].logGroupName' --output text"
# The source copies the run put in the artifact bucket (12 MB each) are
# kept on purpose, like every run's builds/: listed, not counted.
if [[ "$dry" == 1 ]]; then echo "dry-run: artifact bucket objects under k8s-m1/, k8s-m4/ and m1-vm/ (listed, not counted)"
else echo "artifact bucket (kept, not counted): $(aws s3 ls "s3://aerol-itest-artifacts-$acct/k8s-m1/" 2>/dev/null | wc -l | tr -d ' ') under k8s-m1/, $(aws s3 ls "s3://aerol-itest-artifacts-$acct/k8s-m4/" 2>/dev/null | wc -l | tr -d ' ') under k8s-m4/, $(aws s3 ls "s3://aerol-itest-artifacts-$acct/m1-vm/" --recursive 2>/dev/null | wc -l | tr -d ' ') under m1-vm/"; fi
if [[ "$left" == 0 ]]; then echo "leak-check: nothing of $name or $vm is left"; else echo "leak-check: something of $name or $vm is left (above)"; fi
exit "$left"
