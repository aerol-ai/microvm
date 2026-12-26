#!/usr/bin/env bash
# pull-image.sh <ref>: pull an official image that CI names on ECR Public,
# with a fallback.
#
# <ref> is public.ecr.aws/docker/library/<name>:<tag>, with @sha256:<digest>
# or without. ECR Public refuses an anonymous pull from an address past its
# data limit ("Data limit exceeded"), and GitHub's runners share addresses:
# the kubernetes job failed on it twice (run 51862972041). So a pull that
# fails is tried once more, 10 s later, and then the same name, tag and
# digest come from mirror.gcr.io/library/<name>, Google's mirror of Docker
# Hub. Never from Docker Hub itself: its anonymous limit is lower still.
#
# A golang image must hold the Go its tag names (golang:1.26.12 holds
# go1.26.12, golang:1.26 a go1.26.x): a mirror that serves another Go is
# refused, so a fallback never changes the toolchain without a word.
#
# An image Docker already has is not pulled again. Prints the image pinned
# to its digest (<registry>/.../<name>:<tag>@sha256:...) on stdout, and the
# registry it came from on stderr.
#
# AEROL_PULL_RETRY_WAIT sets the wait before the second try (seconds; tests).
set -euo pipefail

ref="${1:-}"
ecr=public.ecr.aws/docker/library/
mirror=mirror.gcr.io/library/
# Only ECR Public's copies of Docker's official images have a mirror with
# the same names and digests; anything else is the caller's to pull.
if [[ "$ref" != "$ecr"?* || "$ref" == *[[:space:]]* ]]; then
  echo "pull-image.sh: want an image under $ecr, got ${ref:-nothing}" >&2
  exit 2
fi
wait_s="${AEROL_PULL_RETRY_WAIT:-10}"

have() { docker image inspect "$1" >/dev/null 2>&1; }
pull() { docker pull -q "$1" >/dev/null; }

from=""
for want in "$ref" "$mirror${ref#"$ecr"}"; do
  if have "$want"; then
    from="$want (already in Docker)"
  elif pull "$want"; then
    from="$want"
  elif [[ "$want" == "$ref" ]]; then
    echo "pull-image.sh: $want failed; trying once more in ${wait_s}s" >&2
    sleep "$wait_s"
    if pull "$want"; then
      from="$want"
    else
      echo "pull-image.sh: $want failed twice; trying ${mirror%%/*}" >&2
      continue
    fi
  else
    echo "pull-image.sh: $want failed too" >&2
    exit 1
  fi
  used="$want"
  break
done

# The repository and tag: the tag is after the last colon of the last part.
bare="${used%@*}"
name="${bare##*/}"
repo="$bare" tag=""
if [[ "$name" == *:* ]]; then
  repo="${bare%:*}" tag="${name#*:}"
fi
# The digest from the registry it came from: an image pulled from both
# lists both. A name with a digest wants that one, which need not be the
# repository's first.
asked=""
[[ "$used" == *@* ]] && asked="${used#*@}"
digest=""
while IFS= read -r d; do
  if [[ "$d" == "$repo@"* ]]; then
    digest="${d#"$repo@"}"
    [[ -z "$asked" || "$digest" == "$asked" ]] && break
  fi
done < <(docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$used")
if [[ ! "$digest" =~ ^sha256:[0-9a-f]{64}$ ]]; then
  echo "pull-image.sh: $used has no digest from $repo" >&2
  exit 1
fi
if [[ -n "$asked" && "$asked" != "$digest" ]]; then
  echo "pull-image.sh: $used came with digest $digest" >&2
  exit 1
fi
pinned="$repo${tag:+:$tag}@$digest"

if [[ "${repo##*/}" == golang && "$tag" =~ ^([0-9]+\.[0-9]+(\.[0-9]+)?) ]]; then
  v="${BASH_REMATCH[1]}"
  if ! got="$(docker run --rm --entrypoint go "$pinned" env GOVERSION)"; then
    echo "pull-image.sh: could not run go in $pinned to check its Go" >&2
    exit 1
  fi
  if [[ "$got" != "go$v" && "$got" != "go$v."* ]]; then
    echo "pull-image.sh: $pinned holds $got, not the Go $v its tag names" >&2
    exit 1
  fi
fi

echo "pull-image.sh: using ${used%%/*}: $from" >&2
printf '%s\n' "$pinned"
