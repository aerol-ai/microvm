#!/usr/bin/env bash
# Installs apt packages on a CI runner, trying up to three times.
#
# Why: test.yml's key-custody-integration job failed with "E: Unable to
# locate package softhsm2" (exit 100) four times on 2026-12-09 and 12-10:
# runs 48375587287, 48558081846, 48600804335 and 48647571431. All four
# ran on AWS-hosted runners (us-west-2 or us-east-1 in the job log). The
# cause is not proven. The suspect is the package lists the runner got
# from its apt mirror, but go-tests installed softhsm2 on AWS-hosted
# runners from the same mirrors, and no run on Azure-hosted runners
# failed. If the cause lasts for a runner's whole life, a retry does not
# help; the apt output and what this script prints after its last try
# should then show the cause.
#
# How: each try runs `apt-get update`, then `apt-get install -y` with the
# packages, so a later try gets fresh lists. The tries are 10 s and then
# 20 s apart. When the third try fails, the script prints what apt knows
# of the packages and the sources it read, and fails.
#
# Usage: scripts/ci-apt-install.sh PACKAGE...
set -euo pipefail

if [ "$#" -eq 0 ]; then
	echo "usage: $0 PACKAGE..." >&2
	exit 2
fi

# apt's configuration folder; a test points it at a stand-in.
apt_etc="${CI_APT_ETC:-/etc/apt}"
tries=3
for ((try = 1; try <= tries; try++)); do
	if sudo apt-get update && sudo apt-get install -y "$@"; then
		exit 0
	fi
	if ((try < tries)); then
		delay=$((10 * try))
		echo "::warning::apt-get could not install $* (try $try of $tries); trying again in ${delay}s"
		sleep "$delay"
	fi
done
# Diagnosis only, so its own failure must not change the exit code: did
# the lists name the packages, and which mirror, suites and components
# (softhsm2 is in universe) did they come from? A GitHub runner's URIs
# line names apt-mirrors.txt, which holds the mirrors. A user:password
# in a URL is cut out before it is printed.
echo "apt-cache policy and apt sources after the last try:"
{
	apt-cache policy "$@"
	grep -hsE '^(deb |URIs:|Suites:|Components:)' "$apt_etc/sources.list" "$apt_etc"/sources.list.d/* | sed 's#//[^/@]*@#//#'
	sed 's#//[^/@]*@#//#' "$apt_etc/apt-mirrors.txt" 2>/dev/null
} || true
echo "::error::apt-get could not install $* in $tries tries; see the apt-get output above" >&2
exit 1
