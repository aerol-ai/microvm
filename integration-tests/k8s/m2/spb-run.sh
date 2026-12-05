#!/bin/bash
# spb-run.sh: SP-B's second boot (plans/security-gaps-m1-m4.md §4.2), run
# once by spb-run.service after spb-userdata.sh reserved the Nitro memory
# pool. Builds the tools (spb-setup.sh), runs each step in /opt/spb/steps
# (spb.py), prints the verdicts, PUTs the results to S3 and powers off,
# which terminates the machine. SPB lines go to the serial console, which
# spb.sh reads; everything else to /var/log/spb.log.
exec >>/var/log/spb.log 2>&1
rm -f /etc/spb-second-boot
say() { echo "SPB $*"; echo "SPB $*" >/dev/console; }
finish() {
  python3 /opt/spb/kit/spb.py verdict 2>&1 | grep '^SPB ' | while IFS= read -r l; do echo "$l" >/dev/console; done
  mkdir -p /root/spb-out
  cp /root/spb-results.jsonl /root/spb-doc-*.b64 /root/meminfo-nopool.txt /var/log/spb.log /opt/spb/guest-verify.txt /root/spb-out/ 2>/dev/null
  # sandboxd's log and setup log, with the admin token (and the move
  # proof's join token) masked.
  jt="$(sed -n 's/^TOKEN=//p' /opt/spb/kit/move.env 2>/dev/null | head -n 1)"
  for f in /var/log/sandboxd.log /root/spb-sandboxd-setup.log; do
    [ -s "$f" ] && sed -e "s/$(cat /root/pat 2>/dev/null || echo NOPAT)/<pat>/g" -e "s/${jt:-NOTOKEN}/<token>/g" "$f" | gzip -c >"/root/spb-out/$(basename "$f").gz"
  done
  dmesg | tail -300 >/root/spb-out/dmesg-tail.txt
  tar -czf /root/spb-results.tgz -C /root spb-out
  if curl -fsS --retry 3 -X PUT -T /root/spb-results.tgz "$(cat /opt/spb/results-url)" -o /dev/null; then
    say "results uploaded ($(stat -c %s /root/spb-results.tgz) bytes)"
  else
    say "results upload FAILED"
  fi
  say "DONE"
  sync
  sleep 90
  poweroff
}
trap finish EXIT
ne=/sys/class/misc/nitro_enclaves
say "second boot $(date -u +%FT%TZ); kernel $(uname -r); cmdline pool: $(grep -o 'nitro_enclaves.mempool=[^ ]*' /proc/cmdline)"
say "nitro: device $(ls -l /dev/nitro_enclaves 2>&1 | cut -c1-60); pcie_slots_total $(cat $ne/pcie_slots_total 2>&1); mem_pool/total $(cat $ne/mem_pool/total 2>&1); cpu_pool/total $(cat $ne/cpu_pool/total 2>&1)"
# AWS's minimum parent kernel for Nitro Sandboxes (Firecracker
# docs/nitro-sandboxes/getting-started.md).
if ! printf '%s\n%s\n' 6.18.51-120.162 "$(uname -r | sed 's/\.amzn2023.*//')" | sort -V -C; then
  say "kernel $(uname -r) is older than 6.18.51-120.162: the steps may fail"
fi
t0=$(date +%s)
if ! bash /opt/spb/kit/spb-setup.sh /opt/spb/src /opt/spb/kit >/root/spb-setup.log 2>&1; then
  say "setup FAILED; last lines:"
  tail -15 /root/spb-setup.log | cut -c1-240 | sed 's/^/SPB   /' >/dev/console
  cp /root/spb-setup.log /var/log/ 2>/dev/null
  # The move proof's other machine waits on this one: tell it, through
  # the mailbox, instead of letting it wait out its time.
  for step in $(cat /opt/spb/steps); do
    case "$step" in
      move-a | move-b) (cd /opt/spb/kit && timeout 600 python3 spb.py "$step" --setup-failed 2>&1 | grep '^SPB ' | cut -c1-3000 >/dev/console) ;;
    esac
  done
  exit 0
fi
say "setup done in $(( $(date +%s) - t0 ))s: $(tail -1 /root/spb-setup.log | cut -c1-300)"
cd /opt/spb/kit || exit 0
spb() { # spb.py with its SPB lines on the console, at most 20 min a step (or SPB_STEP_TIMEOUT s)
  timeout "${SPB_STEP_TIMEOUT:-1200}" python3 spb.py "$@" 2>&1 | while IFS= read -r l; do
    echo "$l"
    case "$l" in SPB*) echo "$l" | cut -c1-3000 >/dev/console ;; esac
  done
  say "step $1 ended ($(date -u +%T))"
}
for step in $(cat /opt/spb/steps); do
  case "$step" in
    step1) spb step1 --samples 20 ;;
    step2) spb step2 ;;
    step3a) spb step3a --samples 10 ;;
    step3b) spb step3b ;;
    step4) spb step4 --count 50 --vcpus 1 --mem 256 ;;
    step5) spb step5 ;;
    step6) spb step6 ;;
    parked) spb parked --samples 12 ;;
    # The Nitro live check (spb_guest.py): AerolVM's own guest kernel and
    # measured guest, as a release ships them.
    kernel-direct) spb kernel-direct --samples 10 ;;
    kernel-confidential) spb kernel-confidential --samples 10 ;;
    eif-attest) spb eif-attest ;;
    eif-negative) spb eif-negative ;;
    sandboxd)
      # AerolVM's own sandboxd on the Nitro backend (plan §4.3), with the
      # parked pool on; the step stops sandboxd at its end.
      if bash /opt/spb/kit/spb-sandboxd.sh /opt/spb/src /opt/spb/kit >/root/spb-sandboxd-setup.log 2>&1; then
        say "sandboxd setup: $(tail -1 /root/spb-sandboxd-setup.log | cut -c1-300)"
        spb sandboxd --samples 10
      else
        say "sandboxd setup FAILED; last lines:"
        tail -15 /root/spb-sandboxd-setup.log | sed "s/$(cat /root/pat 2>/dev/null || echo NOPAT)/<pat>/g" | cut -c1-240 | sed 's/^/SPB   /' >/dev/console
      fi
      ;;
    sandboxd-confidential)
      # The same sandboxd in confidential mode: every VM boots the measured
      # guest (plan §5.4, M3 step 2); no parked pool.
      if bash /opt/spb/kit/spb-sandboxd.sh /opt/spb/src /opt/spb/kit confidential >/root/spb-sandboxd-setup.log 2>&1; then
        say "sandboxd setup: $(tail -1 /root/spb-sandboxd-setup.log | cut -c1-300)"
        spb sandboxd-confidential --samples 4
      else
        say "sandboxd setup FAILED; last lines:"
        tail -15 /root/spb-sandboxd-setup.log | sed "s/$(cat /root/pat 2>/dev/null || echo NOPAT)/<pat>/g" | cut -c1-240 | sed 's/^/SPB   /' >/dev/console
      fi
      ;;
    sandboxd-kms)
      # Confidential mode with the customer's KMS key (kms.env in the kit,
      # from spb_kms_aws.py up): sealed guests whose disk key KMS keeps, so
      # they stop and start; a sealed env only the guest opens; and the
      # refusals (spb_kms.py).
      if bash /opt/spb/kit/spb-sandboxd.sh /opt/spb/src /opt/spb/kit kms >/root/spb-sandboxd-setup.log 2>&1; then
        say "sandboxd setup: $(tail -1 /root/spb-sandboxd-setup.log | cut -c1-300)"
        spb sandboxd-kms
      else
        say "sandboxd setup FAILED; last lines:"
        tail -15 /root/spb-sandboxd-setup.log | sed "s/$(cat /root/pat 2>/dev/null || echo NOPAT)/<pat>/g" | cut -c1-240 | sed 's/^/SPB   /' >/dev/console
      fi
      ;;
    move-a | move-b)
      # The two-machine move proof (spb-move.sh, spb_move.py): this machine
      # is a node of a KMS confidential cluster with the open profile, run
      # by systemd; move-a starts the cluster and drives the proof, move-b
      # joins it and answers through the S3 mailbox. Both wait on the
      # other, so the step gets most of the machine's time.
      if bash /opt/spb/kit/spb-sandboxd.sh /opt/spb/src /opt/spb/kit move >/root/spb-sandboxd-setup.log 2>&1; then
        say "sandboxd setup: $(tail -1 /root/spb-sandboxd-setup.log | cut -c1-300)"
        SPB_STEP_TIMEOUT=6000 spb "$step"
      else
        say "sandboxd setup FAILED; last lines:"
        tail -15 /root/spb-sandboxd-setup.log | sed "s/$(cat /root/pat 2>/dev/null || echo NOPAT)/<pat>/g" | cut -c1-240 | sed 's/^/SPB   /' >/dev/console
        # Tells the other machine, which would otherwise wait it out.
        SPB_STEP_TIMEOUT=120 spb "$step" --setup-failed
      fi
      ;;
    # The sealed env spike (spb_ecdh.py): KMS DeriveSharedSecret with a
    # Recipient from a guest of AerolVM's kernel (kms.env in the kit, from
    # spb_kms_aws.py up --keys ecdh-spike).
    kms-ecdh-spike) spb kms-ecdh-spike ;;
    probe-*) spb probe --what "${step#probe-}" ;;
    *) say "unknown step $step" ;;
  esac
done
python3 spb.py clean
