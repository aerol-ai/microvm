#!/bin/bash
# console.sh: sourced by userdata.sh and second-boot.sh. say() writes a
# numbered "POC <n> ..." line to the serial console, where run.sh reads it
# with aws ec2 get-console-output. The number survives the reboot, so run.sh
# prints each line once even when the console output rolls over.
POC_SEQ_FILE=/var/lib/poc-seq
say() {
  local n
  n=$(($(cat "$POC_SEQ_FILE" 2>/dev/null || echo 0) + 1))
  echo "$n" >"$POC_SEQ_FILE"
  printf 'POC %04d %s\n' "$n" "$*" | tee -a /var/log/poc.log >/dev/console
}
