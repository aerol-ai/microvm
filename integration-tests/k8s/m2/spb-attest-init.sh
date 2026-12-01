#!/bin/sh
# spb-attest-init.sh: the init of kernel-confidential's attestation boot
# (spb_guest.py). spb-setup.sh puts it on the toolboxd disk as
# /usr/local/bin/spb-attest-init; the boot line names it with init= and
# carries spb_nonce=<hex>, a nonce the parent chose. It runs under the
# disk's busybox sh, as PID 1 of a confidential Nitro Sandbox whose kernel
# is AerolVM's own (packaging/guest-kernel). It asks /dev/nsm for an
# attestation document on that nonce and sends the guest's facts (kernel
# release and build line, the /dev/nsm node) and the document to the parent
# over vsock port 5000: with no debug mode there is no console, so that is
# the only way out. Then it powers the VM off.
mount -t proc proc /proc 2>/dev/null
mount -t sysfs sysfs /sys 2>/dev/null
mount -t devtmpfs devtmpfs /dev 2>/dev/null
nonce="$(sed -n 's/.*spb_nonce=\([0-9a-f]*\).*/\1/p' /proc/cmdline)"
info="release=$(uname -r)
version=$(head -1 /proc/version)
nsm=$(ls -l /dev/nsm 2>&1)"
/usr/local/bin/nsm-attest -vsock 5000 -nonce "$nonce" -info "$info"
sleep 1
poweroff -f
