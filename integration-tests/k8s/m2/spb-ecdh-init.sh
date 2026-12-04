#!/bin/sh
# spb-ecdh-init.sh: the init of the kms-ecdh-spike step's guest
# (spb_ecdh.py). spb-setup.sh puts it on the toolboxd disk as
# /usr/local/bin/spb-ecdh-init, next to spb-kms-ecdh; the boot line names
# it with init= and carries ip=, which the guest kernel applies before
# userspace (CONFIG_IP_PNP). It runs under the disk's busybox sh, as PID 1
# of a confidential Nitro Sandbox whose kernel is AerolVM's own
# (packaging/guest-kernel). It installs the resolver the disk carries (the
# VPC's, as toolboxd-init does), runs spb-kms-ecdh's guest side, which
# talks to the parent over vsock port 5000 and to STS and KMS over the TAP,
# and powers the VM off.
mount -t proc proc /proc 2>/dev/null
mount -t sysfs sysfs /sys 2>/dev/null
mount -t devtmpfs devtmpfs /dev 2>/dev/null
mount -t tmpfs tmp /tmp 2>/dev/null
rm -f /etc/resolv.conf
cp /etc/toolboxd.resolv.conf /etc/resolv.conf
/usr/local/bin/spb-kms-ecdh guest
sleep 1
poweroff -f
