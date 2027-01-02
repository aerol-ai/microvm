#!/bin/bash
# setup.sh: puts everything a Nitro Sandbox needs in /opt/poc, on the parent
# (second boot, run by second-boot.sh as root). Everything is upstream; none
# of it is AerolVM code:
#
#   /usr/local/bin/firecracker  Firecracker v1.18.0, the release tarball,
#                               checked against its SHA-256. AWS: "currently
#                               the only VMM that supports sandboxes".
#   /opt/poc/bzImage            Firecracker CI's EFI-stub guest kernel 6.18
#                               (virtio-pci, vsock, the DMB patches that
#                               confidential mode needs). A plain vmlinux
#                               cannot boot a sandbox.
#   /opt/poc/rootfs.ext4        The python:3.12-alpine image from ECR Public,
#                               exported to an ext4 disk, plus /init and
#                               /agent.py from guest/.
set -euo pipefail
D=/opt/poc
FC_VERSION=v1.18.0
FC_SHA256=1ac8eec866dd5eea14efecf6323e22b23eea24054545338a5b34bc5bca6623cd
KERNEL_URL=https://s3.amazonaws.com/spec.ccfc.min/firecracker-ci/20261118-6d7cfa9c6b53-0/x86_64/bzImage-6.18.62
IMAGE=public.ecr.aws/docker/library/python:3.12-alpine
cd "$D"

echo "setup: packages"
dnf -y -q install docker e2fsprogs tar gzip >/dev/null

echo "setup: firecracker $FC_VERSION"
curl -fsSL --retry 5 -o fc.tgz \
  "https://github.com/firecracker-microvm/firecracker/releases/download/$FC_VERSION/firecracker-$FC_VERSION-x86_64.tgz"
echo "$FC_SHA256  fc.tgz" | sha256sum -c --quiet -
tar -xzf fc.tgz
install -m 0755 "release-$FC_VERSION-x86_64/firecracker-$FC_VERSION-x86_64" /usr/local/bin/firecracker

echo "setup: guest kernel"
curl -fsSL --retry 5 -o bzImage "$KERNEL_URL"

echo "setup: root disk from $IMAGE"
systemctl start docker
docker pull -q "$IMAGE" >/dev/null
rm -rf rootfs && mkdir rootfs
cid="$(docker create "$IMAGE")"
docker export "$cid" | tar -x -C rootfs
docker rm "$cid" >/dev/null
install -m 0755 guest/init rootfs/init
install -m 0644 guest/agent.py rootfs/agent.py
rm -f rootfs.ext4
mkfs.ext4 -q -d rootfs rootfs.ext4 512M
rm -rf rootfs

echo "setup: done: $(firecracker --version | head -1); kernel $(stat -c %s bzImage) bytes; rootfs $(du -h --apparent-size rootfs.ext4 | cut -f1)"
