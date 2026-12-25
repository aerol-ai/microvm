# syntax=docker/dockerfile:1
# aerolvm: sandboxd (plans/kubernetes-v2-architecture.md P1). The agent,
# server and gateway pods all run it; SB_NODE_ROLE picks the role. It ships
# toolboxd (bind-mounted into every sandbox) and the CNI plugins the agent
# runs to build each sandbox's network, plus the tools those plugins and
# sandboxd's firewall need, and workerd for V8-isolate sandboxes (Phase 5;
# used only with SB_ENABLE_ISOLATE), and for Firecracker pools (used only
# with SB_ENABLE_FIRECRACKER) firecracker, its jailer, a guest kernel and
# the tools that turn an image into a VM's disk (skopeo, umoci, mkfs.ext4).
#
# It also carries the root helper, aerolvm-rootd, in /opt/aerolvm/rootd,
# with its signed manifest and signature when the release signed it
# (plans/security-gaps-m1-m4.md §3.3 "Upgrades"). In privilege mode split
# the agent copies the three files to a folder the runtime container's
# supervisor watches; the supervisor runs the helper only when a release
# key built into the supervisor signed it. Nothing here runs it.
#
# Built by scripts/build-images.sh: the context holds <arch>/sandboxd and
# <arch>/toolboxd from the release build, and versions.env's pins arrive as
# build args. sandboxd links glibc, so the base is a Debian with a newer one
# than the release build machine's.
# The base is pinned by its multi-arch index digest right here, where
# Scorecard and Dependabot read it (a FROM ${ARG} hides the pin from both).

FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS fetch
ARG TARGETARCH
ARG CNI_PLUGINS_VERSION
ARG CNI_PLUGINS_SHA256_AMD64
ARG CNI_PLUGINS_SHA256_ARM64
ARG WORKERD_VERSION
ARG WORKERD_SHA256_AMD64
ARG WORKERD_SHA256_ARM64
ARG FIRECRACKER_VERSION_AMD64
ARG FIRECRACKER_VERSION_ARM64
ARG FIRECRACKER_SHA256_AMD64
ARG FIRECRACKER_SHA256_ARM64
ARG FIRECRACKER_KERNEL_CI_VERSION_AMD64
ARG FIRECRACKER_KERNEL_CI_VERSION_ARM64
ARG FIRECRACKER_KERNEL_VERSION_AMD64
ARG FIRECRACKER_KERNEL_VERSION_ARM64
ARG FIRECRACKER_KERNEL_SHA256_AMD64
ARG FIRECRACKER_KERNEL_SHA256_ARM64
ARG FIRECRACKER_KERNEL_CONFIG_SHA256_AMD64
ARG FIRECRACKER_KERNEL_CONFIG_SHA256_ARM64
ARG FIRECRACKER_NITRO_VERSION
ARG FIRECRACKER_NITRO_SHA256_AMD64
ARG FIRECRACKER_NITRO_SHA256_ARM64
ARG NITRO_KERNEL_SHA256_X86_64
ARG NITRO_KERNEL_CONFIG_SHA256_X86_64
ARG NITRO_GUEST_EIF_SHA256_X86_64
ARG GVISOR_RELEASE
ARG GVISOR_SHA512_AMD64
ARG GVISOR_SHA512_ARM64
ARG MOUNTPOINT_S3_VERSION
ARG MOUNTPOINT_S3_SHA256_AMD64
ARG MOUNTPOINT_S3_SHA256_ARM64
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl bzip2 \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /fetch
RUN set -eu; \
    case "$TARGETARCH" in \
      amd64) sum="$CNI_PLUGINS_SHA256_AMD64" ;; \
      arm64) sum="$CNI_PLUGINS_SHA256_ARM64" ;; \
      *) echo "unsupported architecture $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    curl -fsSL --retry 5 --retry-all-errors --connect-timeout 10 -o cni.tgz \
      "https://github.com/containernetworking/plugins/releases/download/${CNI_PLUGINS_VERSION}/cni-plugins-linux-${TARGETARCH}-${CNI_PLUGINS_VERSION}.tgz"; \
    echo "$sum  cni.tgz" | sha256sum -c --quiet -; \
    mkdir -p /out/cni; \
    tar -xzf cni.tgz -C /out/cni
RUN set -eu; \
    case "$TARGETARCH" in \
      amd64) file=workerd-linux-64.gz; sum="$WORKERD_SHA256_AMD64" ;; \
      arm64) file=workerd-linux-arm64.gz; sum="$WORKERD_SHA256_ARM64" ;; \
      *) echo "unsupported architecture $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    curl -fsSL --retry 5 --retry-all-errors --connect-timeout 10 -o workerd.gz \
      "https://github.com/cloudflare/workerd/releases/download/${WORKERD_VERSION}/${file}"; \
    echo "$sum  workerd.gz" | sha256sum -c --quiet -; \
    gunzip -c workerd.gz > /out/workerd; \
    chmod 0755 /out/workerd
# Firecracker names CPU types its own way (x86_64, aarch64). Each CPU type
# has its own pins: amd64 runs a newer release and kernel than arm64
# (versions.env says why).
RUN set -eu; \
    case "$TARGETARCH" in \
      amd64) arch=x86_64; v="$FIRECRACKER_VERSION_AMD64"; kci="$FIRECRACKER_KERNEL_CI_VERSION_AMD64"; kv="$FIRECRACKER_KERNEL_VERSION_AMD64"; fc="$FIRECRACKER_SHA256_AMD64"; k="$FIRECRACKER_KERNEL_SHA256_AMD64"; kc="$FIRECRACKER_KERNEL_CONFIG_SHA256_AMD64" ;; \
      arm64) arch=aarch64; v="$FIRECRACKER_VERSION_ARM64"; kci="$FIRECRACKER_KERNEL_CI_VERSION_ARM64"; kv="$FIRECRACKER_KERNEL_VERSION_ARM64"; fc="$FIRECRACKER_SHA256_ARM64"; k="$FIRECRACKER_KERNEL_SHA256_ARM64"; kc="$FIRECRACKER_KERNEL_CONFIG_SHA256_ARM64" ;; \
      *) echo "unsupported architecture $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    get() { curl -fsSL --retry 5 --retry-all-errors --connect-timeout 10 -o "$1" "$2"; echo "$3  $1" | sha256sum -c --quiet -; }; \
    get fc.tgz "https://github.com/firecracker-microvm/firecracker/releases/download/${v}/firecracker-${v}-${arch}.tgz" "$fc"; \
    tar -xzf fc.tgz; \
    mkdir -p /out/fc; \
    install -m 0755 "release-${v}-${arch}/firecracker-${v}-${arch}" /out/fc/firecracker; \
    install -m 0755 "release-${v}-${arch}/jailer-${v}-${arch}" /out/fc/jailer; \
    kernel="https://s3.amazonaws.com/spec.ccfc.min/firecracker-ci/${kci}/${arch}/vmlinux-${kv}"; \
    get /out/fc/vmlinux "$kernel" "$k"; \
    get /out/fc/vmlinux.config "$kernel.config" "$kc"
# The Nitro backend's set, in a folder of its own (versions.env says why).
# amd64 only: the guest kernel below is x86_64 only, and a Nitro pool on
# arm64 then fails its health check on the missing kernel.
RUN set -eu; \
    mkdir -p /out/fc-nitro; \
    [ "$TARGETARCH" = amd64 ] || exit 0; \
    get() { curl -fsSL --retry 5 --retry-all-errors --connect-timeout 10 -o "$1" "$2"; echo "$3  $1" | sha256sum -c --quiet -; }; \
    get fcn.tgz "https://github.com/firecracker-microvm/firecracker/releases/download/${FIRECRACKER_NITRO_VERSION}/firecracker-${FIRECRACKER_NITRO_VERSION}-x86_64.tgz" "$FIRECRACKER_NITRO_SHA256_AMD64"; \
    tar -xzf fcn.tgz; \
    install -m 0755 "release-${FIRECRACKER_NITRO_VERSION}-x86_64/firecracker-${FIRECRACKER_NITRO_VERSION}-x86_64" /out/fc-nitro/firecracker; \
    install -m 0755 "release-${FIRECRACKER_NITRO_VERSION}-x86_64/jailer-${FIRECRACKER_NITRO_VERSION}-x86_64" /out/fc-nitro/jailer
# runsc, the runtime image's release: sandboxd saves a gVisor sandbox with
# `runsc checkpoint` when a decommission moves it (C21), as the shim has no
# checkpoint of its own.
RUN set -eu; \
    case "$TARGETARCH" in \
      amd64) g=x86_64; gv="$GVISOR_SHA512_AMD64" ;; \
      arm64) g=aarch64; gv="$GVISOR_SHA512_ARM64" ;; \
      *) echo "unsupported architecture $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    curl -fsSL --retry 5 --retry-all-errors --connect-timeout 10 -o gvisor.tar.bz2 \
      "https://storage.googleapis.com/gvisor/releases/release/${GVISOR_RELEASE}/${g}/gvisor.tar.bz2"; \
    echo "$gv  gvisor.tar.bz2" | sha512sum -c --quiet -; \
    mkdir -p gvisor; \
    tar -xjf gvisor.tar.bz2 -C gvisor; \
    install -m 0755 "$(find gvisor -type f -name runsc | head -1)" /out/runsc
# mount-s3, the s3 mount type's helper (AWS ships it only as a package);
# installed in the final stage, which has its dependencies' apt index.
RUN set -eu; \
    case "$TARGETARCH" in \
      amd64) m=x86_64; ms="$MOUNTPOINT_S3_SHA256_AMD64" ;; \
      arm64) m=arm64; ms="$MOUNTPOINT_S3_SHA256_ARM64" ;; \
      *) echo "unsupported architecture $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    curl -fsSL --retry 5 --retry-all-errors --connect-timeout 10 -o /out/mount-s3.deb \
      "https://s3.amazonaws.com/mountpoint-s3-release/${MOUNTPOINT_S3_VERSION}/${m}/mount-s3-${MOUNTPOINT_S3_VERSION}-${m}.deb"; \
    echo "$ms  /out/mount-s3.deb" | sha256sum -c --quiet -
# The Nitro guest kernel: AerolVM's own reproducible build
# (packaging/guest-kernel). A release hands it in from its guest-kernel job
# (scripts/build-images.sh puts it in <arch>/nitro-guest-kernel/), and it
# goes in only with the SHA-256 pinned in packaging/guest-kernel/nitro.env;
# an empty pin fails the check. The [l] makes the copy optional: an image
# built without the kernel (make k8s-dev, the harness's own builds) has
# none, and a Nitro pool on it fails its health check, as on arm64.
COPY ${TARGETARCH}/nitro-guest-kerne[l]/ /nitro-guest-kernel/
RUN set -eu; \
    [ -e /nitro-guest-kernel/bzImage ] || exit 0; \
    [ "$TARGETARCH" = amd64 ] || { echo "the Nitro guest kernel is x86_64 only" >&2; exit 1; }; \
    echo "${NITRO_KERNEL_SHA256_X86_64}  /nitro-guest-kernel/bzImage" | sha256sum -c --quiet -; \
    echo "${NITRO_KERNEL_CONFIG_SHA256_X86_64}  /nitro-guest-kernel/bzImage.config" | sha256sum -c --quiet -; \
    install -m 0644 /nitro-guest-kernel/bzImage /nitro-guest-kernel/bzImage.config /out/fc-nitro/
# The measured guest every confidential VM boots (packaging/guest-initrd):
# the EIF a release publishes with its PCRs, built on the kernel above.
# The same rules as the kernel: handed in by the release (build-images.sh
# puts it in <arch>/nitro-guest-image/), in only with the SHA-256 pinned in
# packaging/guest-initrd/nitro.env, optional for an image built without it
# (a confidential pool on that image fails its health check).
COPY ${TARGETARCH}/nitro-guest-imag[e]/ /nitro-guest-image/
RUN set -eu; \
    [ -e /nitro-guest-image/nitro-guest.eif ] || exit 0; \
    [ "$TARGETARCH" = amd64 ] || { echo "the measured guest is x86_64 only" >&2; exit 1; }; \
    echo "${NITRO_GUEST_EIF_SHA256_X86_64}  /nitro-guest-image/nitro-guest.eif" | sha256sum -c --quiet -; \
    install -m 0644 /nitro-guest-image/nitro-guest.eif /out/fc-nitro/

FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
ARG TARGETARCH
ARG VERSION=dev
ARG REVISION=unknown
LABEL org.opencontainers.image.title="aerolvm" \
      org.opencontainers.image.description="AerolVM sandboxd: agent, server and gateway roles" \
      org.opencontainers.image.source="https://github.com/aerol-ai/microvm" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"
# iproute2, iptables and nftables: the CNI bridge plugin's NAT and sandboxd's
# per-sandbox rules (the Phase 0 agent installed the same, agent.sh).
# fuse3, sshfs, rclone, nfs-common and mount-s3: the external-storage mount
# helpers sandboxd runs, the same tools scripts/install.sh puts on a VM;
# without them every mount type was refused in a worker pod (finding F13).
# rpcbind (nfs-common's) is never started here: no init runs in the image.
COPY --from=fetch /out/mount-s3.deb /tmp/mount-s3.deb
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates iproute2 iptables nftables procps \
      skopeo umoci e2fsprogs \
      fuse3 sshfs rclone nfs-common /tmp/mount-s3.deb \
    && rm -rf /var/lib/apt/lists/* /tmp/mount-s3.deb
# Privilege mode split runs sandboxd here as uid 65531, with no rights
# (charts/aerolvm/templates/_workerpod.tpl). It shares each WASM sandbox's
# files with the sandbox's worker by the workers' group, aerolvm-wasm
# (SB_WASM_WORKER_GID, 61000), and will not start outside it. The container
# runtime gives a container the groups its image lists for its user, so
# naming 65531 here and listing it in aerolvm-wasm gives that group to the
# agent alone; no other container in the pod runs as 65531. The home folder
# is /, as it is for a uid with no entry: HOME does not change. The same way
# the agent joins the edge's group, 65532 (Caddy runs as 65532:65532): Caddy
# makes its admin socket (charts/aerolvm aerolvm.caddyAdminSocket) with mode
# 0220 in a folder of 65532's, mode 0750. A runtime that ignores the image's
# groups (supplementalGroupsPolicy: Strict) would need 65532 in the pod's
# supplementalGroups instead.
RUN printf '%s\n' 'sandboxd:x:65531:65531:AerolVM agent:/:/usr/sbin/nologin' >> /etc/passwd \
    && printf '%s\n' 'sandboxd:x:65531:' 'aerolvm-wasm:x:61000:sandboxd' 'aerolvm-edge:x:65532:sandboxd' >> /etc/group
COPY --from=fetch /out/cni /opt/aerolvm/cni
COPY --from=fetch /out/workerd /usr/local/bin/workerd
COPY --from=fetch /out/fc/firecracker /out/fc/jailer /out/runsc /usr/local/bin/
# Not under /var/lib/sandboxd, the worker pod's state volume, which would
# hide it: the chart points SB_FIRECRACKER_KERNEL here.
COPY --from=fetch /out/fc/vmlinux /out/fc/vmlinux.config /opt/aerolvm/firecracker/
# The Nitro backend's Firecracker, jailer, guest kernel and measured guest;
# the chart points a nitro pool here (empty on arm64, and no kernel or EIF
# when the build had none).
COPY --from=fetch /out/fc-nitro/ /opt/aerolvm/firecracker-nitro/
COPY ${TARGETARCH}/sandboxd ${TARGETARCH}/toolboxd /usr/local/bin/
# The root helper and, for a signed release, aerolvm-rootd.manifest and
# aerolvm-rootd.sig (scripts/build-images.sh puts them in rootd/).
COPY ${TARGETARCH}/rootd/ /opt/aerolvm/rootd/
ENV SB_TOOLBOX_BINARY_PATH=/usr/local/bin/toolboxd \
    SB_CONTAINERD_CNI_PLUGIN_DIR=/opt/aerolvm/cni
ENTRYPOINT ["/usr/local/bin/sandboxd"]
