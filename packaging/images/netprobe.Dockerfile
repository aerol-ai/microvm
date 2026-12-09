# syntax=docker/dockerfile:1
# aerolvm-netprobe: the network probe `aerolvm k8s verify --sealed-probe`
# runs as a sealed confidential sandbox's own program (cmd/aerolvm-netprobe,
# internal/netprobe). The chart never runs it: verify creates a sandbox
# from this image, named by its digest, and the guest measures the image
# and the probe's command into PCR16.
#
# Built by scripts/build-images.sh from the release build's
# <arch>/aerolvm-netprobe. Static, so it needs no libraries.
# The base is the operator image's own pin, in the FROM line by its
# multi-arch digest (Scorecard and Dependabot read FROM lines), so one bump
# moves both. Its config says USER 65532; the probe sets root instead: it
# asks the guest's Nitro Security Module for its attestation document, and
# /dev/nsm is root's. It runs alone in its own VM, behind the same walls as
# any sandbox's program.
# WORKDIR is / for the same reason: the base works in /home/nonroot, the
# home of a user the probe does not run as.
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
ARG TARGETARCH
ARG VERSION=dev
ARG REVISION=unknown
LABEL org.opencontainers.image.title="aerolvm-netprobe" \
      org.opencontainers.image.description="The network probe aerolvm k8s verify runs in a sealed confidential sandbox" \
      org.opencontainers.image.source="https://github.com/aerol-ai/microvm" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"
COPY ${TARGETARCH}/aerolvm-netprobe /aerolvm-netprobe
USER 0:0
WORKDIR /
ENTRYPOINT ["/aerolvm-netprobe"]
