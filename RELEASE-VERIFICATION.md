# Verifying a release

Official builds are GitHub Releases. Each asset is attached to the release whose tag is the version, so the download URL contains that tag (`/releases/download/vX.Y.Z/<asset>`). The release workflow also publishes a second copy of each binary and script whose file name starts with that tag (`vX.Y.Z_sandboxd_linux_amd64`). The unversioned name remains so existing download URLs keep working. `checksums.txt` lists a SHA-256 for every file in the release, except itself, the provenance and the release key signatures (see "Release key signatures"). `sbom.cdx.json` is the CycloneDX bill of materials for the Go module at that tag. `<version>.intoto.jsonl` is the SLSA build provenance.

## Integrity of the assets

1. Download the asset and `checksums.txt` from the same release.
2. Check the digest:

```bash
sha256sum -c checksums.txt --ignore-missing
```

3. Check the provenance. This confirms the file was built by this repository's release workflow and was not swapped after the build:

```bash
gh attestation verify sandboxd_linux_amd64 \
  --repo aerol-ai/microvm \
  --signer-workflow aerol-ai/microvm/.github/workflows/release.yml
```

Repeat for each binary you install. `install.sh` checks `checksums.txt` before it installs. A mismatch means do not install the file.

## Identity of the publisher

The provenance certificate names the builder. Expect all of the following:

- Source repository URI `https://github.com/aerol-ai/microvm`
- Signer workflow `aerol-ai/microvm/.github/workflows/release.yml`
- Source ref equal to the release tag, for example `refs/tags/v0.6.3`

A bundle that names a different repository, a different workflow, or a branch ref instead of the tag is not an official release. The person or process that published it is the GitHub Actions workflow above, running with this repository's OIDC token. The provenance uses no maintainer key. The release key in the next section is a separate check.

## Release key signatures

From the release that adds them, each release also has three files signed with the AerolVM release key. This is the key that signs `aerolvm-rootd`.

- `checksums.txt.sig` is the signature of `checksums.txt`.
- `release-images.json` lists the digest of each Kubernetes image in the release.
- `release-images.json.sig` is the signature of `release-images.json`.

Nodes check `checksums.txt.sig` before an upgrade. `install.sh` checks it too, when the host has OpenSSL 3 or later: a bad signature stops the install. With no signature to check (an older release) or no OpenSSL 3, it prints a warning and checks each file against `checksums.txt` alone. The Kubernetes operator checks `release-images.json.sig` before it runs an image. Both use the public keys in `internal/rootswap/release-keys.pub`. A signature file holds one ed25519 signature of the file's exact bytes, in base64.

To check them by hand, you need OpenSSL 3.0 or later. The `openssl` that comes with macOS is LibreSSL, which cannot do this, so use Homebrew's `openssl@3`. Take the public keys from the release tag in a clone of the repository, not from the download mirror:

```bash
git show vX.Y.Z:internal/rootswap/release-keys.pub > release-keys.pub
```

Put `release-keys.pub` in the folder with the downloaded files. Then run this in bash or zsh:

```bash
openssl pkeyutl -verify -pubin -inkey release-keys.pub -rawin \
  -in checksums.txt -sigfile <(base64 -d < checksums.txt.sig)
openssl pkeyutl -verify -pubin -inkey release-keys.pub -rawin \
  -in release-images.json -sigfile <(base64 -d < release-images.json.sig)
```

Each command must print `Signature Verified Successfully`. If it prints anything else, do not trust the file. `openssl` reads only the first key in `release-keys.pub`. If the file lists more than one key, put each key in a file of its own and try each one.

Then check that `release-images.json` names the release you expect, and that each image you run has the digest it lists.

You can also check all three files the way nodes do. Run this from a checkout of the tag. It tries every key in the file and checks the version too:

```bash
go run ./cmd/aerolvm-release-sign -verify internal/rootswap/release-keys.pub \
  -version vX.Y.Z -checksums /path/to/checksums.txt -dir /path/to/folder
```

## Kubernetes images

From the release that ships them, each release also publishes these images to `ghcr.io/aerol-ai`, for amd64 and arm64: `aerolvm` (`sandboxd`), `aerolvm-runtime` (the runtime supervisor, containerd, runc and gVisor), `aerolvm-edge` (Caddy) and, from the release that adds cluster mode, `aerolvm-operator` (the Kubernetes operator). From the release that adds `aerolvm k8s verify --sealed-probe`, it also publishes `aerolvm-netprobe`, the network probe verify runs inside a sealed confidential sandbox. The chart never runs it. They are built from that release's own binaries. Each carries an SBOM and SLSA provenance from the build, a keyless cosign signature and GitHub's build provenance. Use the image's digest, not the tag: a digest cannot be moved.

1. Check the signature with cosign v3 or later. The release signs with cosign v3, in its newer bundle format; cosign v2 reports "no signatures found" for a signed image. The certificate must name this repository's release workflow at the release tag:

```bash
cosign verify ghcr.io/aerol-ai/aerolvm@sha256:<digest> \
  --certificate-identity-regexp '^https://github.com/aerol-ai/microvm/.github/workflows/release.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

2. Check the provenance:

```bash
gh attestation verify oci://ghcr.io/aerol-ai/aerolvm@sha256:<digest> \
  --repo aerol-ai/microvm \
  --signer-workflow aerol-ai/microvm/.github/workflows/release.yml
```

`gh` reads the image from ghcr.io with its own token, which needs the `read:packages` scope (`gh auth refresh -s read:packages`). Without it, check the image's manifest as a file instead: fetch it anonymously by its digest, check its SHA-256 equals the digest, and run `gh attestation verify <manifest file> --repo aerol-ai/microvm`.

Repeat for `aerolvm-runtime`, `aerolvm-edge`, `aerolvm-operator` and `aerolvm-netprobe`. `aerolvm k8s verify --sealed-probe` checks the probe image's signature this way itself, and uses it by the digest that signature names. To have Kubernetes refuse any AerolVM pod whose image fails this check, apply the example admission policy in `charts/aerolvm/examples/kyverno-signed-images.yaml`. The third-party programs in the images (containerd, runc, gVisor, the CNI plugins) are downloaded at build time and checked against hashes pinned in `packaging/images/versions.env`.

## Helm chart

From the first release after v0.7.3, each release also publishes the Helm chart as an OCI artifact, `ghcr.io/aerol-ai/charts/aerolvm`. Its version is the release number without the `v` (release `v1.2.3` is chart `1.2.3`), and it runs that release's images by default. It is published only after the images, with a keyless cosign signature and GitHub's build provenance, like the images.

1. Download the chart. `helm pull` saves `aerolvm-1.2.3.tgz` and prints its digest:

```bash
helm pull oci://ghcr.io/aerol-ai/charts/aerolvm --version 1.2.3
```

2. Check the signature, with the same identity as the images:

```bash
cosign verify ghcr.io/aerol-ai/charts/aerolvm@sha256:<digest> \
  --certificate-identity-regexp '^https://github.com/aerol-ai/microvm/.github/workflows/release.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

3. Check the provenance:

```bash
gh attestation verify oci://ghcr.io/aerol-ai/charts/aerolvm@sha256:<digest> \
  --repo aerol-ai/microvm \
  --signer-workflow aerol-ai/microvm/.github/workflows/release.yml
```

Then install the file you checked, not the registry tag, so nothing can change in between: `helm install aerolvm ./aerolvm-1.2.3.tgz`.

## Nitro guest kernel

From the release that adds it, each release also carries the guest kernel for Firecracker on AWS Nitro (the `firecracker-nitro` runtime): `nitro-guest-kernel_x86_64.bzImage`, the config it was built with (`nitro-guest-kernel_x86_64.config`) and both files' SHA-256 (`nitro-guest-kernel_x86_64.sha256`). The release workflow builds it from source twice and ships it only when both builds give the bytes pinned in `packaging/guest-kernel/nitro.env` at the release tag. That file names the source (an Amazon Linux kernel tag, its commit and the SHA-256 of its archive), the toolchain (an image digest and a dated Debian snapshot) and the fixed build stamps.

1. Check the files with `checksums.txt` and `gh attestation verify`, as for any asset above.
2. Rebuild the kernel from the tag and compare. This needs Docker that can run `linux/amd64` containers:

```bash
git clone --depth 1 --branch vX.Y.Z https://github.com/aerol-ai/microvm
cd microvm
packaging/guest-kernel/build.sh --out rebuilt --check
cmp rebuilt/nitro-guest-kernel_x86_64.bzImage /path/to/downloaded/nitro-guest-kernel_x86_64.bzImage
```

`--check` fails unless the kernel and its config match the pins. A kernel that rebuilds to the same bytes is the kernel the tagged source describes.

## Nitro measured guest and its PCRs

From the release that adds it, each release also carries the measured guest for confidential Nitro sandboxes, built on the kernel above: `nitro-guest-initrd_x86_64.cpio.gz` (the initrd), `nitro-guest_x86_64.eif` (the boot image: the kernel, a fixed command line and the initrd), `nitro-guest_x86_64.pcrs.json` (the PCR0, PCR1, PCR2 and PCR6 the Nitro hardware measures for that image) and `nitro-guest_x86_64.sha256`. The release workflow builds the guest twice, computes the PCRs from each image, and ships it only when both builds give the bytes and PCRs pinned in `packaging/guest-initrd/nitro.env` at the release tag. The PCRs come from AWS's own `eif_build` and from a second recipe in `build.sh`, and the build stops unless the two agree.

Confidential sandboxes boot this image as it is, the same image and command line for every sandbox, so a running sandbox's PCR0, PCR1 and PCR2 are these values. The guest's first program also measures, and then locks, PCR16 (the image, the agent and the program: `aerolvm-image/3 disk=guest-verified digest=<the create's sha256 digest> agent=<sha256 of toolboxd> cmd=<image, or sha256 of the container_command> env=<none, or sha256 of the sealed env>`), PCR17 (the profile: `aerolvm-profile/1 name=sealed`, or `aerolvm-profile/1 name=open` on a node set to the open profile), PCR18 (the sandbox: `aerolvm-sandbox/1 id=<sandbox ID> owner=<owner>`) and PCR19 (where the disk key comes from: `aerolvm-kms/1 region=<region> role=<role ARN> key=<key ARN> issuer=<issuer URL>`, or `aerolvm-kms/1 none` on a node without KMS). Each holds `SHA-384(48 zero bytes || SHA-384(text))`. `disk=guest-verified` means the guest checked every part of the image against that digest and unpacked it onto a disk it encrypted itself. `cmd=` is `image` when the create named no `container_command`, else `sha256:` and the SHA-256 of its arguments as `docs/src/content/docs/firecracker-architecture.mdx` (PCR16 to PCR19) encodes them. `env=` is `none` when the create had no sealed env, else `sha256:` and the SHA-256 of the sealed env's bytes as the create sent them. Earlier releases measured `aerolvm-image/2` (no program) and `aerolvm-image/1 disk=host-built`: a disk the host built, which the guest did not check. With the `sealed` profile, PCR17 is `b82b77b15e4652aa81235a45addf7c7909ca2090967a8d45d5dc9947ccf7e5b2411374f76cfc78660650f1ecd92d34a3` in every release.

PCR20 is the hand-off. A Nitro attestation document lists only the PCRs that are locked when it is made ("map of all locked PCRs at the moment the attestation document was generated", in AWS's `aws-nitro-enclaves-nsm-api`, `docs/attestation_process.md`). The guest's first program leaves PCR20 open while it gets the disk key and opens a sealed env, so those documents have no PCR20. Then, before it makes the sandbox's own disk its root, so before any file of the sandbox can run, it extends PCR20 once with `aerolvm-handoff/1 run` and locks it. From then on PCR20 is `97c311b4fe6692bc9c804e20930d213f8a6d2ecc8cd83bc63472ead8c70d001842934492c41b6e45ba80240367d0e681` (`SHA-384(48 zero bytes || SHA-384("aerolvm-handoff/1 run"))`), every document lists it, and nothing in the guest can change it. A customer's disk key and env key answer only a document with no PCR20 and deny any document that shows one, so KMS answers only the guest's first program, before any of the sandbox's code runs. The sandbox's own code can still ask the NSM for a document, but its document shows PCR20, and KMS refuses it. The value is the same in every release that makes the hand-off; `pkg/confidential` holds it (`HandoffAfterHex`). A guest from a release before the hand-off never locks PCR20, so its documents have no PCR20 either: the PCR20 conditions do not refuse it, and only its PCR0 tells it apart.

The agent's SHA-256 (written `sha256:<64 hex digits>`, like the digest) is the one `checksums.txt` lists for `toolboxd_linux_amd64` in the release the node runs: the `aerolvm` image carries that same file as `/usr/local/bin/toolboxd`. A node set to run another agent (`SB_TOOLBOX_BINARY_PATH`) measures that file instead, so take its `sha256sum` on the node.

1. Check the files with `checksums.txt` and `gh attestation verify`, as for any asset above.
2. Check the PCRs. Put the four files in one folder and run this from a checkout of the tag. It needs only `bash`, `od` and `openssl`:

```bash
packaging/guest-initrd/build.sh --verify path/to/folder
packaging/guest-initrd/build.sh --pcrs path/to/folder/nitro-guest_x86_64.eif
```

`--verify` computes the PCRs again from the image and fails unless they match `nitro-guest_x86_64.pcrs.json` and the pins; `--pcrs` prints them for any image.

3. Rebuild from the tag and compare (needs Docker that can run `linux/amd64` containers; on an Apple Silicon Mac, turn on Rosetta in Docker Desktop, as the Go step can crash under QEMU emulation):

```bash
packaging/guest-kernel/build.sh --out rebuilt --check
packaging/guest-initrd/build.sh --kernel rebuilt --out rebuilt --check
```

In a key policy, pin PCR0 (`kms:RecipientAttestation:ImageSha384`). Debug mode zeroes PCR0, PCR1 and PCR2 (and PCR5 and PCR6), so never accept a PCR0 of all zeros. PCR3 and PCR4 name only the parent machine and keep their values in debug mode, so never pin them without PCR0.
