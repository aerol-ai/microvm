# Supply chain

Dependency updates are opened by Dependabot (`.github/dependabot.yml`). The Go CI job runs `govulncheck` on daemon changes. Every pull request also runs the `dependency-review` and `gosec` jobs in [`.github/workflows/supply-chain.yml`](.github/workflows/supply-chain.yml). Those job names are required status checks on the default branch, so a violation blocks the merge.

## Software composition analysis

Software composition analysis (SCA), including dependency scanning, must evaluate every pull request for known vulnerabilities and for malicious dependencies. A high or critical vulnerability finding must be remediated. A dependency license that is not approved must be removed. Software composition analysis violations must be remediated before any release. A software composition analysis violation must block merging. A finding that is not exploitable may be suppressed when the exception is declared with a justification in the pull request.

Approved licenses are MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause, ISC, and MPL-2.0. Any other license is prohibited unless a maintainer records why it is acceptable for that dependency.

## Static analysis

Static analysis findings at high or critical severity must be remediated before merging. A static analysis finding that is not exploitable may be suppressed when the exception is declared with a justification. gosec is the Go gate. CodeQL analyzes Go, JavaScript, TypeScript, Python, Java, Rust, and Actions on the default setup and uploads results to code scanning.

## Patched dependencies

The release Caddy carries small patches on Caddy and certmagic until upstream releases the fixes ([`caddymod/patches`](caddymod/patches/README.md)). No fork of either project is used. The patched sources come only from Go module downloads, checked against the checksum database and against the module hashes in `caddymod/patches/manifest.txt`. The same manifest holds each patch file's SHA-256, and `scripts/build-caddy.sh` refuses any mismatch. Every place that builds Caddy goes through that script; `integration-tests/safety/caddy_version_test.go` checks it.

Each patched module is built under a version of its own, which sorts just after the version it patches: `github.com/caddyserver/certmagic v0.25.7-0.0.aerolvm.1` patches certmagic v0.25.6. It sorts above v0.25.6 and below v0.25.7 and every later commit, so it matches the same advisories as v0.25.6. The manifest pins the patched module's `h1:` hash, and the build refuses other content. So the Caddy binary's Go build info names the patched modules with a version and a hash, and scanners that read Go binaries (govulncheck, Trivy, Grype, Syft) list them. In the SBOM that buildx attaches to the `aerolvm-edge` image, and in one you make from a `caddy_linux_*` file, the patched certmagic is `pkg:golang/github.com/caddyserver/certmagic@v0.25.7-0.0.aerolvm.1`. The release's `sbom.cdx.json` describes the main Go module, which does not include Caddy. `caddymod/patches/README.md` ("What scanners see") has the naming rule and why. CI and the release run `govulncheck -scan module` on caddymod, whose module graph holds the unpatched Caddy core and certmagic versions, and `govulncheck -mode=binary -scan module` on the built Caddy, which also covers the plugins' modules. A known advisory in either stops the release.
