# Patches on Caddy and certmagic

Every Caddy that AerolVM builds carries the patches in this folder.
`scripts/build-caddy.sh` applies them. The release build, the integration
harness, the kind and EKS edge images and the e2e tests all build Caddy
through that script, so they all ship the same Caddy.

## The bug they fix

The edge lab in PR #1940 found it. Shipped releases have it.

1. A config reload carries a certificate whose private key does not match
   it. Caddy refuses the reload and keeps serving the old config. So far,
   so good.
2. But the refused TLS app had already pointed the shared certificate
   cache's config callback at itself, before it loaded its certificates
   (`modules/caddytls/tls.go`, `Provision`). It failed before it set up
   `Automation`, so the cache now points at an app whose `Automation` is
   nil.
3. Minutes to an hour later, one of the cache's maintenance scans calls the
   callback, and the callback panics on the nil `Automation`. The renewal
   scan runs every 10 minutes (`renew_interval`) and calls it for each
   certificate Caddy manages (ACME, on-demand TLS). The OCSP scan runs every
   hour (`ocsp_interval`) and calls it for every cached certificate,
   managed or not, so an edge that only loads its certificates from files
   (as on Kubernetes) wedges within the hour.
4. certmagic recovers the panic, but the scan took the cache's read lock
   without `defer`, so the lock stays held.
5. The next reload, good or refused, waits forever for the cache's write
   lock. Go's `RWMutex` makes new readers wait behind a waiting writer, so
   every TLS handshake (it reads the cache) hangs too. The admin API hangs
   behind the stuck reload. Only a restart of Caddy (or the edge pod)
   recovers.

Upstream tracks it as
[caddyserver/caddy#8231](https://github.com/caddyserver/caddy/issues/8231).
Our refused-reload finding and test results are in
[a comment there](https://github.com/caddyserver/caddy/issues/8231#issuecomment-8005853130).
The fixes are
[caddyserver/caddy#8406](https://github.com/caddyserver/caddy/pull/8406)
(open) and
[caddyserver/certmagic#428](https://github.com/caddyserver/certmagic/pull/428)
(merged on 2026-12-20, in no release yet). We carry both as patches until
they ship.

## A second bug: an expired certificate after a start

Issue #2488 found it in a live run. Shipped releases have it. The third
patch fixes it.

1. Caddy starts with a certificate in storage that has already expired,
   for example on a node that was off past the expiry date. certmagic
   loads it and queues a renewal, under the context of the config that
   is starting.
2. sandboxd's first route writes reload Caddy about a second later. Caddy
   starts the new config and cancels the old one's context, which stops
   the renewal (a DNS-01 order takes tens of seconds).
3. The new config asks certmagic to manage the same names, and certmagic
   sees that the certificate is managed already and does nothing.
4. So the next try is the renewal scan, which runs every 10 minutes
   (`renew_interval`) from the start under a context of its own. Until
   then HTTPS clients get the expired certificate.

Reported upstream as
[caddyserver/certmagic#464](https://github.com/caddyserver/certmagic/issues/464),
with a repro that also fails on certmagic master. A shorter
`renew_interval` is no fix: on a cluster with shared S3 storage, every node
finds a certificate due at the same moment (they share its renewal time),
and the bucket has no lock, so the nodes whose scans fall within one order
all order too. At 1 minute that is about half of them, more than Let's
Encrypt's 5 a week for one set of names.

## The patches

| Patch | On | What it changes | Upstream | Drop it when |
|---|---|---|---|---|
| `caddy-tls-cache-callback-on-start.patch` | `github.com/caddyserver/caddy/v2` at `CADDY_BUILD_VERSION` | The cache keeps using the running TLS app. A new app takes over the callback only in `Start`, so a refused config never does. `modules/caddytls/tls.go`, 15 lines in, 3 out. | The `tls.go` change of [caddyserver/caddy#8406](https://github.com/caddyserver/caddy/pull/8406), unchanged. Open, not merged. | The pinned Caddy (`CADDY_BUILD_VERSION`) includes caddyserver/caddy#8406, or an equivalent fix of caddyserver/caddy#8231. |
| `certmagic-release-scan-read-lock.patch` | `github.com/caddyserver/certmagic` v0.25.6 | Both maintenance scans (renewal and OCSP) release the read lock with `defer`, so a panic in the callback cannot keep it. `maintain.go`; the diff is 89 lines in, 83 out, but nearly all of it is new indentation (`git diff -w`: 9 in, 3 out). | The `maintain.go` part of [caddyserver/certmagic#428](https://github.com/caddyserver/certmagic/pull/428), merged on 2026-12-20 as `1055128d24dca6acb6465bdd0bf134c46e6c1c21`, unchanged. No release has it yet. | A certmagic release includes caddyserver/certmagic#428, and the Caddy build selects that release. |
| `certmagic-startup-renewal-scan.patch` | `github.com/caddyserver/certmagic` v0.25.6, after the patch above | One extra renewal scan soon after maintenance starts, under maintenance's own context, which no reload cancels: at a twentieth of `RenewCheckInterval` (at most 30 s), plus a random part up to as long again so nodes that start together do not order at once. Only the first run of maintenance sets it, not a restart after a panic, and a config reload does not start maintenance again. `maintain.go`, 31 lines in, 0 out. | None yet: [caddyserver/certmagic#464](https://github.com/caddyserver/certmagic/issues/464) is the report. | A certmagic release that renews a managed certificate due for renewal when a new config manages it, or that runs the start-up renewal under a context a reload does not cancel, and the Caddy build selects that release. |

Each half alone stops the wedge in this lab case, but we need both. The
Caddy patch keeps the callback on a working app. The certmagic patch makes
any panic in the callback (another bug, another path) cost one scan, not
the whole edge.

Why not move the pins instead? certmagic master has the fix, but it is 38
commits past v0.25.6 and untagged. Even the first master commit with the fix
brings 8 other changes, and one of them makes P-384 the default key type.
Caddy has no fix merged at all.

## How the build carries them

`manifest.txt` lists each patch: the module, its version, the module's
`h1:` hash (the one in `caddymod/go.sum`), the patch file, the patch file's
SHA-256, and the version and `h1:` hash the patched module is served
under. `scripts/build-caddy.sh`:

1. checks each patch file's SHA-256 against the manifest, and that every
   `.patch` file here is in it;
2. downloads each module with `go mod download` into an empty module cache
   of its own, so the files come from the module zip that Go checked against
   the checksum database. It then checks the zip's `h1:` hash against the
   manifest itself, whatever `GOSUMDB`, `GONOSUMDB` or `GOFLAGS` say;
3. applies the patches with `git apply`, which takes no fuzz: a patch that
   does not apply exactly stops the build;
4. serves each patched module from a module proxy in a local folder
   (`GOPROXY=file://...`, written by `modzip/`) under its own version, for
   example `github.com/caddyserver/certmagic v0.25.7-0.0.aerolvm.2` for
   certmagic v0.25.6 ("What scanners see" has the rule). The patched zip
   must hash to the manifest's `h1:` hash;
5. builds Caddy with the go command, the way xcaddy does (same main
   package, same flags), with the root `go.mod`'s Go or newer (the build's
   `go.mod` copies its `go` and `toolchain` lines, so `GOTOOLCHAIN=auto`
   switches to that Go, as for `sandboxd`), with the plugins
   `scripts/install.sh` pins, the minimum versions in its
   `CADDY_EXTRA_REQUIRE` (any module in the build, raised only, never
   lowered; meant for a module only a plugin uses, raised past an advisory
   before the plugin requires the fix. The patch tests build from
   `caddymod/go.mod` and do not apply these entries, so a module caddymod
   uses is raised there instead), `caddymod` from the checkout, and each
   patched module replaced by its patched version. The manifest's hashes
   go into the build's `go.sum` before the go command sees it, and the
   build runs with `-mod=readonly`: content that does not match fails the
   build. The build ignores
   `GOFLAGS`, `GOPRIVATE` and `GONOPROXY`, set in the environment or saved
   with `go env -w`, and says so: they could send the patched modules past
   the local proxy;
6. reads the binary's build info (`go version -m`) and fails unless each
   patched module is the manifest's version, replaced by its patched version
   and hash. A plugin that asked for a newer certmagic would otherwise get
   the patched older copy without a word. It also fails if a
   `CADDY_EXTRA_REQUIRE` module is not in the binary (that entry does
   nothing and must go), or if the binary was built with a Go older than
   the root `go.mod`'s. Only then does the binary reach `--output`.

### What scanners see

A Go binary records each module it was built from, with a version and a
hash. Vulnerability scanners that read Go binaries (govulncheck, Trivy,
Grype) match advisories against those versions. A patched module replaced
by a local folder would have no version, and scanners would skip it. So the
patched modules are served under a version instead. `go version -m caddy`
shows:

```
dep	github.com/caddyserver/certmagic	v0.25.6
=>	github.com/caddyserver/certmagic	v0.25.7-0.0.aerolvm.2	h1:5UVG7TXv73kd0yPjw9JZGe1DoWopWrPpo3NomTz34/M=
```

A scanner reads `v0.25.7-0.0.aerolvm.2`. An advisory is a range of
versions (from the version that brought the bug, up to the one that fixed
it), so the patched version must sit where the upstream version sits: just
after `v0.25.6`, before `v0.25.7`, and before every later commit too. A
later commit has a pseudo-version such as `v0.25.7-0.20261220093040-<commit>`,
and the Go vulnerability database names a fix by one when no release has it
yet. The patched version is named by this rule (`patched_prefix` in
`scripts/build-caddy.sh`):

| Upstream version | Patched version | Example |
|---|---|---|
| a release, `vX.Y.Z` | `vX.Y.(Z+1)-0.0.aerolvm.<n>` | certmagic `v0.25.6` → `v0.25.7-0.0.aerolvm.2` |
| a pseudo-version (a commit) | `<pseudo-version>-aerolvm.<n>` | Caddy `v2.11.8-0.20261106223313-31f9f0cb9949` → `v2.11.8-0.20261106223313-31f9f0cb9949-aerolvm.1` |

Two names that look right are wrong:

- `v0.25.6-aerolvm.1` is a pre-release of `v0.25.6`, and a pre-release
  sorts below its release. An advisory that starts at `v0.25.6` would miss
  the binary, and one fixed in `v0.25.6` would match it.
- `v0.25.7-0.aerolvm.1` sorts above the later commits' pseudo-versions
  (`aerolvm` is text, and text sorts after a number). An advisory fixed at
  one of those commits would miss the binary. `0.0.aerolvm` has a number
  there, `0`, and sorts below them.

So the binary matches the same advisories as stock Caddy. In an SBOM
(Trivy's CycloneDX, for example) the component is
`pkg:golang/github.com/caddyserver/certmagic@v0.25.7-0.0.aerolvm.2`. An
upstream pre-release (such as `v0.25.7-rc.1`) has no rule yet, and the
build refuses it.

`caddy version` on a patched build shows the replacement:
`v2.11.8-0.20261106223313-31f9f0cb9949 => github.com/caddyserver/caddy/v2@v2.11.8-0.20261106223313-31f9f0cb9949-aerolvm.1 h1:A3l0rCGlVyqxGjhmOQaxAeMIvHkGE07+jlBoyfqDLMk=`.

### Changing a patch

A patched version names one content. After a reviewed change to a module's
patches, raise `<n>` in its patched version and record the new `h1:` hash.
`scripts/build-caddy.sh build` refuses the old hash and prints the new one.
Reusing a version for new content also fails, on any machine whose module
cache has the old one: the go command refuses a cached module whose hash is
not the one in `go.sum`.

`integration-tests/safety/caddy_version_test.go` checks that every place
that builds Caddy calls the script, and that none runs xcaddy or builds
Caddy's own command package (scripts, workflows, Go files, Makefiles and
Dockerfiles). It also checks that the manifest matches the patch files,
`CADDY_BUILD_VERSION`, and caddymod's `go.mod` and `go.sum`.

## Tests

`scripts/build-caddy.sh test` runs three regression tests (and `modzip`'s
own tests) against the patched modules: caddymod's own `go.mod`, with each
patched module replaced by its patched version from the local proxy, the
way the build uses them:

- `wedgetest`: a whole Caddy in process. A first config with no
  certificate sets the scans to every 50ms; with nothing to scan, they
  never reach a config that is still provisioning, which `-race` would
  report as a data race in Caddy itself. Then Caddy serves certificate A,
  refuses a reload whose key does not match, lets the OCSP scan run,
  refuses a second time, and then checks that a handshake still gets
  certificate A and that a good reload to certificate C works. The
  certificates' OCSP URL is a local responder, so each scan that gets past
  the callback shows up there: the test fails if the scans stop, and if any
  scan panics.
- `locktest`: certmagic alone. A callback that panics in either scan must
  not keep the read lock: caching another certificate must not wait.
- `renewtest`: certmagic alone, used the way Caddy's TLS app uses it (one
  cache, a new config on every load). A certificate expired in storage at
  the start must be served renewed 4 seconds later while configs load
  every 200ms, each cancelling the one before; the renewal that worked
  must be the start-up scan's. And with a valid certificate and 20
  config loads, there must be exactly one renewal scan before the regular
  one: the start-up scan runs once per cache, not once per load.

The CI job `caddy-plugin-tests` runs them (with `-race`), checks caddymod's
modules with `govulncheck -scan module`, builds the release Caddy, and
checks every module in that binary with `govulncheck -mode=binary -scan
module`, on every pull request that touches `caddymod/`,
`scripts/build-caddy.sh` or `scripts/install.sh`. The binary scan also
covers the modules that only the release build pulls in (the layer4,
Cloudflare DNS and S3 storage plugins and what they use). The release runs
the tests and both scans again; any of them failing stops the release.
`setup/runbooks/edge-certificate-reload.md` says how to unblock a release
that a scan stopped.

Without the patches, they fail. To run them against the stock modules:

```sh
go -C caddymod test -tags caddypatches -count=1 ./patches/...
```

On 2026-12-24 that gave:

| Patches | `locktest` | `wedgetest` |
|---|---|---|
| both | pass | pass |
| none (stock) | fails: the write lock waits | fails: the scans stop, the second refused reload never answers, a handshake times out |
| certmagic only | pass | fails: the scans stop, one maintenance panic is logged |
| Caddy only | fails | pass |

`renewtest` came later (#2488). On 2026-12-29, against stock certmagic,
both its tests fail: the expired certificate is still served 4 seconds
after the start, and there is no renewal scan in that time. With the
patches, both pass, five runs in a row with `-race`.

## Dropping or moving a patch

A pin bump cannot drop a patch without notice. Each of these fails:

- `TestCaddyPatchManifest` (`integration-tests/safety/caddy_version_test.go`)
  when `CADDY_BUILD_VERSION`, or the certmagic version in caddymod's
  `go.mod`, is no longer the version the manifest patches;
- `scripts/build-caddy.sh` when a patch does not apply exactly, and when the
  built binary used another version of a patched module (a plugin bump can
  move certmagic);
- the patch tests, when the patched Caddy wedges again.

CI runs all three when `scripts/install.sh`, `scripts/build-caddy.sh` or
anything in `caddymod/` changes. `TestCaddyPatchTestsRunInCI` keeps the
path filters that way.

When you move `CADDY_BUILD_VERSION` (or a Caddy bump moves certmagic):

1. Run the stock-module command above. If it passes, upstream has both
   fixes. Delete the patch files and their manifest lines. Keep the tests:
   they guard against the bug coming back.
2. If it fails, rebase the patch that is still needed:
   `scripts/build-caddy.sh sources <dir>` shows what applies today. Make the
   change on the new version's source, write the patch with `git diff`,
   and put the new version, the module's `h1:` hash from `caddymod/go.sum`
   and the patch's SHA-256 in the manifest. The patched version starts
   again at `<n>` = 1, by the rule in "What scanners see" (certmagic
   `v0.25.8` would be `v0.25.9-0.0.aerolvm.1`); `scripts/build-caddy.sh
   test` prints the patched `h1:` hash to record.
3. Run `scripts/build-caddy.sh test`.

## Building Caddy yourself

If you build your own Caddy, for `install.sh --caddy-binary-url` or for your
own edge image, run `scripts/build-caddy.sh build --output <file>` from the
release's tag. It needs Go (the version in `go.mod`, or an older Go that may
download it: `GOTOOLCHAIN=auto`, the default), git, and the Go module proxy
or your own `GOPROXY` mirror; leave the checksum database on. A plain
xcaddy build, or a Caddy from Caddy's download service, does not have these
fixes, nor AerolVM's own plugin. `install.sh` takes the release's Caddy
(from GitHub, then the mirror), or with `--build-from-source` runs this
script on the checkout. If that fails, the install stops. Only with
`--allow-unpatched-caddy` does it take a Caddy from the download service
instead, and it warns twice: when it installs it and at the end of the
install.
