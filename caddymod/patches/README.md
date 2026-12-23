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
3. Up to an hour later, the cache's OCSP scan runs (`ocsp_interval`, one
   hour by default). It calls the callback for every cached certificate,
   managed or not. The callback panics on the nil `Automation`.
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

## The patches

| Patch | On | What it changes | Upstream | Drop it when |
|---|---|---|---|---|
| `caddy-tls-cache-callback-on-start.patch` | `github.com/caddyserver/caddy/v2` at `CADDY_BUILD_VERSION` | The cache keeps using the running TLS app. A new app takes over the callback only in `Start`, so a refused config never does. `modules/caddytls/tls.go`, 15 lines in, 3 out. | The `tls.go` change of [caddyserver/caddy#8406](https://github.com/caddyserver/caddy/pull/8406), unchanged. Open, not merged. | The pinned Caddy (`CADDY_BUILD_VERSION`) includes caddyserver/caddy#8406, or an equivalent fix of caddyserver/caddy#8231. |
| `certmagic-release-scan-read-lock.patch` | `github.com/caddyserver/certmagic` v0.25.6 | Both maintenance scans (renewal and OCSP) release the read lock with `defer`, so a panic in the callback cannot keep it. `maintain.go`; the diff is 89 lines in, 83 out, but nearly all of it is new indentation (`git diff -w`: 9 in, 3 out). | The `maintain.go` part of [caddyserver/certmagic#428](https://github.com/caddyserver/certmagic/pull/428), merged on 2026-12-20 as `1055128d24dca6acb6465bdd0bf134c46e6c1c21`, unchanged. No release has it yet. | A certmagic release includes caddyserver/certmagic#428, and the Caddy build selects that release. |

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
`h1:` hash (the one in `caddymod/go.sum`), the patch file and the patch
file's SHA-256. `scripts/build-caddy.sh`:

1. checks each patch file's SHA-256 against the manifest, and that every
   `.patch` file here is in it;
2. downloads each module with `go mod download` into an empty module cache
   of its own, so the files come from the module zip that Go checked against
   the checksum database. It then checks the zip's `h1:` hash against the
   manifest itself, whatever `GOSUMDB`, `GONOSUMDB` or `GOFLAGS` say;
3. applies the patches with `git apply`, which takes no fuzz: a patch that
   does not apply exactly stops the build;
4. builds with `xcaddy build <CADDY_BUILD_VERSION> --replace <module>=<patched copy>`,
   with the plugins `scripts/install.sh` pins and `caddymod` from the
   checkout;
5. reads the binary's build info (`go version -m`) and fails unless each
   patched module was built from its patched copy, at the manifest's
   version. A plugin that asked for a newer certmagic would otherwise get
   the patched older copy without a word.

`caddy version` on a patched build shows the replacement, for example
`v2.11.8-0.20261106223313-31f9f0cb9949 => /tmp/build-caddy.Ab12Cd/src/github.com/caddyserver/caddy/v2@(devel)`.

`integration-tests/safety/caddy_version_test.go` checks that every place
that builds Caddy calls the script and none runs xcaddy itself, and that the
manifest matches the patch files, `CADDY_BUILD_VERSION`, and caddymod's
`go.mod` and `go.sum`.

## Tests

`scripts/build-caddy.sh test` runs two tests against the patched sources
(caddymod's own `go.mod`, pointed at the patched copies):

- `wedgetest`: a whole Caddy in process. It serves certificate A, refuses a
  reload whose key does not match, lets the OCSP scan run every 50ms,
  refuses a second time, and then checks that a handshake still gets
  certificate A and that a good reload to certificate C works. The
  certificates' OCSP URL is a local responder, so each scan that gets past
  the callback shows up there: the test fails if the scans stop, and if any
  scan panics.
- `locktest`: certmagic alone. A callback that panics in either scan must
  not keep the read lock: caching another certificate must not wait.

The CI job `caddy-plugin-tests` runs them (with `-race`) and builds the
release Caddy on every pull request that touches `caddymod/`,
`scripts/build-caddy.sh` or `scripts/install.sh`.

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
   and the patch's SHA-256 in the manifest.
3. Run `scripts/build-caddy.sh test`.

## Building Caddy yourself

If you build your own Caddy, for `install.sh --caddy-binary-url` or for your
own edge image, run `scripts/build-caddy.sh build --output <file>` from the
release's tag. It needs Go (the version in `go.mod`), git, and the Go module
proxy or your own `GOPROXY` mirror; leave the checksum database on. A plain
xcaddy build, or a Caddy from Caddy's download service, does not have these
fixes. `install.sh` falls back to that download service only when neither
GitHub nor the mirror answers; that Caddy has never carried AerolVM's own
plugin either.
