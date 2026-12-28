# Runbook: TLS hangs after a refused certificate reload

Caddy (the edge, or Caddy on a node) can stop answering TLS some time after
it refuses a certificate reload. Releases whose Caddy does not carry
`caddymod/patches` have this bug. The cause and the fix are in
[caddymod/patches/README.md](../../caddymod/patches/README.md).

## Symptoms

- Every TLS handshake to Caddy hangs. Clients time out; they get no TLS
  error and no certificate.
- Calls to Caddy's admin API that read or change the config hang too.
- Caddy's log shows, in this order:
  1. one or more `admin.api` errors like
     `loading certificates: tls: private key does not match public key`
     (a reload Caddy refused);
  2. minutes to an hour later, one `tls.cache.maintenance` line with
     `"msg":"panic"` and `invalid memory address or nil pointer dereference`.
     It comes at the next renewal scan (every 10 minutes) if Caddy manages
     any certificate itself (ACME or on-demand TLS), and at the next OCSP
     scan (every hour) in any case;
  3. then no more successful reloads.

## Recover now

1. Restart Caddy: `systemctl restart caddy` on a node, or delete the edge
   pod on Kubernetes. Nothing else frees it. The new Caddy starts with
   only its base config; sandboxd puts its routes back within a minute
   (an older sandboxd only when it restarts).
2. Fix the certificate before the next reload. Check that the key matches
   the certificate; the two lines must be the same:

   ```sh
   openssl x509 -noout -pubkey -in cert.pem | openssl sha256
   openssl pkey -pubout -in key.pem | openssl sha256
   ```

## Until you upgrade

After any refused certificate reload, load a good config (or restart Caddy)
at once. A good reload points Caddy's certificate cache back at a working
config. The next scan that can trigger the panic may come within minutes
of the refusal: the renewal scan runs every 10 minutes when Caddy manages
certificates itself, and the OCSP scan at most an hour later.

## Fix

Upgrade to a release whose Caddy carries the patches. To check a Caddy
binary, run `caddy version`: a patched build shows the patched Caddy core
after `=>`, with an `-aerolvm.<n>` version, for example
`v2.11.8-0.20261106223313-31f9f0cb9949 => github.com/caddyserver/caddy/v2@v2.11.8-0.20261106223313-31f9f0cb9949-aerolvm.1 h1:A3l0rCGlVyqxGjhmOQaxAeMIvHkGE07+jlBoyfqDLMk=`.
A version with no `=>` part is a stock build and has the bug.
`go version -m caddy` shows the patched certmagic the same
way: `=> github.com/caddyserver/certmagic v0.25.7-0.0.aerolvm.2`. That
version is certmagic v0.25.6 with the patches; it is not certmagic v0.25.7.

If you build Caddy yourself, build it with `scripts/build-caddy.sh build`.
A plain xcaddy build, or a Caddy from Caddy's download service, does not
have the fix.

## A release stopped by a Caddy vulnerability scan

The release checks Caddy's modules against the Go vulnerability database
twice, with `govulncheck` (its output names the advisory and the module):
caddymod's modules before any Caddy is built, and every module in the
built Caddy after the Linux amd64 build. The test workflow's
`caddy-plugin-tests` job runs the same scans on pull requests. Any known
advisory stops the release, whether the code it names is used or not.

The scan is right to stop it; do not skip the scan. To unblock the release,
move the module to a version that has the fix, then run the release again:

- Go itself (the module is `stdlib` or `toolchain`): bump the `go` line in
  the root `go.mod` to a Go release with the fix. CI and the release
  install the Go that line names, and `scripts/build-caddy.sh` builds
  Caddy with that Go or newer.
- A plugin (layer4, Cloudflare DNS, S3 storage): bump the plugin's
  `CADDY_*_MODULE` pin in `scripts/install.sh` to a version that has the
  fix.
- A module only a plugin uses (minio-go and so on): bump the plugin's pin
  to a version that requires the fixed module. If no plugin version does
  yet, add `<module>@<fixed version>` to `CADDY_EXTRA_REQUIRE` in
  `scripts/install.sh` (words split by spaces, on its one line). The build
  requires that version, and stops once the build no longer uses the
  module. Take the entry out when the build requires that version or a
  later one anyway: the build log says so. An entry can name any module in
  the build and only raises it, but a module caddymod uses goes in
  `caddymod/go.mod` (next item), where the patch tests see it too.
- One of caddymod's modules: bump it in `caddymod/go.mod` with
  `go get <module>@<fixed version>` and `go mod tidy`.
- The Caddy core or certmagic: bump `CADDY_BUILD_VERSION`, or certmagic in
  `caddymod/go.mod`. The patches are written for one version, so follow
  "Dropping or moving a patch" in
  [caddymod/patches/README.md](../../caddymod/patches/README.md).

`bash scripts/build-caddy.sh build --output /tmp/caddy` and then
`go run golang.org/x/vuln/cmd/govulncheck@v1.6.0 -mode=binary -scan module /tmp/caddy`
show locally whether the bump fixed it. If no fixed version exists yet,
the release waits for one; a Caddy release with a known advisory needs a
maintainer's decision, written in the release notes.
