// Package renewtest checks certmagic's start-up renewal scan: a certificate
// already expired in storage when Caddy starts must be renewed soon after
// the start, even when config reloads cancel the renewal ManageAsync
// queued (#2488). Its test needs the patched certmagic source, so it builds
// only with the caddypatches tag; run it with `scripts/build-caddy.sh
// test`. Without the patch it fails: caddymod/patches/README.md.
package renewtest
