// Package wedgetest runs a whole Caddy, in process, through a refused
// certificate reload and the certificate maintenance scans that follow it.
// Its test needs the patched Caddy and certmagic sources, so it builds only
// with the caddypatches tag; run it with `scripts/build-caddy.sh test`.
// Without the patches it fails: caddymod/patches/README.md.
package wedgetest
