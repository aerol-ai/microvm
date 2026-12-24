// Package locktest checks certmagic's certificate maintenance on its own:
// a scan whose config callback panics must not keep the cache's read lock.
// Its test needs the patched certmagic source, so it builds only with the
// caddypatches tag; run it with `scripts/build-caddy.sh test`. Without the
// patch it fails: caddymod/patches/README.md.
package locktest
