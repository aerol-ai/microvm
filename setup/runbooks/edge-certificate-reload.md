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
  2. up to an hour later, one `tls.cache.maintenance` line with
     `"msg":"panic"` and `invalid memory address or nil pointer dereference`;
  3. then no more successful reloads.

## Recover now

1. Restart Caddy: `systemctl restart caddy` on a node, or delete the edge
   pod on Kubernetes. Nothing else frees it.
2. Fix the certificate before the next reload. Check that the key matches
   the certificate; the two lines must be the same:

   ```sh
   openssl x509 -noout -pubkey -in cert.pem | openssl sha256
   openssl pkey -pubout -in key.pem | openssl sha256
   ```

## Until you upgrade

After any refused certificate reload, load a good config (or restart Caddy)
at once. A good reload points Caddy's certificate cache back at a working
config. The next scan that can trigger the panic may come at any moment in
the hour after the refusal, not only at its end.

## Fix

Upgrade to a release whose Caddy carries the patches. To check a Caddy
binary, run `caddy version`: a patched build shows the replaced module, for
example `v2.11.8-0.20261106223313-31f9f0cb9949 => /tmp/build-caddy.Ab12Cd/src/github.com/caddyserver/caddy/v2@(devel)`.
A version with no `=>` part is a stock build and has the bug.

If you build Caddy yourself, build it with `scripts/build-caddy.sh build`.
A plain xcaddy build, or a Caddy from Caddy's download service, does not
have the fix.
