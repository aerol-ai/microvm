# Multi-Node Cert Sharing (S3-backed Caddy storage)

Opt-in feature for clusters with **10+ ingress-bearing nodes**. Every node
keeps its certificates in one shared S3 bucket. Before a node orders a
certificate from Let's Encrypt, it checks the bucket, and it uses a valid
certificate it finds there. So once the bucket holds the certificates, the
nodes reuse them instead of each ordering its own. That keeps a large
cluster under Let's Encrypt's rate limits.

> **There is no lock between nodes.** The storage plugin, `certmagic-s3`,
> does not lock: its `Lock` and `Unlock` do nothing. Two nodes that need the
> same certificate at the same moment can both order one. This matters most
> on the first boot of a new cluster, when the bucket is empty. See
> [No lock between nodes](#no-lock-between-nodes).

When to pick this:

- You run a cluster with 10 or more ingress nodes (`role` containing
  `ingress`, `edge`, or `mixed`).
- You've hit (or are close to hitting) Let's Encrypt's
  5-duplicate-certificates-per-week or 50-certificates-per-week-per-
  registered-domain limits.
- You want the nodes to reuse one certificate instead of each ordering its
  own.

When **not** to pick this:

- Single-node deployment ([`single-node.md`](./single-node.md)) - no
  contention exists.
- Small clusters (≤5 ingress nodes). The independent-issuance model in
  [`cluster.md`](./cluster.md) is simpler and fits inside the rate limits.
- Cluster does not use a wildcard cert. Shared storage only matters when
  there is a wildcard to share.

This feature does NOT change SDK behaviour, sandbox URL shape, or the wire
protocol. End users see no difference.

> **Required for custom domains in multi-node clusters.** The per-hostname
> ACME flow described in [Custom Domains](../docs/src/content/docs/custom-domains.mdx)
> issues one cert per user-supplied hostname. Without shared S3 storage,
> each ingress node would race to issue the same cert and burn through
> Let's Encrypt's `new-orders` per-account budget. Enable this before
> turning on `SB_ENABLE_CUSTOM_DOMAINS` on any cluster larger than one node.

---

## How it works

```
+----------------+   DNS-01, only when the bucket   +----------------+
| a node that    | ------has no valid cert--------> | Let's Encrypt  |
| needs the cert | <------------------------------- +----------------+
+----------------+       cert + private key
        |
        | PUT (AES-256-encrypted)
        v
+-----------------------------+
| S3 bucket (TF-mgmt or BYO)  |   no lock: certmagic-s3's Lock does nothing
+-----------------------------+
        ^
        | GET (each Caddy checks here before it orders, and reads at boot)
        |
+----------------+ +----------------+ +----------------+
| ingress node 1 | | ingress node 2 | | ingress node N |
+----------------+ +----------------+ +----------------+
```

No node is picked to order. Each node's Caddy checks the bucket first and
orders only when the bucket has no valid certificate. `certmagic-s3` takes no
lock, so two nodes that check at about the same time can both order. Both
certificates are valid, and the one written last stays in the bucket. There
is no orchestration code on the AerolVM side.

The bucket holds two cert objects (`<domain>` and `*.<domain>`) plus
account-key metadata. Cert files are tiny (~5 KB each); S3 storage and
request costs are negligible.

---

## Two modes

### Managed mode (Terraform creates the bucket)

The default when you flip `enabled = true`. Terraform owns the bucket, the
IAM grants, and auto-generates the encryption key.

In `terraform.tfvars`:

```hcl
caddy_shared_cert_storage = {
  enabled = true
}
```

Then `terraform apply`. Outputs you should grab and store securely:

```bash
terraform output caddy_certs_bucket
terraform output -raw caddy_certs_encryption_key  # SAVE THIS
```

The encryption key lives in Terraform state. Copy it into your secrets
manager (1Password, AWS Secrets Manager, Vault) - losing it makes existing
stored certs unrecoverable.

### BYO mode (you bring an existing bucket)

Use when:

- The bucket already exists.
- You want it in a different AWS account.
- You want to use a non-AWS S3-compatible store (Cloudflare R2, MinIO,
  Backblaze B2).

In `terraform.tfvars`:

```hcl
caddy_shared_cert_storage = {
  enabled        = true
  mode           = "byo"
  bucket         = "my-caddy-certs"
  region         = "us-east-1"
  encryption_key = "<base64 of 32 random bytes>"   # generate once
}
```

Generate the encryption key once for the whole cluster:

```bash
openssl rand -base64 32
```

If the bucket is **in the same AWS account** and your EC2 instance role
can already reach it, leave `access_key` / `secret_key` empty -
Terraform attaches an IAM policy granting the cluster's instance roles
R/W on the prefix.

If the bucket is **elsewhere** (cross-account, R2, MinIO), supply static
keys:

```hcl
caddy_shared_cert_storage = {
  enabled        = true
  mode           = "byo"
  bucket         = "my-caddy-certs"
  region         = "auto"
  endpoint       = "https://<account-id>.r2.cloudflarestorage.com"
  access_key     = "<r2-access-key-id>"
  secret_key     = "<r2-secret-access-key>"
  encryption_key = "<base64 of 32 random bytes>"
}
```

---

## Required S3 bucket policy (BYO mode)

When you supply your own bucket, grant the nodes' principals the following
operations on the prefix you chose (default `caddy/`):

| Action | Resource |
|---|---|
| `s3:GetObject` | `<bucket-arn>/<prefix>/*` |
| `s3:PutObject` | `<bucket-arn>/<prefix>/*` |
| `s3:DeleteObject` | `<bucket-arn>/<prefix>/*` |
| `s3:HeadObject` | `<bucket-arn>/<prefix>/*` |
| `s3:ListBucket` | `<bucket-arn>` |

For an existing-bucket-in-same-account setup with TF doing the IAM, you
don't need to write a bucket policy - Terraform attaches the policy to the
cluster's instance roles.

For R2 / MinIO, scope the credentials similarly via the provider's own
ACL system.

---

## Without Terraform (bare metal install)

`scripts/install.sh` also accepts the flags directly:

```bash
sudo ./install.sh \
  --domain sandbox.example.com \
  --dns-provider cloudflare \
  --dns-api-token <token> \
  --caddy-storage-s3 \
  --caddy-storage-s3-bucket my-caddy-certs \
  --caddy-storage-s3-region us-east-1 \
  --caddy-storage-s3-encryption-key "$(cat /etc/caddy-shared.key)"
```

Pre-conditions:

- `--domain` and `--dns-provider` are required. Shared storage only
  matters in DNS-01 wildcard mode.
- The encryption key MUST be identical on every node. Generate once,
  distribute via your existing secret-distribution mechanism (e.g.
  cluster bootstrap, configuration management, secrets manager).
- For non-EC2 hosts or buckets that don't honour the AWS default
  credential chain, also pass
  `--caddy-storage-s3-access-key` / `--caddy-storage-s3-secret-key`.
- For non-AWS endpoints, pass `--caddy-storage-s3-endpoint`.

`install.sh --help` lists the full flag set.

---

## Verification

After applying, check from any node:

```bash
sudo journalctl -u caddy --since '5 minutes ago' | grep -E 'storage|certificate'
```

Look for `loaded certificate from storage` on the nodes that found the
certificate in the bucket. A node that ordered one shows ACME activity
instead. There is no lock, so on a first boot more than one node may have
ordered. List the bucket:

```bash
aws s3 ls s3://<bucket>/<prefix>/ --recursive
```

You should see exactly one set of cert files, not one per node.

Then try the API endpoint from outside the cluster against each ingress
node's public IP - every node should serve the same valid cert:

```bash
curl --resolve sandbox.example.com:443:<node-ip> https://sandbox.example.com/health
```

---

## Operational notes

### Encryption key loss

The key is the only way to decrypt the cert + private key bytes in S3. If
it's lost:

1. Empty the bucket (or change the `prefix`).
2. Generate a new key, distribute, redeploy.
3. Every node that starts before the bucket holds the new certificates
   orders its own from Let's Encrypt, and each order counts against the
   weekly limit. Start one node first, as in
   [No lock between nodes](#no-lock-between-nodes), and don't do this
   casually.

**Mitigation:** copy `terraform output -raw caddy_certs_encryption_key`
into your secrets manager immediately after the first apply, and treat
it like any other root credential.

### Key rotation

`certmagic-s3` does not support in-place encryption-key rotation. Rotating
means re-issuing certs: empty the prefix, set the new key on every node,
restart Caddy in sequence. Plan around the Let's Encrypt rate limit.

### Renewals

Each node runs its own renewal check every 10 minutes, counted from when its
Caddy started. Before a node renews, it reads the bucket's copy. If another
node already saved a newer certificate, it uses that one and orders nothing.
Two nodes whose checks fall within one ACME run of each other (about 10 to
60 seconds for DNS-01) can both order. That happens now and then, far below
5 a week.

### No lock between nodes

certmagic asks its storage for a lock before every order and every renewal.
`certmagic-s3` (the version `install.sh` pins, and its newest one) answers
at once and locks nothing. What that costs:

- **First boot of a new cluster.** The bucket is empty, so every node that
  starts at about the same time can order its own certificate for each name
  (`<domain>` and `*.<domain>`). Let's Encrypt allows 5 certificates for the
  same set of names every 7 days. With 5 or more nodes, one boot can use all
  5. A second new install of the same domain within those 7 days (for
  example a new bucket after a teardown) can then get no certificate for up
  to 34 hours. To avoid it, start one node first. Wait until its
  certificates are in the bucket (`aws s3 ls s3://<bucket>/<prefix>/
  --recursive`), then start the rest.
- **A cold start with an expired certificate in the bucket.** Each node
  checks once 30 to 60 seconds after its Caddy starts, at a random moment
  in that window, and then every 10 minutes. Nodes that start together
  (after a power cut) mostly find the new certificate in the bucket, but a
  node whose check falls within another node's order (10 to 60 seconds)
  orders too. The first replacement is free; each extra order counts
  toward the 5.
- **Renewals on a running cluster.** See [Renewals](#renewals): rare.
- **A mixed-up key and certificate (rare, not seen).** certmagic saves the
  key, the certificate and its metadata as three writes. If two nodes save
  within a few tens of milliseconds, the bucket can hold one node's key
  next to the other node's certificate. A node that loads that pair logs
  `caching certificate` with an error and does not order a new one. If a
  node serves no certificate for a name and its Caddy log shows that, delete
  that name's objects from the bucket and restart Caddy on one node.

No node serves a wrong certificate because of an extra order, and no key
leaves the bucket. A single node is not affected: one Caddy runs one order
per name at a time, and local file storage has a real lock. Custom-domain
certificates have the same gap on the nodes that serve custom domains.

### Toggling the feature on a live cluster

Flipping `enabled = false → true` forces a `user_data_replace_on_change`
recycle of every node. Plan this as a rolling change (or schedule it
during a maintenance window) - Terraform will report the recreate in
the plan.

### Cost

- S3 storage: ~10 KB per cert × 1 cert set per cluster - sub-cent.
- S3 requests: a few PUT/GET operations per renewal cycle, plus one
  GET per Caddy startup per node - also sub-cent at any realistic
  cluster size.

The economic cost of this feature is the operator's time to manage the
encryption key, not the bucket itself.

---

## Integration-test persistent store (cross-run cert reuse)

The same BYO mechanism doubles as a way to stop the **integration harness** from
re-issuing a wildcard every run. Each domain scenario provisions a throwaway box
whose Caddy issues `*.<leased-domain>`; because the managed cert bucket is
created and destroyed with the cluster (and single-node disables sharing), the
cert never survives teardown. `make integration-cert-store-init` creates one
long-lived bucket **outside** any per-scenario state and pins a stable
encryption key in `config/secrets.yml`; `integration-tests/run.sh` then feeds
every domain scenario a BYO override pointing at it. Domains are still leased
randomly from the pool, but since `certmagic-s3` keys certs per
`<prefix>/certificates/<issuer>/<domain>`, each domain issues once and is reused
on later runs. See
[`integration-tests/README.md`](../integration-tests/README.md) →
*Persistent cert store*.

## End-to-end verification

The shared-storage cert-reuse guarantee is exercised end-to-end by
`internal/service/custom_domains_e2e_test.go` (build tag `e2e`, run via
`make test-acme-e2e`). It boots Pebble + localstack + Caddy in containers,
runs sandboxd in-process, and asserts that a fresh Caddy pointed at the same
S3 bucket reuses the cert rather than triggering a second ACME order. Requires
a local Docker daemon; the first run pulls ~500 MB of images and builds Caddy
with `scripts/build-caddy.sh` (~30 s). Not in CI.

---

## Reference

- Plugin: [`github.com/ss098/certmagic-s3`](https://github.com/ss098/certmagic-s3)
- install.sh flags: see `scripts/install.sh --help`
- Terraform variable schema: see `Terraform/variables.tf` →
  `caddy_shared_cert_storage`
- Cluster topology / when this becomes necessary:
  [`plans/cluster-criticial-thinking/02-assumptions-challenged.md`](../plans/cluster-criticial-thinking/02-assumptions-challenged.md) §A10
