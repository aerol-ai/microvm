#!/usr/bin/env bash

# cluster-sign-node.sh — sign a joining node's CSR with the seed CA private key.
#
# The CA private key (ca.key) MUST stay on the seed (or an offline HSM/vault).
# Joiners generate node.key + CSR locally and never receive ca.key.
#
# Usage (on the seed, after the joiner copies its CSR):
#   sudo ./cluster-sign-node.sh \
#       --csr /tmp/node.csr \
#       --node-id worker-2 \
#       --role worker \
#       --out /tmp/node.crt
#
# Then copy node.crt back to the joiner's /etc/sandboxd/tls/node.crt.
#
# --role stamps DNS:role:<role>, as the certificates the cluster signs
# itself do (join, adopt, renewal). The Raft port takes only a server
# certificate, and with SB_CLUSTER_RAFT_REQUIRE_ROLE=true it refuses one
# that names no role (#2017). The role is the node's join role: server for
# a node whose role has server (or is mixed), else worker if it has worker,
# else ingress. Without --role the cert names no role, as before, with a
# warning; that form goes with this script.
#
# Deprecated (plans/kubectl-style-cluster-ops.md D2): with one-line joins the
# servers sign every joiner's cert themselves (`sandboxd join`), so there is
# nothing to copy. It stays for one release for the old two-pass join that
# Terraform's default mode still runs; there is no `sandboxd` command it
# could wrap, because signing is now the join service's job.

set -euo pipefail

case " $* " in
	*" --help "* | *" -h "*) ;;
	*) echo "cluster-sign-node.sh: deprecated, goes away next release; new nodes join with the line \`aerolvm join-command\` prints (sandboxd join), and the servers sign their certs" >&2 ;;
esac

CSR=""
NODE_ID=""
ROLE=""
OUT=""
CA_DIR="/etc/sandboxd/cluster-ca"
CLUSTER_SAN="aerolvm-cluster-node"
DAYS="${CERT_DAYS:-90}"

usage() {
	cat <<'EOF'
Usage: cluster-sign-node.sh --csr <path> --node-id <id> --out <path> [options]

Sign a joining node's certificate signing request with the seed's ca.key.
ca.key never leaves the seed.

Node certs are intentionally short-lived (default 90 days via CERT_DAYS /
--days). Rotate by re-running cluster-join / this script with a fresh CSR.
Revocation is pragmatic: remove the node from the cluster CA trust path
(reissue CA or stop distributing ca.crt that chains to the old leaf) and
reissue remaining nodes — there is no CRL/OCSP in the daemon.

Required:
  --csr <path>       Path to the joiner's CSR (PEM).
  --node-id <id>     Gossip node id; minted as DNS SAN node:<id>.
  --out <path>       Where to write the signed node.crt.

Optional:
  --role <role>      The node's join role: server, worker or ingress; minted
                     as DNS SAN role:<role>. Without it the cert names no
                     role, which a server with SB_CLUSTER_RAFT_REQUIRE_ROLE=true
                     refuses on the Raft port.
  --ca-dir <path>    Directory with ca.crt + ca.key. Default: /etc/sandboxd/cluster-ca
  --days <n>         Certificate lifetime in days. Default: CERT_DAYS or 90
  --help             Show this help.
EOF
}

while [[ $# -gt 0 ]]; do
	case "$1" in
		--csr)      CSR="$2"; shift 2 ;;
		--node-id)  NODE_ID="$2"; shift 2 ;;
		--role)     ROLE="$2"; shift 2 ;;
		--out)      OUT="$2"; shift 2 ;;
		--ca-dir)   CA_DIR="$2"; shift 2 ;;
		--days)     DAYS="$2"; shift 2 ;;
		--help|-h)  usage; exit 0 ;;
		*) echo "Unknown option: $1" >&2; usage >&2; exit 1 ;;
	esac
done

if [[ -z "$CSR" || -z "$NODE_ID" || -z "$OUT" ]]; then
	echo "--csr, --node-id, and --out are required." >&2
	usage >&2
	exit 1
fi
if [[ ! "$NODE_ID" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$ ]]; then
	echo "--node-id must start with an alphanumeric and contain only alphanumerics, dot, underscore, or hyphen (max 128 characters)" >&2
	exit 1
fi
case "$ROLE" in
	server | worker | ingress | "") ;;
	*) echo "--role must be server, worker or ingress (the node's join role), not '$ROLE'" >&2; exit 1 ;;
esac
if [[ -z "$ROLE" ]]; then
	echo "cluster-sign-node.sh: no --role: the cert for node:$NODE_ID names no role, and a server with SB_CLUSTER_RAFT_REQUIRE_ROLE=true refuses it; pass --role server|worker|ingress" >&2
fi
if [[ ! "$DAYS" =~ ^[1-9][0-9]*$ ]]; then
	echo "--days must be a positive integer" >&2
	exit 1
fi
if [[ ! -f "$CSR" ]]; then
	echo "CSR not found: $CSR" >&2
	exit 1
fi
if [[ ! -f "$CA_DIR/ca.crt" || ! -f "$CA_DIR/ca.key" ]]; then
	echo "Seed CA material missing under $CA_DIR (need ca.crt + ca.key)." >&2
	exit 1
fi
if ! command -v openssl >/dev/null 2>&1; then
	echo "openssl is required." >&2
	exit 1
fi

EXT="$(mktemp)"
trap 'rm -f "$EXT"' EXIT
cat > "$EXT" <<EOF
subjectAltName = DNS:$CLUSTER_SAN,DNS:node:${NODE_ID}${ROLE:+,DNS:role:$ROLE}
extendedKeyUsage = serverAuth, clientAuth
EOF

openssl x509 -req -in "$CSR" \
	-CA "$CA_DIR/ca.crt" -CAkey "$CA_DIR/ca.key" -CAcreateserial \
	-out "$OUT" -days "$DAYS" -sha256 \
	-extfile "$EXT" 2>/dev/null

chmod 0644 "$OUT"
rm -f "$CA_DIR/ca.srl" 2>/dev/null || true
echo "Signed node cert for node:$NODE_ID${ROLE:+ (role:$ROLE)} -> $OUT"
