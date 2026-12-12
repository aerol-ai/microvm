# Cluster (3× mixed) WASM integration scenario: three nodes, each a Raft voter +
# worker + ingress, with the WASM runtime enabled via the config overlay (see
# cluster-3-mixed-wasm.caps.yml). Topology is identical to cluster-3-mixed.tfvars;
# the only difference between the two scenarios is the `wasm` capability, which
# run.sh turns into wasm.enabled = true + staged standard modules on every node.
# Exercises cluster formation, leader election, placement, forwarding, and the
# shared Caddy cert store for wasm sandboxes — all on cheap spot t3 boxes.
#
# AWS access (profile, region, ssh_key_name) is inherited from
# config/terraform.tfvars (chained first by run.sh). This file overrides only
# the prod-specific bits below.
cluster_name = "aerolvm-itest-cluster-3-mixed-wasm"

extra_tags = {
  itest = "true"
  ttl   = "4"
}

# t3.large (8GB) for the resident-host bench: with SB_WASM_RESIDENT_HOST_ENABLED
# on, boot pre-warm compiles all 4 standard modules resident AND the harness
# force-enables the warm pool (depth must be >0), so a t3.medium (~4GB) starves —
# run 1 hit the live-memory floor at 274MB free. The larger box fits both; the
# measured create path is still the resident host (it supersedes the warm pool).
default_instance_type  = "t3.large"
default_volume_size_gb = 40

# Three mixed nodes share Caddy cert storage so any ingress can serve the
# wildcard cert without re-issuing (and burning the LE budget).
caddy_shared_cert_storage = {
  enabled = true
}

# Bench the resident compile-once/instantiate-many host with egress isolation
# (PR #339, July 2026): SB_WASM_RESIDENT_HOST_ENABLED must be on for creates to
# route to the shared resident host instead of the per-sandbox cold/warm path.
# extra_user_data runs after the bootstrap env-write + sandboxd start, so it's
# append-and-restart (same hook the docker netlink bench uses); the restart lands
# during cloud-init before run.sh waits for 3 gossip members. tfvars are
# literal-only, hence the per-node repetition.
nodes = {
  node1 = {
    role            = "mixed", seed = true, spot = true
    extra_user_data = <<-EOT
      echo 'SB_WASM_RESIDENT_HOST_ENABLED=true' | sudo tee -a /etc/sandboxd/cluster.env >/dev/null
      sudo systemctl restart sandboxd
    EOT
  }
  node2 = {
    role            = "mixed", spot = true
    extra_user_data = <<-EOT
      echo 'SB_WASM_RESIDENT_HOST_ENABLED=true' | sudo tee -a /etc/sandboxd/cluster.env >/dev/null
      sudo systemctl restart sandboxd
    EOT
  }
  node3 = {
    role            = "mixed", spot = true
    extra_user_data = <<-EOT
      echo 'SB_WASM_RESIDENT_HOST_ENABLED=true' | sudo tee -a /etc/sandboxd/cluster.env >/dev/null
      sudo systemctl restart sandboxd
    EOT
  }
}
