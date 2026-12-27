# single-node-isolate-jail with V8 in jitless mode (SB_ISOLATE_JITLESS=true):
# the same one mixed t3.medium, the same jail (chroot + cgroup + privilege
# drop + enforcing seccomp), but every workerd group runs V8 with --jitless
# under the jitless seccomp profile, which refuses executable anonymous
# memory. A jitless node is its own row because it is a different filter
# and a different V8: a workerd build can pass the JIT row and still die
# at start here (workerd before v1.20261025.1 aborted under --jitless,
# #2358). The caps file declares isolate-jitless, so UC-109 wants jitless
# mode here: the row fails if the setting below does not land in
# sandboxd.env, or if it never reaches V8.
#
# AWS access (aws_profile, aws_region, ssh_key_name, ...) is INHERITED from the
# operator's config/terraform.tfvars, which run.sh chains as the first
# -var-file. This file is chained second and overrides only the bits below.
cluster_name = "aerolvm-itest-single-node-isolate-jail-jitless"

# Override prod's extra_tags entirely (a map override replaces it). The itest
# marker is required by the safety tripwire; ttl drives scripts/integration-reap.sh.
extra_tags = {
  itest = "true"
  ttl   = "4" # hours; reaper terminates older instances
}

default_instance_type  = "t3.medium"
default_volume_size_gb = 40 # override prod's 128: throwaway box, keep cost down

# workerd (SHA-256-pinned) + SB_ENABLE_ISOLATE=true + the jail user and
# paths, as in single-node-isolate-jail.
default_with_isolate = true

# A single node has nothing to share certs WITH.
caddy_shared_cert_storage = {
  enabled = false
}

# extra_user_data runs after install.sh has written sandboxd.env and started
# sandboxd, and before any isolate group exists, so after the restart every
# group starts in jitless mode. run.sh installs every scenario node in
# privilege mode single, so sandboxd is the only process that reads the
# setting: no aerolvm-rootd runs here to restart with it.
nodes = {
  node1 = {
    role = "mixed"
    seed = true
    spot = true
    extra_user_data = <<-EOT
      echo 'SB_ISOLATE_JITLESS=true' | sudo tee -a /etc/sandboxd/sandboxd.env >/dev/null
      sudo systemctl restart sandboxd
    EOT
  }
}
