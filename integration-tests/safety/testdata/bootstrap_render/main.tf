# Fixture for TestBootstrapTemplateRenders (../../bootstrap_render_test.go).
#
# Renders Terraform/templates/bootstrap.sh.tftpl for BOTH the seed and the
# joiner branch so the generated bash can be syntax-checked. Nothing else
# validates that ~460-line script: `terraform validate` only proves the
# template parses, and a real apply is the first thing that would run it — on
# an EC2 box, inside cloud-init, where a typo surfaces as a silently
# half-bootstrapped node.
#
# The values are deliberately meaningless; only TYPES matter (a %{ if } needs a
# bool, arithmetic needs a number). __TEMPLATE__ is replaced by the test.
#
# When you add a variable to the templatefile call in Terraform/nodes.tf, add
# it here too — templatefile fails on a missing variable, so the test will tell
# you exactly which one.

locals {
  base = {
    node_name = "x"
    role = "x"
    is_seed = false
    domain = "x"
    identity_issuer_enabled = false
    enable_custom_domains = false
    custom_domain_txt_prefix = "x"
    custom_domain_txt_value_prefix = "x"
    pat_token = "x"
    cloudflare_api_token = "x"
    acme_email = "x"
    acme_ca = "x"
    acme_ca_root_pem = "x"
    tls_issuer = "x"
    with_firecracker = false
    with_gvisor = false
    with_isolate = false
    ingress_proxy_routing = null # the variable's default: no routing flag
    with_nvidia_gpu = false
    with_amd_gpu = false
    idle_timeout_min = 30
    pat_scope = "any"
    l4_proxy_protocol = false
    lb_health_port = 0
    l4_public_host = ""
    firecracker_binary_url = "x"
    firecracker_binary_sha256 = "x"
    firecracker_jailer_url = "x"
    firecracker_jailer_sha256 = "x"
    firecracker_kernel_url = "x"
    firecracker_kernel_sha256 = "x"
    firecracker_kernel_config_url = "x"
    firecracker_kernel_config_sha256 = "x"
    firecracker_auto_install = false
    # Today's template no longer reads these four (plans/firecracker-v1.18-
    # kvm.md D11; nodes.tf no longer passes them). They stay so the fixture
    # still renders an older template, which the pinned hashes' recipes
    # need (bootstrap_render_oldpath_test.go, single_renders.sha256).
    firecracker_version = "x"
    firecracker_upstream_arch = "x"
    firecracker_kernel_ci_version = "x"
    firecracker_kernel_version = "x"
    firecracker_binary_path = "x"
    firecracker_jailer_path = "x"
    firecracker_kernel_path = "x"
    firecracker_run_dir = "x"
    firecracker_templates_dir = "x"
    firecracker_use_jailer = false
    firecracker_jailer_chroot_base = "x"
    firecracker_jailer_uid = 30
    firecracker_jailer_gid = 30
    firecracker_tap_base_cidr = "x"
    firecracker_tap_pool_size = 30
    firecracker_skopeo_bin = "x"
    firecracker_umoci_bin = "x"
    firecracker_mkfs_bin = "x"
    firecracker_ip_binary = "x"
    firecracker_template_gc_enabled = false
    firecracker_template_gc_interval = "x"
    firecracker_template_gc_ttl = "x"
    firecracker_snapshot_enabled = false
    firecracker_template_build_timeout = "x"
    firecracker_template_rotation_interval = "x"
    firecracker_template_max_age = "x"
    firecracker_template_memory_mb = 30
    firecracker_template_vcpu = 30
    firecracker_snapshot_verify_on_load = false
    firecracker_overlay_enabled = false
    firecracker_overlay_mkfs = "x"
    firecracker_snapshot_post_resume_timeout = "x"
    firecracker_vmm_pool_enabled = false
    firecracker_vmm_pool_depth_default = 30
    firecracker_vmm_pool_gc_interval = "x"
    firecracker_vmm_pool_gc_ttl = "x"
    firecracker_vmm_pool_refill_interval = "x"
    firecracker_rss_sampler_interval = "x"
    firecracker_rss_watermark_ratio = 30
    bundle_bucket = "x"
    aws_region = "x"
    seed_private_ip = "x"
    install_script_url = "x"
    download_mirror = ""
    caddy_binary_url = "x"
    cluster_init_script_url = "x"
    cluster_join_script_url = "x"
    cluster_sign_node_script_url = "x"
    sandboxd_url = "x"
    toolboxd_url = "x"
    checksums_url = "x"
    joiner_role_unique_id = "x"
    seed_wait_max_seconds = 30
    sign_node_role = false
    otel_metrics_enabled = false
    otel_metrics_endpoint = false
    otel_metrics_interval = false
    otel_traces_enabled = false
    otel_traces_endpoint = false
    otel_traces_sample_ratio = false
    otel_service_name = false
    image_pull_max_concurrent = 30
    image_pull_failure_backoff = "x"
    image_gc_whitelist = "x"
    image_build_gc_enabled = false
    image_build_gc_interval = "x"
    image_build_gc_ttl = "x"
    extra_user_data = "x"
    early_user_data = ""
    sandboxd_env           = { SB_ENTERPRISE_MODE = "true", SB_AUDIT_EXPORT_MODE = "file" }
    secret_kms_key_arn     = ""
    secret_kms_strict_boot = true
    key_custody            = "file"
    audit_export_backend   = ""
    audit_export_file_path = "/var/log/aerol-audit-export.jsonl"
    audit_export_s3_bucket = ""
    audit_export_s3_prefix  = "aerolvm-itest-x"
    audit_witness_s3_bucket = ""
    audit_witness_s3_prefix = "witness/"
    audit_receiver_url      = ""
    audit_receiver_port     = 9099
    audit_receiver_token    = ""
    audit_receiver_hmac_key = ""
    audit_receiver_endpoint = ""
    audit_receiver_host     = "aerol-audit-receiver"
    audit_receiver_host_ip  = "127.0.0.1"
    audit_receiver_cert_pem = "-----BEGIN CERTIFICATE-----\nFAKE\n-----END CERTIFICATE-----\n"
    audit_receiver_key_pem  = "-----BEGIN EC PRIVATE KEY-----\nFAKE\n-----END EC PRIVATE KEY-----\n"
    shard_aware_ingress = false
    caddy_storage_s3_enabled = false
    caddy_storage_s3_bucket = "x"
    caddy_storage_s3_region = "x"
    caddy_storage_s3_endpoint = "x"
    caddy_storage_s3_prefix = "x"
    caddy_storage_s3_access_key = "x"
    caddy_storage_s3_secret_key = "x"
    caddy_storage_s3_encryption_key = "x"
    aocr_enabled = false
    aocr_mirror_host = "x"
    aocr_mirror_push_host = "x"
    aocr_mirror_upstreams = "x"
    aocr_upstream_wrap_key = "x"
    aocr_auto_import_enabled = false
    aocr_hooks_url = "x"
    aocr_cluster_id = "x"
    aocr_cluster_pat = "x"
    ssh_host_key_pem = "x"
    aocr_retention_suffix = "x"
    aocr_request_timeout = "x"
    aocr_reconcile_interval = "x"
    aocr_max_in_flight = 30
    aocr_snapshot_push_enabled = false
    aocr_snapshot_push_reconcile_interval = "x"
    aocr_snapshot_push_max_in_flight = 30
    aocr_snapshot_push_tag_suffix = "x"
    fleet_enabled = false
    fleet_endpoint = "x"
    fleet_token = "x"
    fleet_contract_refresh = "x"
    wasm_cfg = { enabled = "x", cache_dir = "x", modules_dir = "x", pool_depth_default = "x", pool_enabled = "x", pull_timeout = "x", push_host = "x", registry_allowlist = "x", registry_pat_path = "x", registry_username = "x", standard_modules = "x" }
    docker_pool_cfg = { enabled = "x", depth = "x", images = "x", max_images = "x", idle_ttl = "x", refill_interval = "x" }
    docker_netns_pool_cfg = { enabled = "x", depth = "x", pause_image = "x", refill_interval = "x" }
    container_engine = "x"
    containerd_cfg = { socket = "x", namespace = "x", cni_plugin_dir = "x", native_netns_pool_enabled = "x", buildkit_rootless = "false", privilege_mode = "single" }
    containerd_pool_cfg = { enabled = "false", depth = "x", images = "x", max_images = "x", idle_ttl = "x", refill_interval = "x" }
    one_line_join = false
    blank = false
    join_token = ""
    join_role = "server"
    join_token_worker = ""
    join_token_ingress = ""
    join_token_server = ""
    platform_volumes_cfg = { enabled = "x", backend = "x", max_per_tenant = "x", nfs_export = "x", nfs_options = "x", nfs_server = "x", reclaim_concurrency = "x", reclaim_interval = "x", reclaim_mount_root = "x", s3_access_key_id = "x", s3_bucket = "x", s3_endpoint = "x", s3_prefix = "x", s3_region = "x", s3_secret_access_key = "x" }
  }
}
output "seed"   { value = templatefile("__TEMPLATE__", merge(local.base, { is_seed = true })) }
output "joiner" { value = templatefile("__TEMPLATE__", merge(local.base, { is_seed = false })) }

# default_ingress_proxy_routing is three-valued (Terraform/variables.tf): the
# base above is null (no flag, install.sh's default); these set it.
# download_mirror set (Terraform/variables.tf): the bootstrap's downloads fall
# back to the mirror. The base above is "" (null), which must render nothing
# new.
output "joiner_download_mirror" {
  value = templatefile("__TEMPLATE__", merge(local.base, { is_seed = false, download_mirror = "https://mirror.example.com/base" }))
}
output "joiner_routing_on" {
  value = templatefile("__TEMPLATE__", merge(local.base, { is_seed = false, ingress_proxy_routing = true }))
}
output "joiner_routing_off" {
  value = templatefile("__TEMPLATE__", merge(local.base, { is_seed = false, ingress_proxy_routing = false }))
}

# install.sh --pat-scope host and --l4-proxy-protocol (identity-and-access
# T10/T12): the Caddy halves are written by install.sh, so the template only
# has to pass the flags, and only when asked.
output "joiner_identity_flags" {
  value = templatefile("__TEMPLATE__", merge(local.base, {
    is_seed           = false
    pat_scope         = "host"
    l4_proxy_protocol = true
  }))
}

# The public CAs: no internal CA configured. The TLS values arrive null, as a
# key present with no value in cluster.yml (or the itest overlay) decodes,
# and the template must render without the internal-CA flags, not fail.
output "seed_public_ca" {
  value = templatefile("__TEMPLATE__", merge(local.base, {
    is_seed          = true
    acme_ca          = null
    acme_ca_root_pem = null
    tls_issuer       = null
  }))
}

# Same joiner, but with the KMS secret provider turned on, so the conditional
# block and its interaction with the sandboxd_env override layer are both
# covered.
# Audit export shipping to S3. Separate output because the backend is
# single-valued: a node ships to file OR s3, never both, so each has to be
# rendered on its own. The S3 audit witness rides on the same branch, as it
# would on an enterprise node (records to the export, heads to the witness),
# so its block is linted by the same `bash -n` pass.
output "joiner_audit_s3" {
  value = templatefile("__TEMPLATE__", merge(local.base, {
    is_seed                 = false
    audit_export_backend    = "s3"
    audit_export_s3_bucket  = "aerolvm-itest-x-audit-abc123"
    audit_witness_s3_bucket = "aerolvm-itest-x-witness-abc123"
  }))
}

# The same node flipped to the on-node file sink, which is what a
# non-enterprise scenario uses (pkg/auditexport rejects file under enterprise).
output "joiner_audit_file" {
  value = templatefile("__TEMPLATE__", merge(local.base, {
    is_seed              = false
    audit_export_backend = "file"
  }))
}

# Seed with the audit receiver fixture enabled: exercises the systemd unit
# block AND the webhook export env the same render must emit.
output "seed_receiver" {
  value = templatefile("__TEMPLATE__", merge(local.base, {
    is_seed                 = true
    audit_receiver_url      = "https://example.invalid/audit-receiver_linux_amd64"
    audit_receiver_token    = "recv-token-xyz"
    audit_receiver_hmac_key = "recv-hmac-abc"
    audit_receiver_endpoint = "https://aerol-audit-receiver:9099"
  }))
}

# A joiner must get the export env pointed at the SEED, and must NOT install
# the receiver unit — two receivers would split the evidence.
output "joiner_receiver" {
  value = templatefile("__TEMPLATE__", merge(local.base, {
    is_seed                 = false
    audit_receiver_url      = "https://example.invalid/audit-receiver_linux_amd64"
    audit_receiver_token    = "recv-token-xyz"
    audit_receiver_hmac_key = "recv-hmac-abc"
    audit_receiver_endpoint = "https://aerol-audit-receiver:9099"
    audit_receiver_host_ip  = "10.42.1.5"
    # A joiner never serves the receiver, so it must not hold the private key.
    audit_receiver_key_pem = ""
  }))
}

# Wrapped server-key custody (plans/customer-key-custody.md §3): install.sh
# gets the key-store env and --key-custody, and the seed's cluster-init.sh
# gets --key-custody too.
output "seed_wrapped" {
  value = templatefile("__TEMPLATE__", merge(local.base, {
    is_seed            = true
    key_custody        = "wrapped"
    secret_kms_key_arn = "arn:aws:kms:us-east-1:111122223333:key/abcd-1234"
  }))
}

output "joiner_kms" {
  value = templatefile("__TEMPLATE__", merge(local.base, {
    is_seed            = false
    secret_kms_key_arn = "arn:aws:kms:us-east-1:111122223333:key/abcd-1234"
    sandboxd_env = {
      SB_ENTERPRISE_MODE = "true"
      # Proves the override layering: this must WIN over the KMS block's value
      # because extra_sandboxd_env is rendered last and systemd's
      # EnvironmentFile takes the last assignment.
      SB_SECRET_PROVIDER_STRICT_BOOT = "false"
    }
  }))
}

# Behind the load balancer (Terraform api_load_balancer = "nlb"): an ingress
# node gets the health listener, every node the raw-TCP host. A worker gets
# the host only.
output "joiner_api_lb" {
  value = templatefile("__TEMPLATE__", merge(local.base, {
    is_seed        = false
    lb_health_port = 21280
    l4_public_host = "tcp.x.example.com"
  }))
}

output "joiner_api_lb_worker" {
  value = templatefile("__TEMPLATE__", merge(local.base, {
    is_seed        = false
    l4_public_host = "tcp.x.example.com"
  }))
}

# containerd warm pool turned on from cluster.yml (containerd_pool_cfg), plus a
# per-node sandboxd_env that changes its depth. Every other output has the pool
# off, which must render nothing (TestBootstrapContainerdPoolOffRendersNothing);
# this one checks the lines when on, and that a node's sandboxd_env still
# renders after them and so wins.
output "joiner_containerd_pool" {
  value = templatefile("__TEMPLATE__", merge(local.base, {
    is_seed = false
    containerd_pool_cfg = {
      enabled         = "true"
      depth           = "4"
      images          = "alpine:3.20,python:3.12-slim"
      max_images      = "8"
      idle_ttl        = "15m"
      refill_interval = "5s"
    }
    sandboxd_env = { SB_CONTAINERD_POOL_DEPTH = "8" }
  }))
}

# One-line join (Terraform/join.tf): the seed runs install.sh ... init with a
# token per role, a joiner install.sh ... join against the seed's join port.
output "seed_join" {
  value = templatefile("__TEMPLATE__", merge(local.base, {
    is_seed            = true
    one_line_join      = true
    join_token_worker  = "aaaaaa.00000000000000000000000000000000"
    join_token_ingress = "bbbbbb.00000000000000000000000000000000"
    join_token_server  = "cccccc.00000000000000000000000000000000"
    sandboxd_env       = { SB_CLUSTER_NODE_CERT_TTL = "10m" }
  }))
}

output "joiner_blank" {
  value = templatefile("__TEMPLATE__", merge(local.base, { is_seed = false, blank = true }))
}

output "joiner_join" {
  value = templatefile("__TEMPLATE__", merge(local.base, {
    is_seed       = false
    one_line_join = true
    join_token    = "aaaaaa.00000000000000000000000000000000"
  }))
}

# A one-line worker or ingress joiner: Terraform passes no PAT (nodes.tf),
# so its user data never holds the operator's admin token.
output "joiner_join_worker" {
  value = templatefile("__TEMPLATE__", merge(local.base, {
    is_seed       = false
    role          = "worker"
    one_line_join = true
    pat_token     = ""
    join_token    = "aaaaaa.00000000000000000000000000000000"
  }))
}

# containerd.buildkit_rootless in cluster.yml (plans/security-gaps-m1-m4.md
# PR 10b): install.sh --buildkit-rootless, on the one-line join path only.
output "joiner_join_buildkit_rootless" {
  value = templatefile("__TEMPLATE__", merge(local.base, {
    is_seed        = false
    one_line_join  = true
    join_token     = "aaaaaa.00000000000000000000000000000000"
    containerd_cfg = { socket = "x", namespace = "x", cni_plugin_dir = "x", native_netns_pool_enabled = "x", buildkit_rootless = "true", privilege_mode = "single" }
  }))
}

# privilege_mode: split in cluster.yml (plans/security-gaps-m1-m4.md M1 PR
# 10): install.sh --with-containerd-engine --privilege-mode split, on the
# one-line join path only.
output "joiner_join_privilege_split" {
  value = templatefile("__TEMPLATE__", merge(local.base, {
    is_seed        = false
    one_line_join  = true
    join_token     = "aaaaaa.00000000000000000000000000000000"
    containerd_cfg = { socket = "x", namespace = "x", cni_plugin_dir = "x", native_netns_pool_enabled = "x", buildkit_rootless = "false", privilege_mode = "split" }
  }))
}

# Split with each runtime (TestBootstrapSplitRunsEveryRuntime). Firecracker
# takes nodes.tf's split values (Terraform/privilege_mode.tf): the kernel in
# root's folder and no jailer ids, so install.sh's sandboxd-jailer user runs
# the VMs. V8 isolates, WASM and the containerd warm pool take nothing new.
output "joiner_join_privilege_split_firecracker" {
  value = templatefile("__TEMPLATE__", merge(local.base, {
    is_seed                 = false
    role                    = "worker"
    one_line_join           = true
    join_token              = "aaaaaa.00000000000000000000000000000000"
    containerd_cfg          = { socket = "x", namespace = "x", cni_plugin_dir = "x", native_netns_pool_enabled = "true", buildkit_rootless = "false", privilege_mode = "split" }
    with_firecracker        = true
    firecracker_kernel_path = "/usr/local/lib/aerolvm-firecracker/vmlinux"
    firecracker_use_jailer  = true
    firecracker_jailer_uid  = null
    firecracker_jailer_gid  = null
  }))
}

output "joiner_join_privilege_split_isolate" {
  value = templatefile("__TEMPLATE__", merge(local.base, {
    is_seed        = false
    one_line_join  = true
    join_token     = "aaaaaa.00000000000000000000000000000000"
    containerd_cfg = { socket = "x", namespace = "x", cni_plugin_dir = "x", native_netns_pool_enabled = "true", buildkit_rootless = "false", privilege_mode = "split" }
    with_isolate   = true
  }))
}

output "joiner_join_privilege_split_wasm" {
  value = templatefile("__TEMPLATE__", merge(local.base, {
    is_seed        = false
    one_line_join  = true
    join_token     = "aaaaaa.00000000000000000000000000000000"
    containerd_cfg = { socket = "x", namespace = "x", cni_plugin_dir = "x", native_netns_pool_enabled = "true", buildkit_rootless = "false", privilege_mode = "split" }
    wasm_cfg       = { enabled = "true", cache_dir = "/var/lib/sandboxd/wasm/cache", modules_dir = "/var/lib/sandboxd/wasm/modules", pool_depth_default = "2", pool_enabled = "true", pull_timeout = "60s", push_host = "", registry_allowlist = "", registry_pat_path = "", registry_username = "", standard_modules = "" }
  }))
}

output "joiner_join_privilege_split_pool" {
  value = templatefile("__TEMPLATE__", merge(local.base, {
    is_seed             = false
    one_line_join       = true
    join_token          = "aaaaaa.00000000000000000000000000000000"
    containerd_cfg      = { socket = "x", namespace = "x", cni_plugin_dir = "x", native_netns_pool_enabled = "true", buildkit_rootless = "false", privilege_mode = "split" }
    containerd_pool_cfg = { enabled = "true", depth = "2", images = "", max_images = "8", idle_ttl = "15m", refill_interval = "5s" }
  }))
}

# A split node with everything on that writes files: the AOCR keys, the shared
# SSH host key, Firecracker at its real folders, WASM, the warm pool, V8
# isolates. TestBootstrapSplitRootStaysOutOfAgentFolders reads every command
# in it for a root action inside a folder sandboxd's user owns.
locals {
  everything = {
    is_seed                        = false
    role                           = "worker"
    one_line_join                  = true
    join_token                     = "aaaaaa.00000000000000000000000000000000"
    containerd_cfg                 = { socket = "/run/containerd/containerd.sock", namespace = "aerolvm", cni_plugin_dir = "/opt/cni/bin", native_netns_pool_enabled = "true", buildkit_rootless = "false", privilege_mode = "split" }
    container_engine               = "containerd"
    with_firecracker               = true
    with_isolate                   = true
    with_gvisor                    = true
    firecracker_auto_install       = true
    firecracker_binary_url         = ""
    firecracker_jailer_url         = ""
    firecracker_kernel_url         = ""
    firecracker_kernel_config_url  = ""
    firecracker_binary_path        = "/usr/local/bin/firecracker"
    firecracker_jailer_path        = "/usr/local/bin/jailer"
    firecracker_kernel_path        = "/usr/local/lib/aerolvm-firecracker/vmlinux"
    firecracker_run_dir            = "/run/sandboxd/firecracker"
    firecracker_templates_dir      = "/var/lib/sandboxd/firecracker/templates"
    firecracker_use_jailer         = true
    firecracker_jailer_chroot_base = "/srv/jailer"
    firecracker_jailer_uid         = null
    firecracker_jailer_gid         = null
    aocr_enabled                   = true
    aocr_upstream_wrap_key         = "d3JhcA=="
    aocr_cluster_pat               = "pat"
    ssh_host_key_pem               = "-----BEGIN OPENSSH PRIVATE KEY-----\nFAKE\n-----END OPENSSH PRIVATE KEY-----"
    wasm_cfg                       = { enabled = "true", cache_dir = "/var/lib/sandboxd/wasm/cache", modules_dir = "/var/lib/sandboxd/wasm/modules", pool_depth_default = "2", pool_enabled = "true", pull_timeout = "60s", push_host = "", registry_allowlist = "", registry_pat_path = "", registry_username = "", standard_modules = "" }
    containerd_pool_cfg            = { enabled = "true", depth = "2", images = "", max_images = "8", idle_ttl = "15m", refill_interval = "5s" }
  }
}

output "joiner_join_privilege_split_everything" {
  value = templatefile("__TEMPLATE__", merge(local.base, local.everything))
}

# The same node in single: its bootstrap writes in sandboxd's folders as root,
# as it always has (sandboxd is root there too). The test reads it to prove it
# finds such writes.
output "joiner_join_everything_single" {
  value = templatefile("__TEMPLATE__", merge(local.base, local.everything, {
    containerd_cfg         = { socket = "/run/containerd/containerd.sock", namespace = "aerolvm", cni_plugin_dir = "/opt/cni/bin", native_netns_pool_enabled = "true", buildkit_rootless = "false", privilege_mode = "single" }
    firecracker_jailer_uid = 1000
    firecracker_jailer_gid = 1000
  }))
}

# Single with Firecracker on and operator URLs ("x" in local.base) with
# auto_install_artifacts false: section 2d downloads the operator's files and
# checks each against its SHA-256, install.sh gets no --with-firecracker, and
# the jailer runs as uid 1000.
output "joiner_join_firecracker" {
  value = templatefile("__TEMPLATE__", merge(local.base, {
    is_seed                = false
    role                   = "worker"
    one_line_join          = true
    join_token             = "aaaaaa.00000000000000000000000000000000"
    with_firecracker       = true
    firecracker_use_jailer = true
    firecracker_jailer_uid = 1000
    firecracker_jailer_gid = 1000
  }))
}

# Single with Firecracker on and no URL, as nodes.tf passes the defaults
# (plans/firecracker-v1.18-kvm.md D11): the bootstrap hands Firecracker's
# files to install.sh, with this node's paths, on each install.sh call: the
# old path's plain call (seed_firecracker, joiner_firecracker), init
# (seed_join_firecracker) and join (joiner_join_firecracker_auto).
# TestBootstrapFirecrackerHandsOffToInstallSh reads them.
locals {
  firecracker_auto = {
    with_firecracker                 = true
    firecracker_auto_install         = true
    firecracker_binary_url           = ""
    firecracker_binary_sha256        = ""
    firecracker_jailer_url           = ""
    firecracker_jailer_sha256        = ""
    firecracker_kernel_url           = ""
    firecracker_kernel_sha256        = ""
    firecracker_kernel_config_url    = ""
    firecracker_kernel_config_sha256 = ""
    firecracker_binary_path          = "/usr/local/bin/firecracker"
    firecracker_jailer_path          = "/usr/local/bin/jailer"
    firecracker_kernel_path          = "/var/lib/sandboxd/firecracker/vmlinux"
    firecracker_run_dir              = "/run/sandboxd/firecracker"
    firecracker_templates_dir        = "/var/lib/sandboxd/firecracker/templates"
    firecracker_use_jailer           = true
    firecracker_jailer_chroot_base   = "/srv/jailer"
    firecracker_jailer_uid           = 1000
    firecracker_jailer_gid           = 1000
  }
}

output "seed_firecracker" {
  value = templatefile("__TEMPLATE__", merge(local.base, local.firecracker_auto, { is_seed = true }))
}

output "joiner_firecracker" {
  value = templatefile("__TEMPLATE__", merge(local.base, local.firecracker_auto, { is_seed = false, role = "worker" }))
}

output "seed_join_firecracker" {
  value = templatefile("__TEMPLATE__", merge(local.base, local.firecracker_auto, {
    is_seed            = true
    one_line_join      = true
    join_token_worker  = "aaaaaa.00000000000000000000000000000000"
    join_token_ingress = "bbbbbb.00000000000000000000000000000000"
    join_token_server  = "cccccc.00000000000000000000000000000000"
  }))
}

# A node without Firecracker with the firecracker values nodes.tf passes
# every node by default: auto_install_artifacts true and no URL. Only
# with_firecracker keeps the hand-off out of its bootstrap, so these pin it
# (the other renders have auto_install_artifacts false).
output "seed_firecracker_off" {
  value = templatefile("__TEMPLATE__", merge(local.base, local.firecracker_auto, { is_seed = true, with_firecracker = false }))
}

output "joiner_join_firecracker_off" {
  value = templatefile("__TEMPLATE__", merge(local.base, local.firecracker_auto, {
    is_seed          = false
    with_firecracker = false
    one_line_join    = true
    join_token       = "aaaaaa.00000000000000000000000000000000"
  }))
}

output "joiner_join_firecracker_auto" {
  value = templatefile("__TEMPLATE__", merge(local.base, local.firecracker_auto, {
    is_seed       = false
    role          = "worker"
    one_line_join = true
    join_token    = "aaaaaa.00000000000000000000000000000000"
  }))
}

# The old join path never passes it, whatever cluster.yml says: Terraform's
# plan refuses split there (validate_cluster_ops).
output "joiner_privilege_split_oldpath" {
  value = templatefile("__TEMPLATE__", merge(local.base, {
    is_seed        = false
    containerd_cfg = { socket = "x", namespace = "x", cni_plugin_dir = "x", native_netns_pool_enabled = "x", buildkit_rootless = "false", privilege_mode = "split" }
  }))
}

# The one-line join path with download_mirror set: its CNI plugins and
# BuildKit are install.sh's pins (TestBootstrapDownloadMirrorPinsMatchInstallSh).
# The old path keeps v0.6.13's versions byte for byte
# (TestBootstrapOldJoinPathRendersLikeV0613).
output "joiner_join_download_mirror" {
  value = templatefile("__TEMPLATE__", merge(local.base, {
    is_seed         = false
    one_line_join   = true
    join_token      = "aaaaaa.00000000000000000000000000000000"
    download_mirror = "https://mirror.example.com/base"
  }))
}
