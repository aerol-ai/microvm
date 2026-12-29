###############################################################################
# Seed first, joiners second.
#
# Seed and joiners are separate resources so the joiners can depend_on the
# seed (the joiner user_data references seed_private_ip and waits on S3
# objects the seed creates). Splitting also makes the dependency graph
# obvious in `terraform plan`.
###############################################################################

locals {
  seed_node    = local.nodes_resolved[local.seed_name]
  joiner_nodes = { for n, v in local.nodes_resolved : n => v if n != local.seed_name }

  # Whether a node runs on spot: spot = true, unless force_on_demand pulls a
  # Firecracker node off it. Both resources read it for their market options
  # and their shutdown behavior, so the two cannot disagree.
  node_on_spot = { for n, v in local.nodes_resolved : n => v.spot && !(var.force_on_demand && v.with_firecracker) }

  # A spot node takes no instance_initiated_shutdown_behavior: EC2 refuses
  # to set it on a spot instance ("Modifying 'instanceInitiatedShutdownBehavior'
  # is not supported for spot instances", #2643). Its request is one-time,
  # and only a persistent request's instance can stop, so the cost guard's
  # OS shutdown still ends it. An on-demand node takes the variable (null
  # unless set: no change to an existing node).
  node_shutdown_behavior = { for n, spot in local.node_on_spot : n => spot ? null : var.instance_initiated_shutdown_behavior }
}

resource "aws_instance" "seed" {
  ami                         = local.seed_node.ami_id
  instance_type               = local.seed_node.instance_type
  subnet_id                   = aws_subnet.public.id
  vpc_security_group_ids      = local.node_join_role[local.seed_name] == "server" ? [aws_security_group.node.id, aws_security_group.join.id] : [aws_security_group.node.id]
  key_name                    = local.effective_key_name
  iam_instance_profile        = aws_iam_instance_profile.seed.name
  associate_public_ip_address = true
  # null unless set, and null on spot (node_shutdown_behavior).
  instance_initiated_shutdown_behavior = local.node_shutdown_behavior[local.seed_name]

  root_block_device {
    volume_size           = local.seed_node.volume_size_gb
    volume_type           = local.seed_node.volume_type
    iops                  = contains(["gp3", "io1", "io2"], local.seed_node.volume_type) ? local.seed_node.volume_iops : null
    throughput            = local.seed_node.volume_type == "gp3" ? local.seed_node.volume_throughput : null
    delete_on_termination = true
    encrypted             = true
  }

  # Hop limit 1: IMDSv2 answers the node itself (sandboxd, KMS, S3) and not
  # a sandbox one NAT hop away, which could otherwise read the node's
  # instance-role credentials. sandboxd also drops the metadata endpoints on
  # every sandbox network (egresspolicy.MetadataPrefixes).
  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  # Spot is opt-in per node. The dynamic block emits ZERO blocks when spot is
  # false, so an on-demand (prod) node renders byte-identical to before this
  # field existed — `terraform plan` shows no diff. one-time + terminate means
  # a reclaimed integration node is gone, not stopped (ephemeral test intent).
  dynamic "instance_market_options" {
    # force_on_demand flips ONLY firecracker (bare-metal) nodes off spot —
    # *.metal spot capacity is thin and a reclaim mid-run is disruptive, so the
    # operator can opt the expensive node into on-demand without losing spot on
    # the cheap t3 workers. Defaults false, so prod stays byte-identical.
    for_each = local.node_on_spot[local.seed_name] ? [1] : []
    content {
      market_type = "spot"
      spot_options {
        spot_instance_type             = "one-time"
        instance_interruption_behavior = "terminate"
      }
    }
  }

  user_data_replace_on_change = true

  # gzip+base64 the rendered bootstrap. Firecracker nodes render a much larger
  # script (the full SB_FIRECRACKER_* env block) that blows past EC2's 16 KiB
  # user_data ceiling as plain text. cloud-init transparently decompresses
  # gzipped user-data, so we hand it the compressed form and the 16 KiB limit
  # then applies to the (far smaller) compressed payload.
  user_data_base64 = base64gzip(templatefile("${path.module}/templates/bootstrap.sh.tftpl", {
    node_name                                = "${var.cluster_name}-${local.seed_node.name}"
    blank                                    = false
    role                                     = local.seed_node.role
    is_seed                                  = true
    domain                                   = local.domain_name
    identity_issuer_enabled                  = var.identity_issuer_enabled && local.has_domain
    enable_custom_domains                    = local.enable_custom_domains
    custom_domain_txt_prefix                 = local.custom_domain_txt_prefix
    custom_domain_txt_value_prefix           = local.custom_domain_txt_value_prefix
    pat_token                                = local.pat_token
    cloudflare_api_token                     = local.cloudflare_api_token
    acme_email                               = local.acme_email
    acme_ca                                  = local.acme_ca
    acme_ca_root_pem                         = local.acme_ca_root_pem
    tls_issuer                               = local.tls_issuer
    with_firecracker                         = local.seed_node.with_firecracker
    with_gvisor                              = local.seed_node.with_gvisor
    with_isolate                             = local.seed_node.with_isolate
    ingress_proxy_routing                    = local.seed_node.ingress_proxy_routing
    with_nvidia_gpu                          = local.seed_node.with_nvidia_gpu
    with_amd_gpu                             = local.seed_node.with_amd_gpu
    idle_timeout_min                         = local.seed_node.idle_timeout_min
    pat_scope                                = var.pat_scope
    l4_proxy_protocol                        = var.l4_proxy_protocol
    lb_health_port                           = local.api_lb_enabled && contains(local.ingress_node_names, local.seed_name) ? var.api_lb_health_check_port : 0
    l4_public_host                           = local.l4_direct_host
    firecracker_binary_url                   = var.firecracker.binary_url
    firecracker_binary_sha256                = var.firecracker.binary_sha256
    firecracker_jailer_url                   = var.firecracker.jailer_url
    firecracker_jailer_sha256                = var.firecracker.jailer_sha256
    firecracker_kernel_url                   = var.firecracker.kernel_url
    firecracker_kernel_sha256                = var.firecracker.kernel_sha256
    firecracker_kernel_config_url            = var.firecracker.kernel_config_url
    firecracker_kernel_config_sha256         = var.firecracker.kernel_config_sha256
    firecracker_auto_install                 = var.firecracker.auto_install_artifacts
    firecracker_binary_path                  = var.firecracker.binary_path
    firecracker_jailer_path                  = var.firecracker.jailer_path
    firecracker_kernel_path                  = local.firecracker_kernel_path
    firecracker_run_dir                      = var.firecracker.run_dir
    firecracker_templates_dir                = var.firecracker.templates_dir
    firecracker_use_jailer                   = var.firecracker.use_jailer
    firecracker_jailer_chroot_base           = var.firecracker.jailer_chroot_base
    firecracker_jailer_uid                   = local.firecracker_jailer_uid
    firecracker_jailer_gid                   = local.firecracker_jailer_gid
    firecracker_tap_base_cidr                = var.firecracker.tap_base_cidr
    firecracker_tap_pool_size                = var.firecracker.tap_pool_size
    firecracker_skopeo_bin                   = var.firecracker.skopeo_bin
    firecracker_umoci_bin                    = var.firecracker.umoci_bin
    firecracker_mkfs_bin                     = local.firecracker_mkfs_bin
    firecracker_ip_binary                    = var.firecracker.ip_binary
    firecracker_template_gc_enabled          = var.firecracker.template_gc_enabled
    firecracker_template_gc_interval         = var.firecracker.template_gc_interval
    firecracker_template_gc_ttl              = var.firecracker.template_gc_ttl
    firecracker_snapshot_enabled             = var.firecracker.snapshot_enabled
    firecracker_template_build_timeout       = var.firecracker.template_build_timeout
    firecracker_template_rotation_interval   = var.firecracker.template_rotation_interval
    firecracker_template_max_age             = var.firecracker.template_max_age
    firecracker_template_memory_mb           = var.firecracker.template_memory_mb
    firecracker_template_vcpu                = var.firecracker.template_vcpu
    firecracker_snapshot_verify_on_load      = var.firecracker.snapshot_verify_on_load
    firecracker_overlay_enabled              = var.firecracker.overlay_enabled
    firecracker_overlay_mkfs                 = var.firecracker.overlay_mkfs
    firecracker_snapshot_post_resume_timeout = var.firecracker.snapshot_post_resume_timeout
    firecracker_vmm_pool_enabled             = var.firecracker.vmm_pool_enabled
    firecracker_vmm_pool_depth_default       = var.firecracker.vmm_pool_depth_default
    firecracker_vmm_pool_gc_interval         = var.firecracker.vmm_pool_gc_interval
    firecracker_vmm_pool_gc_ttl              = var.firecracker.vmm_pool_gc_ttl
    firecracker_vmm_pool_refill_interval     = var.firecracker.vmm_pool_refill_interval
    firecracker_rss_sampler_interval         = var.firecracker.rss_sampler_interval
    firecracker_rss_watermark_ratio          = var.firecracker.rss_watermark_ratio
    bundle_bucket                            = aws_s3_bucket.bundle.bucket
    aws_region                               = var.aws_region
    seed_private_ip                          = ""
    audit_receiver_endpoint                  = local.audit_receiver_endpoint_url
    audit_receiver_host                      = local.audit_receiver_host
    audit_receiver_host_ip                   = "127.0.0.1"
    audit_receiver_cert_pem                  = local.audit_receiver_cert_pem
    audit_receiver_key_pem                   = local.audit_receiver_key_pem
    install_script_url                       = var.install_script_url
    download_mirror                          = local.download_mirror
    caddy_binary_url                         = var.caddy_binary_url
    cluster_init_script_url                  = var.cluster_init_script_url
    cluster_join_script_url                  = var.cluster_join_script_url
    cluster_sign_node_script_url             = var.cluster_sign_node_script_url
    sandboxd_url                             = var.sandboxd_url
    toolboxd_url                             = var.toolboxd_url
    checksums_url                            = var.checksums_url
    joiner_role_unique_id                    = aws_iam_role.joiner.unique_id
    secret_kms_key_arn                       = var.secret_kms_enabled ? aws_kms_key.secrets[0].arn : ""
    secret_kms_strict_boot                   = var.secret_kms_strict_boot
    key_custody                              = var.key_custody
    audit_export_backend                     = var.audit_export_backend
    audit_export_file_path                   = var.audit_export_file_path
    audit_export_s3_bucket                   = var.audit_export_enabled ? aws_s3_bucket.audit[0].bucket : ""
    audit_export_s3_prefix                   = var.cluster_name
    audit_witness_s3_bucket                  = var.audit_witness_enabled ? aws_s3_bucket.witness[0].bucket : ""
    audit_witness_s3_prefix                  = var.audit_witness_prefix
    audit_receiver_url                       = var.audit_receiver_url
    audit_receiver_port                      = var.audit_receiver_port
    audit_receiver_token                     = local.audit_receiver_token_value
    audit_receiver_hmac_key                  = local.audit_receiver_hmac_value
    seed_wait_max_seconds                    = var.seed_wait_max_seconds
    sign_node_role                           = var.sign_node_role
    otel_metrics_enabled                     = local.cluster_ops.otel.metrics_enabled || local.cluster_ops.otel.metrics_endpoint != ""
    otel_metrics_endpoint                    = local.cluster_ops.otel.metrics_endpoint
    otel_metrics_interval                    = local.cluster_ops.otel.metrics_interval
    otel_traces_enabled                      = local.cluster_ops.otel.traces_enabled || local.cluster_ops.otel.traces_endpoint != ""
    otel_traces_endpoint                     = local.cluster_ops.otel.traces_endpoint
    otel_traces_sample_ratio                 = local.cluster_ops.otel.traces_sample_ratio
    otel_service_name                        = local.cluster_ops.otel.service_name
    image_pull_max_concurrent                = local.cluster_ops.image_pull.max_concurrent
    image_pull_failure_backoff               = local.cluster_ops.image_pull.failure_backoff
    image_gc_whitelist                       = join(",", local.cluster_ops.image_gc.whitelist)
    image_build_gc_enabled                   = local.cluster_ops.image_build_gc.enabled
    image_build_gc_interval                  = local.cluster_ops.image_build_gc.interval
    image_build_gc_ttl                       = local.cluster_ops.image_build_gc.ttl
    extra_user_data                          = local.seed_node.extra_user_data
    early_user_data                          = local.seed_node.early_user_data
    sandboxd_env                             = merge(var.extra_sandboxd_env, local.seed_node.sandboxd_env)
    shard_aware_ingress                      = var.shard_aware_ingress
    # Shared S3-backed Caddy cert storage — see local.caddy_storage_s3.
    caddy_storage_s3_enabled        = local.caddy_storage_s3.enabled
    caddy_storage_s3_bucket         = local.caddy_storage_s3.bucket
    caddy_storage_s3_region         = local.caddy_storage_s3.region
    caddy_storage_s3_endpoint       = local.caddy_storage_s3.endpoint
    caddy_storage_s3_prefix         = local.caddy_storage_s3.prefix
    caddy_storage_s3_access_key     = local.caddy_storage_s3.access_key
    caddy_storage_s3_secret_key     = local.caddy_storage_s3.secret_key
    caddy_storage_s3_encryption_key = local.caddy_storage_s3.encryption_key
    # AOCR mirror + auto-import (Phase 4 F17-F21) — see local.aocr.
    aocr_enabled                          = local.aocr.enabled
    aocr_mirror_host                      = local.aocr.mirror_host
    aocr_mirror_push_host                 = local.aocr.mirror_push_host
    aocr_mirror_upstreams                 = local.aocr.mirror_upstreams
    aocr_upstream_wrap_key                = local.aocr.upstream_wrap_key
    aocr_auto_import_enabled              = local.aocr.auto_import_enabled
    aocr_hooks_url                        = local.aocr.hooks_url
    aocr_cluster_id                       = local.aocr.cluster_id
    aocr_cluster_pat                      = local.aocr.cluster_pat
    ssh_host_key_pem                      = var.ssh_host_key_pem
    aocr_retention_suffix                 = local.aocr.retention_suffix
    aocr_request_timeout                  = local.aocr.request_timeout
    aocr_reconcile_interval               = local.aocr.reconcile_interval
    aocr_max_in_flight                    = local.aocr.max_in_flight
    aocr_snapshot_push_enabled            = local.aocr.snapshot_push_enabled
    aocr_snapshot_push_reconcile_interval = local.aocr.snapshot_push_reconcile_interval
    aocr_snapshot_push_max_in_flight      = local.aocr.snapshot_push_max_in_flight
    aocr_snapshot_push_tag_suffix         = local.aocr.snapshot_push_tag_suffix

    fleet_enabled          = local.fleet.enabled
    fleet_endpoint         = local.fleet.endpoint
    fleet_token            = local.fleet.token
    fleet_contract_refresh = local.fleet.contract_refresh
    wasm_cfg               = local.wasm_cfg
    docker_pool_cfg        = local.docker_pool_cfg
    docker_netns_pool_cfg  = local.docker_netns_pool_cfg
    container_engine       = local.container_engine
    containerd_cfg         = local.containerd_cfg
    containerd_pool_cfg    = local.containerd_pool_cfg
    platform_volumes_cfg   = local.platform_volumes_cfg
    # One-line join (join.tf): the seed registers a token per role.
    one_line_join      = var.one_line_join
    join_token         = ""
    join_role          = "server"
    join_token_worker  = local.join_tokens["worker"]
    join_token_ingress = local.join_tokens["ingress"]
    join_token_server  = local.join_tokens["server"]
  }))

  tags = merge(
    {
      Name    = "${var.cluster_name}-${local.seed_node.name}"
      Role    = local.seed_node.role
      Seed    = "true"
      Cluster = var.cluster_name
    },
    local.seed_node.tags,
  )

  lifecycle {
    ignore_changes = [ami] # don't recycle a running cluster member on AMI refresh

    # Mirror the daemon's topology gate (cluster.MaxReplicatedIngressRouteNodes)
    # at plan time: above 10 ingress-capable nodes each ingress node holds only
    # its share of the public route table, and sandboxd refuses to boot (or,
    # open-source, to mark ingress ready) unless the operator declares a
    # shard-aware router with shard_aware_ingress. Failing here is cheaper
    # than provisioning 100 nodes the daemon rejects. Mirrored in
    # Terraform/validate/ingress.go.
    # Wrapped custody needs a key store to wrap with; the only one this
    # module provisions is the AWS KMS key behind secret_kms_enabled.
    precondition {
      condition     = !local.seed_node.blank
      error_message = "The seed can't be blank: it starts the cluster."
    }

    # One-line joins need a domain install: the installer's --local mode
    # never joins a cluster.
    precondition {
      condition     = !var.one_line_join || local.has_domain
      error_message = "one_line_join needs a domain: install.sh --local (no domain) never joins a cluster. Set one_line_join = false for a cluster with no domain."
    }

    precondition {
      condition     = var.key_custody == "file" || var.secret_kms_enabled
      error_message = "key_custody = \"wrapped\" needs secret_kms_enabled = true: the server key is wrapped by that KMS key."
    }

    precondition {
      condition     = length(local.ingress_node_names) <= 10 || var.shard_aware_ingress
      error_message = "More than 10 ingress-capable nodes (ingress, a hybrid containing it, or mixed) need a shard-aware router in front of the tier (GET /v1/cluster/ingress-route/{id}); set shard_aware_ingress = true only once that router is in place. See setup/runbooks/cluster-ingress-topology.md."
    }
  }
}

resource "aws_instance" "joiner" {
  for_each = local.joiner_nodes

  ami                         = each.value.ami_id
  instance_type               = each.value.instance_type
  subnet_id                   = aws_subnet.public.id
  vpc_security_group_ids      = local.node_join_role[each.key] == "server" ? [aws_security_group.node.id, aws_security_group.join.id] : [aws_security_group.node.id]
  key_name                    = local.effective_key_name
  iam_instance_profile        = aws_iam_instance_profile.joiner.name
  associate_public_ip_address = true
  # See the seed resource: null unless set, and null on spot.
  instance_initiated_shutdown_behavior = local.node_shutdown_behavior[each.key]

  root_block_device {
    volume_size           = each.value.volume_size_gb
    volume_type           = each.value.volume_type
    iops                  = contains(["gp3", "io1", "io2"], each.value.volume_type) ? each.value.volume_iops : null
    throughput            = each.value.volume_type == "gp3" ? each.value.volume_throughput : null
    delete_on_termination = true
    encrypted             = true
  }

  # Hop limit 1: IMDSv2 answers the node itself (sandboxd, KMS, S3) and not
  # a sandbox one NAT hop away, which could otherwise read the node's
  # instance-role credentials. sandboxd also drops the metadata endpoints on
  # every sandbox network (egresspolicy.MetadataPrefixes).
  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  # See the seed resource for the rationale: zero blocks when spot=false keeps
  # on-demand (prod) joiners diff-free.
  dynamic "instance_market_options" {
    # See the seed block: force_on_demand pulls firecracker nodes off spot only.
    for_each = local.node_on_spot[each.key] ? [1] : []
    content {
      market_type = "spot"
      spot_options {
        spot_instance_type             = "one-time"
        instance_interruption_behavior = "terminate"
      }
    }
  }

  user_data_replace_on_change = true

  # gzip+base64: see the seed resource above. Firecracker joiners (worker-fc in
  # cluster-hetero) render the largest scripts and exceed the 16 KiB plain-text
  # user_data limit; cloud-init decompresses gzipped user-data transparently.
  user_data_base64 = base64gzip(templatefile("${path.module}/templates/bootstrap.sh.tftpl", {
    node_name                                = "${var.cluster_name}-${each.value.name}"
    blank                                    = each.value.blank
    role                                     = each.value.role
    is_seed                                  = false
    domain                                   = local.domain_name
    identity_issuer_enabled                  = var.identity_issuer_enabled && local.has_domain
    enable_custom_domains                    = local.enable_custom_domains
    custom_domain_txt_prefix                 = local.custom_domain_txt_prefix
    custom_domain_txt_value_prefix           = local.custom_domain_txt_value_prefix
    pat_token                                = local.node_pat_token[each.key]
    cloudflare_api_token                     = local.cloudflare_api_token
    acme_email                               = local.acme_email
    acme_ca                                  = local.acme_ca
    acme_ca_root_pem                         = local.acme_ca_root_pem
    tls_issuer                               = local.tls_issuer
    with_firecracker                         = each.value.with_firecracker
    with_gvisor                              = each.value.with_gvisor
    with_isolate                             = each.value.with_isolate
    ingress_proxy_routing                    = each.value.ingress_proxy_routing
    with_nvidia_gpu                          = each.value.with_nvidia_gpu
    with_amd_gpu                             = each.value.with_amd_gpu
    idle_timeout_min                         = each.value.idle_timeout_min
    pat_scope                                = var.pat_scope
    l4_proxy_protocol                        = var.l4_proxy_protocol
    lb_health_port                           = local.api_lb_enabled && contains(local.ingress_node_names, each.key) ? var.api_lb_health_check_port : 0
    l4_public_host                           = local.l4_direct_host
    firecracker_binary_url                   = var.firecracker.binary_url
    firecracker_binary_sha256                = var.firecracker.binary_sha256
    firecracker_jailer_url                   = var.firecracker.jailer_url
    firecracker_jailer_sha256                = var.firecracker.jailer_sha256
    firecracker_kernel_url                   = var.firecracker.kernel_url
    firecracker_kernel_sha256                = var.firecracker.kernel_sha256
    firecracker_kernel_config_url            = var.firecracker.kernel_config_url
    firecracker_kernel_config_sha256         = var.firecracker.kernel_config_sha256
    firecracker_auto_install                 = var.firecracker.auto_install_artifacts
    firecracker_binary_path                  = var.firecracker.binary_path
    firecracker_jailer_path                  = var.firecracker.jailer_path
    firecracker_kernel_path                  = local.firecracker_kernel_path
    firecracker_run_dir                      = var.firecracker.run_dir
    firecracker_templates_dir                = var.firecracker.templates_dir
    firecracker_use_jailer                   = var.firecracker.use_jailer
    firecracker_jailer_chroot_base           = var.firecracker.jailer_chroot_base
    firecracker_jailer_uid                   = local.firecracker_jailer_uid
    firecracker_jailer_gid                   = local.firecracker_jailer_gid
    firecracker_tap_base_cidr                = var.firecracker.tap_base_cidr
    firecracker_tap_pool_size                = var.firecracker.tap_pool_size
    firecracker_skopeo_bin                   = var.firecracker.skopeo_bin
    firecracker_umoci_bin                    = var.firecracker.umoci_bin
    firecracker_mkfs_bin                     = local.firecracker_mkfs_bin
    firecracker_ip_binary                    = var.firecracker.ip_binary
    firecracker_template_gc_enabled          = var.firecracker.template_gc_enabled
    firecracker_template_gc_interval         = var.firecracker.template_gc_interval
    firecracker_template_gc_ttl              = var.firecracker.template_gc_ttl
    firecracker_snapshot_enabled             = var.firecracker.snapshot_enabled
    firecracker_template_build_timeout       = var.firecracker.template_build_timeout
    firecracker_template_rotation_interval   = var.firecracker.template_rotation_interval
    firecracker_template_max_age             = var.firecracker.template_max_age
    firecracker_template_memory_mb           = var.firecracker.template_memory_mb
    firecracker_template_vcpu                = var.firecracker.template_vcpu
    firecracker_snapshot_verify_on_load      = var.firecracker.snapshot_verify_on_load
    firecracker_overlay_enabled              = var.firecracker.overlay_enabled
    firecracker_overlay_mkfs                 = var.firecracker.overlay_mkfs
    firecracker_snapshot_post_resume_timeout = var.firecracker.snapshot_post_resume_timeout
    firecracker_vmm_pool_enabled             = var.firecracker.vmm_pool_enabled
    firecracker_vmm_pool_depth_default       = var.firecracker.vmm_pool_depth_default
    firecracker_vmm_pool_gc_interval         = var.firecracker.vmm_pool_gc_interval
    firecracker_vmm_pool_gc_ttl              = var.firecracker.vmm_pool_gc_ttl
    firecracker_vmm_pool_refill_interval     = var.firecracker.vmm_pool_refill_interval
    firecracker_rss_sampler_interval         = var.firecracker.rss_sampler_interval
    firecracker_rss_watermark_ratio          = var.firecracker.rss_watermark_ratio
    bundle_bucket                            = aws_s3_bucket.bundle.bucket
    aws_region                               = var.aws_region
    seed_private_ip                          = aws_instance.seed.private_ip
    audit_receiver_endpoint                  = local.audit_receiver_endpoint_url
    audit_receiver_host                      = local.audit_receiver_host
    audit_receiver_host_ip                   = aws_instance.seed.private_ip
    audit_receiver_cert_pem                  = local.audit_receiver_cert_pem
    # Joiners never serve the receiver, so they must not hold its private key.
    audit_receiver_key_pem       = ""
    install_script_url           = var.install_script_url
    download_mirror              = local.download_mirror
    caddy_binary_url             = var.caddy_binary_url
    cluster_init_script_url      = var.cluster_init_script_url
    cluster_join_script_url      = var.cluster_join_script_url
    cluster_sign_node_script_url = var.cluster_sign_node_script_url
    sandboxd_url                 = var.sandboxd_url
    toolboxd_url                 = var.toolboxd_url
    checksums_url                = var.checksums_url
    joiner_role_unique_id        = aws_iam_role.joiner.unique_id
    secret_kms_key_arn           = var.secret_kms_enabled ? aws_kms_key.secrets[0].arn : ""
    secret_kms_strict_boot       = var.secret_kms_strict_boot
    key_custody                  = var.key_custody
    audit_export_backend         = var.audit_export_backend
    audit_export_file_path       = var.audit_export_file_path
    audit_export_s3_bucket       = var.audit_export_enabled ? aws_s3_bucket.audit[0].bucket : ""
    audit_export_s3_prefix       = var.cluster_name
    audit_witness_s3_bucket      = var.audit_witness_enabled ? aws_s3_bucket.witness[0].bucket : ""
    audit_witness_s3_prefix      = var.audit_witness_prefix
    audit_receiver_url           = var.audit_receiver_url
    audit_receiver_port          = var.audit_receiver_port
    audit_receiver_token         = local.audit_receiver_token_value
    audit_receiver_hmac_key      = local.audit_receiver_hmac_value
    seed_wait_max_seconds        = var.seed_wait_max_seconds
    sign_node_role               = var.sign_node_role
    otel_metrics_enabled         = local.cluster_ops.otel.metrics_enabled || local.cluster_ops.otel.metrics_endpoint != ""
    otel_metrics_endpoint        = local.cluster_ops.otel.metrics_endpoint
    otel_metrics_interval        = local.cluster_ops.otel.metrics_interval
    otel_traces_enabled          = local.cluster_ops.otel.traces_enabled || local.cluster_ops.otel.traces_endpoint != ""
    otel_traces_endpoint         = local.cluster_ops.otel.traces_endpoint
    otel_traces_sample_ratio     = local.cluster_ops.otel.traces_sample_ratio
    otel_service_name            = local.cluster_ops.otel.service_name
    image_pull_max_concurrent    = local.cluster_ops.image_pull.max_concurrent
    image_pull_failure_backoff   = local.cluster_ops.image_pull.failure_backoff
    image_gc_whitelist           = join(",", local.cluster_ops.image_gc.whitelist)
    image_build_gc_enabled       = local.cluster_ops.image_build_gc.enabled
    image_build_gc_interval      = local.cluster_ops.image_build_gc.interval
    image_build_gc_ttl           = local.cluster_ops.image_build_gc.ttl
    extra_user_data              = each.value.extra_user_data
    early_user_data              = each.value.early_user_data
    sandboxd_env                 = merge(var.extra_sandboxd_env, each.value.sandboxd_env)
    shard_aware_ingress          = var.shard_aware_ingress
    # Shared S3-backed Caddy cert storage — see local.caddy_storage_s3.
    caddy_storage_s3_enabled        = local.caddy_storage_s3.enabled
    caddy_storage_s3_bucket         = local.caddy_storage_s3.bucket
    caddy_storage_s3_region         = local.caddy_storage_s3.region
    caddy_storage_s3_endpoint       = local.caddy_storage_s3.endpoint
    caddy_storage_s3_prefix         = local.caddy_storage_s3.prefix
    caddy_storage_s3_access_key     = local.caddy_storage_s3.access_key
    caddy_storage_s3_secret_key     = local.caddy_storage_s3.secret_key
    caddy_storage_s3_encryption_key = local.caddy_storage_s3.encryption_key
    # AOCR mirror + auto-import (Phase 4 F17-F21) — see local.aocr.
    aocr_enabled                          = local.aocr.enabled
    aocr_mirror_host                      = local.aocr.mirror_host
    aocr_mirror_push_host                 = local.aocr.mirror_push_host
    aocr_mirror_upstreams                 = local.aocr.mirror_upstreams
    aocr_upstream_wrap_key                = local.aocr.upstream_wrap_key
    aocr_auto_import_enabled              = local.aocr.auto_import_enabled
    aocr_hooks_url                        = local.aocr.hooks_url
    aocr_cluster_id                       = local.aocr.cluster_id
    aocr_cluster_pat                      = local.aocr.cluster_pat
    ssh_host_key_pem                      = var.ssh_host_key_pem
    aocr_retention_suffix                 = local.aocr.retention_suffix
    aocr_request_timeout                  = local.aocr.request_timeout
    aocr_reconcile_interval               = local.aocr.reconcile_interval
    aocr_max_in_flight                    = local.aocr.max_in_flight
    aocr_snapshot_push_enabled            = local.aocr.snapshot_push_enabled
    aocr_snapshot_push_reconcile_interval = local.aocr.snapshot_push_reconcile_interval
    aocr_snapshot_push_max_in_flight      = local.aocr.snapshot_push_max_in_flight
    aocr_snapshot_push_tag_suffix         = local.aocr.snapshot_push_tag_suffix

    fleet_enabled          = local.fleet.enabled
    fleet_endpoint         = local.fleet.endpoint
    fleet_token            = local.fleet.token
    fleet_contract_refresh = local.fleet.contract_refresh
    wasm_cfg               = local.wasm_cfg
    docker_pool_cfg        = local.docker_pool_cfg
    docker_netns_pool_cfg  = local.docker_netns_pool_cfg
    container_engine       = local.container_engine
    containerd_cfg         = local.containerd_cfg
    containerd_pool_cfg    = local.containerd_pool_cfg
    platform_volumes_cfg   = local.platform_volumes_cfg
    # One-line join (join.tf): a joiner holds only its own role's token.
    one_line_join = var.one_line_join
    # A fresh token for this node (node_join_tokens) beats the module's
    # token for its role, which may have expired.
    join_token         = lookup(var.node_join_tokens, each.key, local.join_tokens[local.node_join_role[each.key]])
    join_role          = local.node_join_role[each.key]
    join_token_worker  = ""
    join_token_ingress = ""
    join_token_server  = ""
  }))

  depends_on = [aws_instance.seed]

  tags = merge(
    {
      Name    = "${var.cluster_name}-${each.value.name}"
      Role    = each.value.role
      Seed    = "false"
      Cluster = var.cluster_name
    },
    each.value.tags,
  )

  # Joiners bootstrap against the seed private IP. If the seed is replaced, the
  # joiners need a planned replacement too instead of a provider-discovered
  # user_data replacement during apply.
  lifecycle {
    ignore_changes       = [ami]
    replace_triggered_by = [aws_instance.seed]

    # The seed starts the cluster and never joins, and a name that is not
    # a node is a typo: either way the token would go nowhere.
    precondition {
      condition     = alltrue([for name in keys(var.node_join_tokens) : contains(keys(local.joiner_nodes), name)])
      error_message = "node_join_tokens names a node that does not join: each key must be the name of a non-seed node in nodes."
    }
  }
}

# Authoritative caller-identity -> node-id mapping for the CSR signing
# rendezvous (templates/bootstrap.sh.tftpl).
#
# This object is what makes the rendezvous safe. cluster-sign-node.sh stamps
# `DNS:node:<id>` straight from its --node-id flag and never inspects the CSR,
# so the seed must learn a joiner's identity from something the joiner cannot
# influence. A joiner's IAM grant only lets it write under csr/${aws:userid}/,
# and ${aws:userid} for EC2 instance-profile credentials is
# "<role-unique-id>:<instance-id>" — assigned by AWS, not chosen by the
# instance. The seed reads the CSR's prefix, looks up nodes/<that prefix>
# here, and signs the name TERRAFORM recorded.
#
# Joiners can read this (joiner_r grants GetObject on the whole bucket) but
# cannot write it: their PutObject is scoped to csr/${aws:userid}/*.
resource "aws_s3_object" "joiner_identity" {
  for_each = local.joiner_nodes

  bucket = aws_s3_bucket.bundle.bucket
  key    = "nodes/${aws_iam_role.joiner.unique_id}:${aws_instance.joiner[each.key].id}"
  # Must match the --node-id the joiner is told to use, which is the same
  # node_name the template renders into its cluster-join invocation.
  content                = "${var.cluster_name}-${each.value.name}"
  content_type           = "text/plain"
  server_side_encryption = "AES256"

  # The seed signs as soon as this object is there, so the role must be
  # there first, or the cert would name no role.
  depends_on = [aws_s3_object.joiner_role]
}

# The join role the seed stamps in each joiner's certificate
# (cluster-sign-node.sh --role, DNS:role:<role>), the same role the
# one-line join's token carries (local.node_join_role, as sandboxd join's
# joinRoleOf maps SB_NODE_ROLE). From an object only Terraform writes, as
# the node id is: a role taken from the CSR or the uploader would let a
# worker ask for a server certificate, which the Raft port takes (#2017).
# A separate object, not a second line in nodes/<ident>: a seed whose
# signer predates this reads that object whole as the node id.
# Only with sign_node_role and the old join, the one case whose signer reads
# it, so a cluster that leaves it off plans no change.
resource "aws_s3_object" "joiner_role" {
  for_each = var.sign_node_role && !var.one_line_join ? local.joiner_nodes : {}

  bucket                 = aws_s3_bucket.bundle.bucket
  key                    = "node-roles/${aws_iam_role.joiner.unique_id}:${aws_instance.joiner[each.key].id}"
  content                = local.node_join_role[each.key]
  content_type           = "text/plain"
  server_side_encryption = "AES256"
}

# Convenience: every node, keyed by name, for downstream resources (dns, outputs).
locals {
  all_instances = merge(
    { (local.seed_name) = aws_instance.seed },
    { for n, inst in aws_instance.joiner : n => inst },
  )
}
