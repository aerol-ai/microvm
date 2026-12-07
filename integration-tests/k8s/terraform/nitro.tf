# M2 (b), Firecracker on AWS Nitro (plans/security-gaps-m1-m4.md section 4.3): an
# opt-in managed node group whose machines launch with Nitro Enclaves on.
# Off by default (nitro_count = 0): then nothing here is made and the
# cluster is what it was. cluster.sh up --nitro <count> turns it on.
#
# Nitro Enclaves can only be set when a machine launches, so it is in the
# launch template. (Karpenter 1.15.1's EC2NodeClass has enclaveOptions
# too; the one-click EKS stack uses that.) The machines' user data is
# packaging/eks/nitro-node.sh, the script the stack also uses: br_netfilter,
# an Amazon Linux 2023 kernel with the Nitro Sandboxes driver, the memory
# pool on the kernel line, and one reboot before the kubelet starts.
#
# The label and taint keep every pod but a Nitro worker pool's off these
# machines. The chart's pool selects them with
#   nodeSelector: { aerolvm.io/pool: firecracker-nitro }
#   tolerations: [{ key: aerolvm.io/pool, operator: Exists, effect: NoSchedule }]
# and worker.firecracker: { enabled: true, backend: nitro }.

data "aws_ec2_instance_type_offerings" "nitro" {
  count         = var.nitro_count > 0 ? 1 : 0
  location_type = "availability-zone"
  filter {
    name   = "instance-type"
    values = [var.nitro_instance_type]
  }
}

locals {
  # The run's subnets in zones that offer the Nitro type.
  nitro_subnets = var.nitro_count > 0 ? [
    for s in aws_subnet.public : s.id if contains(data.aws_ec2_instance_type_offerings.nitro[0].locations, s.availability_zone)
  ] : []
  # EKS adds its own node settings to a MIME multi-part user data.
  nitro_user_data = join("\n", [
    "MIME-Version: 1.0",
    "Content-Type: multipart/mixed; boundary=\"//\"",
    "",
    "--//",
    "Content-Type: text/x-shellscript; charset=\"us-ascii\"",
    "",
    replace(file("${path.module}/../../../packaging/eks/nitro-node.sh"), "__AEROLVM_NITRO_MEMPOOL__", var.nitro_mempool),
    "--//--",
    "",
  ])
}

resource "aws_launch_template" "nitro" {
  count = var.nitro_count > 0 ? 1 : 0
  name  = "${var.name}-nitro"
  enclave_options {
    enabled = true
  }
  # IMDSv2 with a hop limit of 1, as on the cell's workers: no pod, and no
  # sandbox, reaches the machine's IAM role.
  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }
  block_device_mappings {
    device_name = "/dev/xvda"
    ebs {
      volume_size = var.worker_disk_gib
      volume_type = "gp3"
    }
  }
  user_data = base64encode(local.nitro_user_data)
}

resource "aws_eks_node_group" "nitro" {
  count           = var.nitro_count > 0 ? 1 : 0
  cluster_name    = aws_eks_cluster.this.name
  node_group_name = "firecracker-nitro"
  node_role_arn   = aws_iam_role.node.arn
  subnet_ids      = local.nitro_subnets
  ami_type        = "AL2023_x86_64_STANDARD"
  instance_types  = [var.nitro_instance_type]
  labels          = { "aerolvm.io/pool" = "firecracker-nitro" }
  launch_template {
    id      = aws_launch_template.nitro[0].id
    version = aws_launch_template.nitro[0].latest_version
  }
  taint {
    key    = "aerolvm.io/pool"
    value  = "firecracker-nitro"
    effect = "NO_SCHEDULE"
  }
  scaling_config {
    desired_size = var.nitro_count
    min_size     = var.nitro_count
    max_size     = var.nitro_count
  }
  lifecycle {
    precondition {
      condition     = length(local.nitro_subnets) > 0
      error_message = "None of the run's zones offers ${var.nitro_instance_type}; pick another --nitro-type."
    }
  }
  depends_on = [aws_iam_role_policy_attachment.node]
}
