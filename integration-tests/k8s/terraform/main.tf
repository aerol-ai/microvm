# A throwaway EKS cluster for the Kubernetes v2 Phase 0 spikes
# (plans/kubernetes-v2-phase0.md). Nothing here is production shape: one
# region, two zones, public subnets and no NAT gateway, because a spike runs
# for an hour or two and a NAT gateway would be most of its cost.
#
# Every resource carries the aerol:* tags through default_tags, so the EKS
# reaper (../reap.sh) can find and remove anything a crashed run left behind.

terraform {
  required_version = ">= 1.5.0"
  required_providers {
    aws = {
      source = "hashicorp/aws"
      # 5.79 is the first with EKS Auto Mode (compute_config, var.auto_mode).
      version = "~> 5.79"
    }
    # teardown.tf zips the teardown Lambda.
    archive = {
      source  = "hashicorp/archive"
      version = "~> 2.4"
    }
  }
}

provider "aws" {
  region = var.region
  # The account cluster.sh up ran in (run.tfvars.json): any other
  # credentials, on a destroy too, are refused before anything is read or
  # changed, so another account's run is never touched and this run's
  # state is never emptied by a refresh that finds nothing.
  allowed_account_ids = var.aws_account == "" ? null : [var.aws_account]
  default_tags {
    tags = {
      "aerol:purpose" = "k8s-phase0"
      "aerol:owner"   = "itest"
      "aerol:ttl"     = var.ttl
      "aerol:run"     = var.name
    }
  }
}

data "aws_availability_zones" "up" {
  state = "available"
  # EKS will not put a control plane in use1-az3. The zones are also cut to
  # those that offer the worker type (below), so the node group always fits.
  exclude_zone_ids = ["use1-az3"]
  filter {
    name   = "opt-in-status"
    values = ["opt-in-not-required"]
  }
}

data "aws_ec2_instance_type_offerings" "worker" {
  location_type = "availability-zone"
  filter {
    name   = "instance-type"
    values = [var.worker_instance_type]
  }
}

locals {
  # var.zone_count zones that offer the worker type, in a stable order.
  zones = slice(sort(tolist(setintersection(
    toset(data.aws_availability_zones.up.names),
    toset(data.aws_ec2_instance_type_offerings.worker.locations),
  ))), 0, var.zone_count)
}

resource "aws_vpc" "this" {
  cidr_block           = "10.80.0.0/16"
  enable_dns_support   = true
  enable_dns_hostnames = true
  tags                 = { Name = var.name }
}

resource "aws_internet_gateway" "this" {
  vpc_id = aws_vpc.this.id
  tags   = { Name = var.name }
}

resource "aws_subnet" "public" {
  count                   = var.zone_count
  vpc_id                  = aws_vpc.this.id
  availability_zone       = local.zones[count.index]
  cidr_block              = cidrsubnet(aws_vpc.this.cidr_block, 4, count.index)
  map_public_ip_on_launch = true
  tags = merge({
    Name                                = "${var.name}-${local.zones[count.index]}"
    "kubernetes.io/cluster/${var.name}" = "shared"
    "kubernetes.io/role/elb"            = "1"
    # Karpenter's EC2NodeClass finds the subnets by this (spike S5).
    "karpenter.sh/discovery" = var.name
    # The bank drills' internal NLB: the AWS Load Balancer Controller puts an
    # internal load balancer only in subnets tagged for one. No NAT here, so
    # the subnets stay public; an internal NLB gets private addresses in them.
  }, var.bank_drills ? { "kubernetes.io/role/internal-elb" = "1" } : {})
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.this.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.this.id
  }
  tags = { Name = var.name }
}

resource "aws_route_table_association" "public" {
  count          = var.zone_count
  subnet_id      = aws_subnet.public[count.index].id
  route_table_id = aws_route_table.public.id
}

# --- IAM ---------------------------------------------------------------

data "aws_iam_policy_document" "eks_assume" {
  statement {
    actions = ["sts:AssumeRole", "sts:TagSession"]
    principals {
      type        = "Service"
      identifiers = ["eks.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "cluster" {
  name               = "${var.name}-cluster"
  assume_role_policy = data.aws_iam_policy_document.eks_assume.json
}

resource "aws_iam_role_policy_attachment" "cluster" {
  role       = aws_iam_role.cluster.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"
}

# EKS Auto Mode (var.auto_mode): EKS itself runs the machines, their disks,
# their network and load balancers, with these rights on the cluster role.
# Block storage is V2, the one AWS's Auto Mode cluster role page names now.
resource "aws_iam_role_policy_attachment" "cluster_auto" {
  for_each = var.auto_mode ? toset([
    "arn:aws:iam::aws:policy/AmazonEKSComputePolicy",
    "arn:aws:iam::aws:policy/AmazonEKSBlockStoragePolicyV2",
    "arn:aws:iam::aws:policy/AmazonEKSLoadBalancingPolicy",
    "arn:aws:iam::aws:policy/AmazonEKSNetworkingPolicy",
  ]) : toset([])
  role       = aws_iam_role.cluster.name
  policy_arn = each.value
}

# The managed Auto Mode policies let EKS put only its own tag keys (eks:*,
# kubernetes.io/cluster/*) on what it makes. The run's NodeClass and gp3
# class add the run's tags (aerol:run, aerol:ttl, ...; m4/nodes.yaml), which
# the teardown timer, reap.sh and leak-check.sh find it by, so without this
# every machine launch and volume create is refused and no machine ever
# starts. This is AWS's custom-tags policy for the Auto Mode cluster role
# (docs.aws.amazon.com/eks/latest/userguide/auto-cluster-iam-role.html):
# its Compute, Storage and Networking statements and the tag changes, each
# held to this cluster by the eks:eks-cluster-name tag EKS sets. The name is
# written out rather than read from the role session's own tag, so the
# rights reach no other cluster even if that tag changed.
data "aws_iam_policy_document" "cluster_auto_tags" {
  count = var.auto_mode ? 1 : 0
  statement {
    sid       = "Compute"
    actions   = ["ec2:CreateFleet", "ec2:RunInstances", "ec2:CreateLaunchTemplate"]
    resources = ["*"]
    condition {
      test     = "StringEquals"
      variable = "aws:RequestTag/eks:eks-cluster-name"
      values   = [var.name]
    }
    condition {
      test     = "StringLike"
      variable = "aws:RequestTag/eks:kubernetes-node-class-name"
      values   = ["*"]
    }
    condition {
      test     = "StringLike"
      variable = "aws:RequestTag/eks:kubernetes-node-pool-name"
      values   = ["*"]
    }
  }
  statement {
    sid       = "Storage"
    actions   = ["ec2:CreateVolume", "ec2:CreateSnapshot"]
    resources = ["arn:aws:ec2:*:*:volume/*", "arn:aws:ec2:*:*:snapshot/*"]
    condition {
      test     = "StringEquals"
      variable = "aws:RequestTag/eks:eks-cluster-name"
      values   = [var.name]
    }
  }
  statement {
    sid       = "Networking"
    actions   = ["ec2:CreateNetworkInterface"]
    resources = ["*"]
    condition {
      test     = "StringEquals"
      variable = "aws:RequestTag/eks:eks-cluster-name"
      values   = [var.name]
    }
    condition {
      test     = "StringLike"
      variable = "aws:RequestTag/eks:kubernetes-cni-node-name"
      values   = ["*"]
    }
  }
  statement {
    sid       = "ModifyTagsOnClusterResources"
    actions   = ["ec2:CreateTags", "ec2:DeleteTags"]
    resources = ["*"]
    condition {
      test     = "StringEquals"
      variable = "aws:ResourceTag/eks:eks-cluster-name"
      values   = [var.name]
    }
  }
}

resource "aws_iam_role_policy" "cluster_auto_tags" {
  count  = var.auto_mode ? 1 : 0
  name   = "auto-mode-run-tags"
  role   = aws_iam_role.cluster.id
  policy = data.aws_iam_policy_document.cluster_auto_tags[0].json
}

data "aws_iam_policy_document" "node_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "node" {
  name               = "${var.name}-node"
  assume_role_policy = data.aws_iam_policy_document.node_assume.json
}

resource "aws_iam_role_policy_attachment" "node" {
  for_each = toset([
    "arn:aws:iam::aws:policy/AmazonEKSWorkerNodePolicy",
    "arn:aws:iam::aws:policy/AmazonEKS_CNI_Policy",
    "arn:aws:iam::aws:policy/AmazonEC2ContainerRegistryReadOnly",
    # SSM, so a spike can read a node's kernel and cgroup tree without SSH keys.
    "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore",
  ])
  role       = aws_iam_role.node.name
  policy_arn = each.value
}

# An Auto Mode machine takes the node role through the run's NodeClass
# (m4/nodes.yaml): the two policies AWS names for such a machine.
resource "aws_iam_role_policy_attachment" "node_auto" {
  for_each = var.auto_mode ? toset([
    "arn:aws:iam::aws:policy/AmazonEKSWorkerNodeMinimalPolicy",
    "arn:aws:iam::aws:policy/AmazonEC2ContainerRegistryPullOnly",
  ]) : toset([])
  role       = aws_iam_role.node.name
  policy_arn = each.value
}

# --- EKS ---------------------------------------------------------------

resource "aws_eks_cluster" "this" {
  name     = var.name
  version  = var.kubernetes_version
  role_arn = aws_iam_role.cluster.arn

  access_config {
    authentication_mode                         = "API"
    bootstrap_cluster_creator_admin_permissions = true
  }

  vpc_config {
    subnet_ids              = aws_subnet.public[*].id
    endpoint_public_access  = true
    endpoint_private_access = true
    public_access_cidrs     = var.api_allowed_cidrs
  }

  # EKS Auto Mode (var.auto_mode). EKS runs DNS, kube-proxy, the VPC CNI and
  # the EBS driver on each machine itself, so it wants its own add-ons off,
  # and compute, block storage and load balancing on together. No built-in
  # node pools: the run's own NodeClass tags every machine with the run and
  # its NodePool caps them (m4/nodes.yaml), so the cost guards, the teardown
  # timer and reap.sh see all of them. Both defaults below are what a
  # cluster without auto_mode always had, so today's runs plan no change.
  bootstrap_self_managed_addons = !var.auto_mode
  dynamic "compute_config" {
    for_each = var.auto_mode ? [1] : []
    content {
      enabled    = true
      node_pools = []
    }
  }
  dynamic "kubernetes_network_config" {
    for_each = var.auto_mode ? [1] : []
    content {
      elastic_load_balancing {
        enabled = true
      }
    }
  }
  dynamic "storage_config" {
    for_each = var.auto_mode ? [1] : []
    content {
      block_storage {
        enabled = true
      }
    }
  }

  lifecycle {
    precondition {
      condition     = !var.auto_mode || (var.worker_count == 0 && !var.karpenter && var.nitro_count == 0 && !var.ebs_csi && !var.network_policy && !var.bank_drills)
      error_message = "auto_mode runs every machine from the run's own NodePool, with EKS's own disks and network policy: it takes no worker_count, karpenter, nitro_count, ebs_csi, network_policy or bank_drills."
    }
  }

  # The teardown timer (teardown.tf) outlives the cluster on a destroy:
  # Terraform removes the cluster first, then the schedules and the rights
  # that would remove it.
  depends_on = [aws_iam_role_policy_attachment.cluster, aws_iam_role_policy_attachment.cluster_auto, aws_iam_role_policy.cluster_auto_tags, aws_scheduler_schedule.teardown, aws_iam_role_policy.teardown]
}

# A NodeClass with a role of its own (the run's, m4/nodes.yaml) needs an
# EC2 access entry for that role: EKS makes one only for its built-in node
# pools, which an auto_mode run turns off.
resource "aws_eks_access_entry" "auto_node" {
  count         = var.auto_mode ? 1 : 0
  cluster_name  = aws_eks_cluster.this.name
  principal_arn = aws_iam_role.node.arn
  type          = "EC2"
}

resource "aws_eks_access_policy_association" "auto_node" {
  count         = var.auto_mode ? 1 : 0
  cluster_name  = aws_eks_cluster.this.name
  principal_arn = aws_iam_role.node.arn
  policy_arn    = "arn:aws:eks::aws:cluster-access-policy/AmazonEKSAutoNodePolicy"
  access_scope {
    type = "cluster"
  }
  depends_on = [aws_eks_access_entry.auto_node]
}

# One small untainted node for the system add-ons (CoreDNS), so the worker
# node can carry the worker taint and hold nothing but the worker pod. None
# with auto_mode: EKS runs those add-ons on every machine itself.
moved {
  from = aws_eks_node_group.system
  to   = aws_eks_node_group.system[0]
}

resource "aws_eks_node_group" "system" {
  count           = var.auto_mode ? 0 : 1
  cluster_name    = aws_eks_cluster.this.name
  node_group_name = "system"
  node_role_arn   = aws_iam_role.node.arn
  subnet_ids      = aws_subnet.public[*].id
  ami_type        = "AL2023_x86_64_STANDARD"
  instance_types  = [var.system_instance_type]
  # The bank drills push a 3 GiB image layer from a pod here; EKS's default
  # 20 GiB leaves kubelet evicting at that.
  disk_size = var.bank_drills ? 50 : null
  scaling_config {
    desired_size = var.system_count
    min_size     = var.system_count
    max_size     = var.system_count
  }
  depends_on = [aws_iam_role_policy_attachment.node]
}

# None with --workers 0: the bank drills' workers all come from Karpenter.
resource "aws_eks_node_group" "worker" {
  count           = var.worker_count > 0 ? 1 : 0
  cluster_name    = aws_eks_cluster.this.name
  node_group_name = "worker-${lower(replace(var.worker_ami_type, "_", "-"))}"
  node_role_arn   = aws_iam_role.node.arn
  subnet_ids      = aws_subnet.public[*].id
  ami_type        = var.worker_ami_type
  release_version = var.worker_release_version == "" ? null : var.worker_release_version
  instance_types  = [var.worker_instance_type]
  disk_size       = var.worker_imds_hop_limit > 0 ? null : var.worker_disk_gib
  labels          = { "aerolvm.io/pool" = "phase0" }
  dynamic "launch_template" {
    for_each = var.worker_imds_hop_limit > 0 ? [1] : []
    content {
      id      = aws_launch_template.worker[0].id
      version = aws_launch_template.worker[0].latest_version
    }
  }
  taint {
    key    = "aerolvm.io/worker"
    value  = "true"
    effect = "NO_SCHEDULE"
  }
  scaling_config {
    desired_size = var.worker_count
    min_size     = var.worker_count
    max_size     = var.worker_count
  }
  depends_on = [aws_iam_role_policy_attachment.node]
}

# --- The Phase 2 cell --------------------------------------------------

# Worker machines with IMDSv2 required and a hop limit of 1, so no pod (and
# no sandbox) reaches the machine's IAM role. A launch template holds only
# the metadata settings; EKS fills in the rest. The disk size moves here,
# because a node group with a launch template may not set disk_size.
resource "aws_launch_template" "worker" {
  count = var.worker_imds_hop_limit > 0 ? 1 : 0
  name  = "${var.name}-worker"
  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = var.worker_imds_hop_limit
  }
  block_device_mappings {
    device_name = "/dev/xvda"
    ebs {
      volume_size = var.worker_disk_gib
      volume_type = "gp3"
    }
  }
}

# The EBS CSI driver. Its controller is a pod, and with the IMDS hop limit
# of 1 (every node here, the AL2023 default) no pod reaches the node role:
# the first cell run's controller crash-looped on "get credentials". It gets
# a role of its own through EKS Pod Identity, as Karpenter's does.
resource "aws_iam_role" "ebs_csi" {
  count              = var.ebs_csi ? 1 : 0
  name               = "${var.name}-ebs-csi"
  assume_role_policy = data.aws_iam_policy_document.karpenter_assume.json
}

resource "aws_iam_role_policy_attachment" "ebs_csi" {
  count      = var.ebs_csi ? 1 : 0
  role       = aws_iam_role.ebs_csi[0].name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonEBSCSIDriverPolicy"
}

resource "aws_eks_pod_identity_association" "ebs_csi" {
  count           = var.ebs_csi ? 1 : 0
  cluster_name    = aws_eks_cluster.this.name
  namespace       = "kube-system"
  service_account = "ebs-csi-controller-sa"
  role_arn        = aws_iam_role.ebs_csi[0].arn
  depends_on      = [aws_eks_addon.pod_identity]
}

resource "aws_eks_addon" "ebs_csi" {
  count        = var.ebs_csi ? 1 : 0
  cluster_name = aws_eks_cluster.this.name
  addon_name   = "aws-ebs-csi-driver"
  depends_on   = [aws_eks_node_group.system, aws_eks_pod_identity_association.ebs_csi]
}

resource "aws_ecr_repository" "dev" {
  for_each             = toset(var.ecr_repos)
  name                 = "${var.name}/${each.value}"
  force_delete         = true
  image_tag_mutability = "MUTABLE"
}

# The VPC CNI enforces NetworkPolicies only when told to. The cell turns it
# on, so the chart's worker policies are real walls there, and a policy that
# blocks something AerolVM needs shows up as a failure.
resource "aws_eks_addon" "vpc_cni" {
  count                       = var.network_policy ? 1 : 0
  cluster_name                = aws_eks_cluster.this.name
  addon_name                  = "vpc-cni"
  resolve_conflicts_on_create = "OVERWRITE"
  resolve_conflicts_on_update = "OVERWRITE"
  configuration_values        = jsonencode({ enableNetworkPolicy = "true" })
}
