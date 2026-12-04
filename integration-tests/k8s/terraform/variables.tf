variable "name" {
  description = "Cluster name, also the aerol:run tag. Unique per run."
  type        = string
}

variable "ttl" {
  description = "RFC 3339 time after which the reaper may delete this run's resources."
  type        = string
}

variable "region" {
  description = "us-east-1 only: the bank run's prices and account checks are us-east-1's. cluster.sh writes it into run.tfvars.json, so a TF_VAR_region never moves a run."
  type        = string
  default     = "us-east-1"
  validation {
    condition     = var.region == "us-east-1"
    error_message = "These runs are us-east-1 only."
  }
}

variable "aws_account" {
  description = "The AWS account cluster.sh up ran in; the provider refuses any other. Empty (an older run) checks nothing."
  type        = string
  default     = ""
}

variable "kubernetes_version" {
  # 1.36 is the first release where user namespaces are stable (spike S9).
  type    = string
  default = "1.36"
}

variable "worker_instance_type" {
  type    = string
  default = "m7i.xlarge"
}

variable "worker_ami_type" {
  description = "AL2023_x86_64_STANDARD or BOTTLEROCKET_x86_64."
  type        = string
  default     = "AL2023_x86_64_STANDARD"
}

variable "worker_count" {
  type    = number
  default = 1
}

variable "worker_disk_gib" {
  type    = number
  default = 60
}

variable "api_allowed_cidrs" {
  description = "Who may reach the cluster's API endpoint. run.sh passes this machine's address."
  type        = list(string)
}

variable "worker_release_version" {
  description = "The worker node group's AMI release (e.g. 1.36.5-20261031). Empty takes the latest. S5 starts one behind so it can upgrade."
  type        = string
  default     = ""
}

variable "karpenter" {
  description = "Add what Karpenter needs (spike S5): its controller's role through EKS Pod Identity. cluster.sh installs the chart."
  type        = bool
  default     = false
}

# --- The Phase 2 cell (cell.sh): three zones, servers and gateways on the
# system nodes, workers whose machines keep IMDS out of pods' reach. The
# defaults keep the Phase 0 shape. ---------------------------------------

variable "zone_count" {
  description = "Zones to spread subnets and node groups over (2 for the spikes, 3 for the cell)."
  type        = number
  default     = 2
}

variable "system_count" {
  description = "System nodes: CoreDNS for the spikes; the cell also puts its servers, gateways and operator there."
  type        = number
  default     = 1
}

variable "system_instance_type" {
  type    = string
  default = "t3.medium"
}

variable "worker_imds_hop_limit" {
  description = "IMDS hop limit on worker machines, with IMDSv2 required; 0 keeps the node group's default. The cell sets 1, which aerolvm k8s verify checks (C24)."
  type        = number
  default     = 0
}

variable "ebs_csi" {
  description = "Add the EBS CSI driver, for the cell's server disks."
  type        = bool
  default     = false
}

variable "ecr_repos" {
  description = "ECR repositories for images built inside the cluster (the cell's dev images). Deleted with the cluster, images and all."
  type        = list(string)
  default     = []
}

variable "network_policy" {
  description = "Manage the VPC CNI add-on with network policy turned on, so the chart's NetworkPolicies are enforced (the cell). Off, they are ignored."
  type        = bool
  default     = false
}

# --- The bank drills (eks-bank.sh) ----------------------------------------

variable "bank_drills" {
  description = "Add the bank drills' AWS side (bank.tf): IRSA, the audit witness and export buckets and their role, and the AWS Load Balancer Controller's role for the internal NLB."
  type        = bool
  default     = false
}

variable "audit_lock_days" {
  description = "The witness bucket's default GOVERNANCE retention, in days: at least the nodes' audit retention (SB_SECRET_AUDIT_RETENTION_DAYS, 30), or the witness refuses the bucket. GOVERNANCE lets the teardown delete it at once."
  type        = number
  default     = 30
}

variable "teardown_at" {
  description = "RFC 3339 time at which AWS itself tears the run's compute down (teardown.tf); empty for none. cluster.sh --teardown sets it to the run's TTL."
  type        = string
  default     = ""
}

# --- M2 (b): Firecracker on AWS Nitro (nitro.tf) ----------------------------

variable "nitro_count" {
  description = "Machines in the Nitro node group, launched with Nitro Enclaves on. 0 (the default) makes no Nitro node group."
  type        = number
  default     = 0
  validation {
    condition     = var.nitro_count >= 0 && floor(var.nitro_count) == var.nitro_count
    error_message = "nitro_count is a whole number, 0 or more."
  }
}

variable "nitro_instance_type" {
  # AWS Nitro Sandboxes run on M5-M9, C5-C9 and R5-R9 machines (Intel, AMD
  # and Graviton), never on metal. AerolVM's Nitro Firecracker and guest
  # kernel are x86_64 only for now, so Graviton (a "g" family) is left out.
  # SP-B proved m7i.xlarge.
  description = "The Nitro machines' type: an x86 M, C or R machine, generation 5 to 9, xlarge or bigger, not metal."
  type        = string
  default     = "m7i.xlarge"
  validation {
    condition     = can(regex("^[mcr][5-9]([a-fh-z][a-z]*)?\\.[0-9]*xlarge$", var.nitro_instance_type))
    error_message = "nitro_instance_type must be an x86 M, C or R machine, generation 5 to 9, xlarge or bigger, not metal (for example m7i.xlarge)."
  }
}

variable "nitro_mempool" {
  description = "The Nitro memory pool on each Nitro machine, as <size>G@<NUMA node> (nitro_enclaves.mempool). Every Nitro VM's memory comes from it. 6G@0 holds 20 VMs of 256 MiB on an m7i.xlarge (SP-B)."
  type        = string
  default     = "6G@0"
  validation {
    condition     = can(regex("^[0-9]+[GM](@[0-9]+)?(,[0-9]+[GM](@[0-9]+)?)*$", var.nitro_mempool))
    error_message = "nitro_mempool looks like 6G@0 (several NUMA nodes: 4G@0,4G@1)."
  }
}

# --- M4: pod mode on EKS Auto Mode (m4/m4-eks.sh) ----------------------------

variable "auto_mode" {
  description = "An EKS Auto Mode cluster with no built-in node pools and no node group: every machine comes from the NodeClass and NodePool the run applies (m4/nodes.yaml), which carry the run's tags and cap its machines. This module makes the node role's EC2 access entry for that NodeClass. Off (the default) keeps today's shape. Not with worker_count, karpenter, nitro_count, ebs_csi, network_policy or bank_drills (refused at plan)."
  type        = bool
  default     = false
}
