# A deleted node that still runs

`aerolvm delete node` takes a node out of the cluster. Every other node
refuses it from then on. If the machine was still running at that moment,
it finds out within about 10 seconds (#2010):

- A worker or ingress node sees the servers refuse its calls as a deleted
  node's, twice in a row, at least 5 seconds apart. Each refusal must say
  that the delete covers the node's own certificate. A server that is
  behind, and still refuses a node that has joined again since, does not
  say so, and the node runs on.
- A server or mixed node sees the delete in its own copy of the cluster's
  records, if it got the delete before the cluster removed it.
- This also holds when you joined a new machine with the same node ID
  after the delete. The servers then refuse the old process's
  certificate instead of its node ID, and say that the delete covers
  that certificate. The new machine is not refused and runs on.

It then stops every sandbox it can stop without losing its files, and
starts or creates no more. It destroys nothing, and its idle and age
timers stop: the sandboxes' disks and records stay on the machine until
you wipe it or join it to the cluster again.

## SandboxdClusterNodeDeleted

**What it means.** The node at `instance` learned that the cluster deleted
it, and it still runs. Its sandboxes are stopped. Whoever deleted it may
not have known it was still running. The `sandboxd` log on the machine has
one error line that starts with "cluster: the cell deleted this node".

**Check.**

1. Find out who ran `aerolvm delete node` for it, and whether the
   machine was meant to stop too.
2. On the machine, read `/v1/metrics`:
   - `aerolvm_cluster_self_deleted` is `1`.
   - `aerolvm_cluster_self_deleted_stops_total` counts the stops, by
     `key`: `stopped` and `failed`. A failed stop is tried again every
     30 seconds; the log names the sandbox and the error.
   - `aerolvm_cluster_self_deleted_kept_running` counts the sandboxes
     the node left running because a stop would lose their files:
     pod-mode sandboxes (a stop deletes the pod), and confidential
     sandboxes on a node without a KMS key. Above 0, see
     [SandboxdClusterNodeDeletedKeptRunning](#sandboxdclusternodedeletedkeptrunning).

**Fix.** The node cannot come back as it was: a restart of `sandboxd`
with its old identity is refused again, and it stops its sandboxes again
within about 10 seconds.

- **The delete was meant, and the machine should go:** turn it off. Its
  disks go with it.
- **The machine should stay in the cluster:** clear its cluster files with
  `sudo sandboxd reset --yes`, then join it again with a new join command
  (see the docs page "Add and remove nodes"). The alert stops once the
  node runs under its new identity.

Sandboxes with failover on that were moved by `aerolvm delete node
--force` already run on other nodes; their copies here stay stopped.

## SandboxdClusterNodeDeletedKeptRunning

**What it means.** The deleted node at `instance` left sandboxes running,
because a stop would lose their files:

- a sandbox on a Kubernetes pod-mode node: a stop deletes its pod, and
  the pod's files with it. In pod mode the node stops none of its
  sandboxes;
- a confidential sandbox on a node without a KMS key: its disk key lives
  only inside it.

No cell manages them now: the API cannot reach them through the cluster,
and nothing on the node stops or deletes them. It fires next to
[SandboxdClusterNodeDeleted](#sandboxdclusternodedeleted).

**Check.** The log line "cluster: deleted node: left sandboxes running"
gives the count. In pod mode, list that worker's sandbox pods:
`kubectl get pods -A -l aerolvm.io/node=<the worker's node name>`.

**Fix.** Ask their owners to save what they need (in pod mode, copy the
files out of each pod). Then turn the machine off, or remove the worker
and its pods. A pod-mode sandbox with failover on may end by itself
first, when its ownership lease runs out, as on any worker cut off from
the cell (`aerolvm_cluster_pod_lease_ends_total`).
