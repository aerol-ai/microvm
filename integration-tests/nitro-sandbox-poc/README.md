# AWS Nitro Sandboxes: proof of concept

This kit starts a real **AWS Nitro Sandbox** and runs Python code inside it.
It uses Amazon's feature as AWS ships it (launched 2026-11-09). There is no
AerolVM code in it: no sandboxd and no toolboxd.

## What a Nitro Sandbox is

A Nitro Sandbox is a small VM that you start from inside an EC2 instance
(the "parent"). The **Nitro Hypervisor** runs it directly, not KVM. The
parent has no `/dev/kvm` and needs no nested virtualization.

On plain EC2 you start one with upstream Firecracker v1.18 or later. AWS
calls it "currently the only VMM that supports sandboxes". It takes one
extra API call before boot:

```
PUT /enclave  {"direct_mode": true, "debug_mode": true, "cpu_overcommit": true}
```

That call makes Firecracker ask the Nitro driver (`/dev/nitro_enclaves`) for
the VM. There is no separate AWS API and no extra charge: you pay for the
EC2 instance only.

There are two modes:

- **direct**: the parent can read the sandbox's memory. Use it when one
  trusted team runs both.
- **confidential**: the parent cannot read or write the sandbox's memory, and
  the guest gets an attestation device (`/dev/nsm`). It needs a guest kernel
  with the DMB virtio patches.

## What the kit does

```
your Mac ── run.sh ──► EC2 m7i.xlarge (Nitro Enclaves on, AL2023 kernel 6.18)
                         first boot:  reserve the Nitro memory pool, reboot
                         second boot: setup.sh, then spawn.py twice:
                           Firecracker v1.18 ── PUT /enclave ──► Nitro Sandbox
                                                                 (python:3.12-alpine,
                                                                  agent.py on vsock 5000)
                           spawn.py ── vsock ──► "run this Python" ──► stdout back
```

| File | Runs on | What it does |
|---|---|---|
| `run.sh` | your Mac | Local checks, launch, reads the results from the serial console, tears down, checks for leaks |
| `parent/userdata.sh` | parent, first boot | Unpacks the kit, sets the power-off deadline, adds `nitro_enclaves.mempool=2G@0` to the kernel line, reboots |
| `parent/second-boot.sh` | parent, second boot | Runs `setup.sh`, then `spawn.py` in direct and confidential mode, powers off |
| `parent/setup.sh` | parent | Firecracker v1.18.0 (SHA-256 checked), Firecracker CI's EFI `bzImage` 6.18 guest kernel, an ext4 root disk made from `python:3.12-alpine` |
| `parent/spawn.py` | parent | **The core code.** Starts Firecracker, sends the API calls (machine config, boot source, root drive, vsock, serial, `PUT /enclave`, `InstanceStart`), waits for the agent, sends Python and shell code, prints the output |
| `guest/init` | sandbox, PID 1 | Mounts `/proc`, `/sys`, `/dev`, `/tmp` and starts the agent |
| `guest/agent.py` | sandbox | Listens on vsock port 5000; runs the code it gets; returns exit code, stdout and stderr as JSON |

The sandbox has **no network device**. vsock is its only way in or out.

## Run it

```bash
./run.sh --dry-run   # free: local checks, user data, the AWS calls it would make
./run.sh --run       # real AWS money: about $0.05, at most about $0.16
```

`--dry-run` also runs `spawn.py --self-test` twice: once on your Mac, and once
inside the guest's own image (`python:3.12-alpine` in Docker). The self-test
puts a fake Firecracker vsock socket in front of `agent.py` and sends the
same requests the real run sends.

Settings: `POC_TYPE` (default `m7i.xlarge`), `POC_REGION` (`us-east-1`),
`POC_POOL` (`2G@0`), `POC_TTL_MIN` (`40`), `POC_PRICE` (`0.2016` $/h).

## Safety

- No SSH, no inbound rule, and no S3. The kit travels inside the user data
  (under 16 KB). The results come back on the serial console, read with
  `aws ec2 get-console-output --latest`.
- The machine powers itself off at its deadline, and powering off
  terminates it (`--instance-initiated-shutdown-behavior terminate`). The
  deadline is re-armed after the reboot.
- `run.sh` terminates the machine on any exit, Ctrl-C included. It then
  deletes the security group and checks that nothing tagged with the run's
  `poc-run` tag is left. `caffeinate` keeps the Mac awake while it runs.

Each run writes `results/<run>/`: `run.log`, `poc.txt` (the sandbox
output), `console.txt` (the parent's last serial console), `userdata.sh`.

## Result of the live run

Run `nitro-poc-20261222-051600` on 2026-12-22: one `m7i.xlarge` in
`us-east-1d`, instance `i-09d089905c717b7d9`. The whole run took about 3
minutes and cost about $0.01; the leak check found nothing left. The
sandbox's full output is in [`sample-output.txt`](sample-output.txt).

| | direct | confidential |
|---|---|---|
| Firecracker start | 8 ms | 1 ms |
| API calls (machine, kernel, disk, vsock, serial, `PUT /enclave`) | 21 ms | 16 ms |
| `InstanceStart` | 96 ms | 106 ms |
| Boot until the agent answers on vsock | 774 ms | 882 ms |
| **Total** | **899 ms** | **1,005 ms** |
| Nitro memory pool used while it ran (512 MiB sandbox) | 514 MiB | 546 MiB |
| PCIe slots used while it ran | 1 | 1 |
| Python demo (primes below 100,000) | 186 ms | 178 ms |

Both modes printed `RESULT … PASS`. The parent had no `/dev/kvm`: the Nitro
Hypervisor ran each sandbox. The pool and slot counters came from
`/sys/class/misc/nitro_enclaves/`, read before, during and after each one.

## Requirements AWS lists, and what the kit picks

| AWS requirement | This kit |
|---|---|
| An instance type that supports Nitro Enclaves, launched with `--enclave-options Enabled=true`; no bare metal, no nested virtualization | `m7i.xlarge` (4 vCPU, 16 GiB) |
| Amazon Linux 2023 with kernel 6.18.51-120.162 or later | SSM `al2023-ami-kernel-6.18-x86_64`; `second-boot.sh` warns if it is older |
| The memory pool reserved at boot: `nitro_enclaves.mempool=` | `2G@0`, set with `grubby`, then one reboot |
| Firecracker v1.18.0 or later | v1.18.0 release tarball, SHA-256 pinned |
| An EFI-bootable guest kernel (`bzImage` on x86_64) with virtio-pci and vsock; DMB patches for confidential mode | Firecracker CI `bzImage-6.18.62` |
| PCIe only: no `pci=off` on the boot line | boot args without it |
| Memory: at least 256 MiB, a multiple of 2 MiB; at most 5 sandbox vCPUs per parent vCPU | 1 vCPU (`cpu_overcommit`), 512 MiB |

## Limits to know

- No snapshots, no pause or resume, no balloon, no memory hotplug, and no
  memory overcommit. Stopping the parent stops all of its sandboxes.
- The serial console works only with `debug_mode`. In confidential mode,
  `debug_mode` also zeroes the attestation PCRs.
- The CI guest kernel has no NSM driver, so `/dev/nsm` is absent even in
  confidential mode. Attestation needs a guest kernel with `CONFIG_NSM=y`.

## Sources

- AWS Compute Blog: [Nitro Sandboxes: hardware isolation for every EKS pod, ECS task, and EC2 workload](https://aws.amazon.com/blogs/compute/nitro-sandboxes-hardware-isolation-for-every-eks-pod-ecs-task-and-ec2-workload/)
- Firecracker: [docs/nitro-sandboxes/getting-started.md](https://github.com/firecracker-microvm/firecracker/blob/main/docs/nitro-sandboxes/getting-started.md)
- AWS Builder Center: [AWS Nitro Sandboxes: what it is, how to work with it, and how to set it up](https://builder.aws.com/content/3M0vABpDk0Quw5cSWrTEXH2qnG9/aws-nitro-sandboxes-what-it-is-how-to-work-with-it-and-how-to-set-it-up)
