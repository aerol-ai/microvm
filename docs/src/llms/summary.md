# AerolVM

> AerolVM is open-source sandbox infrastructure for running code you do not trust, such as AI agents, your users' code, package installs and CI jobs, on servers you control. It is one Go program under the MIT license. Each sandbox gets the wall you pick: a container, gVisor, a Firecracker microVM, WebAssembly or a V8 isolate. SDKs come in TypeScript, Python, Go, Rust and Java, and apps written for the E2B, Daytona or Runloop SDKs can run on AerolVM by changing a few settings, not their code.

AerolVM is self-hosted. It runs on a laptop, on one Linux server, on a cluster of servers or in a Kubernetes cluster, on any cloud or on your own hardware. Sandboxes, code, secrets and audit logs stay on your machines, and no Aerol account is needed. A hosted version, AerolVM SaaS, is coming: [join the waitlist](/waitlist/).

{{latest_release}}

**Key facts**

- **A sandbox** is a short-lived Linux machine with its own files, its own network and its own CPU and memory limits. Your app creates one through an SDK, the `aerolvm` CLI or the MCP server, runs commands in it, moves files in and out, and deletes it. Sandboxes start from the Docker images you already use.
- **Five runtimes on one server, picked for each sandbox:** containers (Docker or containerd), gVisor, Firecracker microVMs, WebAssembly (WASM) and V8 isolates. See [Choose a runtime](/choose-isolation/).
- **Fast starts.** Median create time, measured on the server with the image already there: V8 isolate about 4 ms, WASM about 22 ms, Firecracker about 34 ms (from the snapshot warm pool), containers on containerd about 189 ms. How each was measured is on [AerolVM vs Daytona vs E2B](/aerolvm-vs-daytona-vs-e2b/#what-the-start-times-measure).
- **Works with E2B, Daytona and Runloop code.** Compatibility APIs at `/e2b`, `/daytona` and `/runloop` let the official SDKs of those products talk to AerolVM: you point the SDK at your server with a few settings. Each guide lists which features work: [E2B](/using-e2b-sdk/), [Daytona](/using-daytona-sdk/), [Runloop](/using-runloop-sdk/).
- **Private by default.** With the AerolVM API, a new sandbox has no public address, and a port is reachable only after you share it. You can block a sandbox's internet access, allow only the sites you list, and cap the bytes it sends and receives.
- **One server or many.** A cluster keeps its placement records with Raft, splits servers into server, worker and ingress roles, and can recreate a failed server's sandboxes on a healthy one. On Kubernetes, one Helm chart installs it, and one CloudFormation stack builds a new EKS cluster with AerolVM in about 25 minutes.
- **Made for AI agents.** An MCP server for Claude Code, Claude Desktop, Cursor and VS Code. Integrations for the OpenAI Agents SDK, LangChain DeepAgents, Gymnasium and NVIDIA NeMo Gym. A code interpreter, a desktop image with Chromium for computer use, and VS Code in the browser.
- **Company security in the free download.** Sign-in with Okta, Entra ID, Google, Keycloak, Authentik, Zitadel or Dex. Roles and scoped API tokens. Sealed secrets, and inject rules that keep real API keys out of the sandbox. A hash-chained audit log whose fingerprints are kept in a locked S3 bucket. Your own key store (Vault, OpenBao, an HSM or AWS KMS). A server that runs without root. Controls mapped to SOC 2 and NIST SP 800-53.
- **Much more:** GPUs (NVIDIA, AMD and Apple), raw TCP and TLS ports, SSH into each sandbox, terminal sessions you can reconnect to, snapshots, warm pools, sandboxes that sleep when idle and wake on the next request, S3, NFS, SSHFS and rclone mounts, custom domains, and short-lived AWS, Google Cloud and Azure credentials for a sandbox.
- **Lower cost at scale.** 100 sandboxes running at once, with 2 vCPU and 4 GB of memory each, cost about $4,000 a month on your own AWS servers. The same sandboxes cost about $12,000 a month at hosted list prices. [See the math](/aerolvm-vs-daytona-vs-e2b/#how-we-worked-out-the-cost).

**When AerolVM is a good fit**

- You run AI agents or your users' code, and the code, data and keys must stay in your own cloud or data center.
- You want an open-source, self-hosted alternative to E2B or Daytona, or you already have code that uses their SDKs.
- You want a different wall for different work: containers for most jobs, Firecracker microVMs for the riskiest code, WASM or V8 isolates for small serverless functions.
- You need many servers or Kubernetes, with failover when a server dies.
- You need single sign-on, audit evidence and your own encryption keys.

**Try it**

Install the server on a Mac. On Linux, run the same line with `sudo bash`.

```bash
curl -fsSL https://aerolvm.aerol.ai | bash -s -- --local --pat-token your-secret-pat
```

Install an SDK: `npm install @aerol-ai/aerolvm-sdk`, `pip install aerolvm-sdk`, `go get github.com/aerol-ai/microvm/sdk/go/pkg/microvm@latest`, `cargo add aerolvm-sdk`, or the Maven package `ai.aerol:aerolvm-sdk`.

Run code in a sandbox, in Python:

```python
from microvm import MicroVM

client = MicroVM()  # reads SB_API_URL and SB_PAT_TOKEN

sandbox = client.create(image="python:3.12-slim")
result = sandbox.exec("python3 -c \"print('Hello from AerolVM!')\"")
print(result["stdout"])  # Hello from AerolVM!

sandbox.destroy()
```

## Start here

- [Introduction](/introduction/)
- [Quickstart](/quick-start/)
- [AerolVM vs Daytona vs E2B](/aerolvm-vs-daytona-vs-e2b/)
- [Choose a runtime](/choose-isolation/)
- [SDK setup](/sdk-setup/)
- [MCP server](/mcp/)
- [AerolVM for enterprise](/enterprise/)
- [AerolVM SaaS waitlist](/waitlist/): AerolVM run for you, with the same sandboxes and SDKs and no servers to run. Join the waitlist for early access.
- [Work with the maintainer](/enterprise/maintainer/)
- [Changelog](/changelog/): Every AerolVM release, newest first.
- [Source code on GitHub](https://github.com/aerol-ai/microvm): The server, the five SDKs, the CLI, the Helm chart and the docs. MIT license.
- [Discord](https://discord.gg/QWQpymQgYJ): Ask questions and talk with the people who build AerolVM.
- [Every docs page in one file](/llms-full.txt): The full text of the AerolVM docs as Markdown, for AI tools that read everything at once.
