package ai.aerol.microvm.model;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import com.fasterxml.jackson.annotation.JsonProperty;

public class SandboxData {
    public String id;
    /** Name set at create time, unique per owner. Null for unnamed sandboxes. */
    public String name;
    public Map<String, String> tags;
    public String image;
    public String status;
    @JsonProperty("public_url")
    public String publicUrl;
    @JsonProperty("container_id")
    public String containerId;
    @JsonProperty("container_ip")
    public String containerIp;
    public double cpu;
    @JsonProperty("memory_mb")
    public int memoryMb;
    @JsonProperty("disk_gb")
    public int diskGb;
    public String osUser;
    public Map<String, String> env;
    public boolean networkBlockAll;
    /**
     * Hostname-egress state on get (container runtimes): "active", "held" or
     * "unavailable"; "unenforced" when the server's firewall is off and
     * nothing filters the sandbox. Null otherwise, and on list results.
     */
    public String egressStatus;
    /** Egress profiles this sandbox references, and the generation of each live on it. */
    public List<String> egressProfiles;
    public List<EgressProfileRef> egressProfilesApplied;
    /** "learn" while the sandbox records its egress; null otherwise. */
    public String networkEgressMode;
    /** Method and path rules on the sandbox's egress; null or empty when it has none. */
    public List<EgressRule> networkEgressRules;
    public boolean toolboxEnabled;
    public String sshPublicKey;
    public String sshPrivateKey;
    public List<ExposedPort> exposedPorts;
    public Instant createdAt;
    public Instant updatedAt;
    public Instant lastActiveAt;
    public String lastError;
    /**
     * Why the sandbox is in its status, one of the {@link StatusReason}
     * values. Null when a call simply created or started it.
     */
    public String statusReason;
    /**
     * Exit code behind out_of_memory, crashed, program_exited and restarted.
     * Null when there is no exit; 0 is a real exit code.
     */
    public Integer exitCode;
    public List<String> containerCommand;
    public Lifecycle lifecycle = new Lifecycle();
    public Failover failover;
    public String runtime = "";
    /**
     * The hardware a VM runtime runs on: {@code "kvm"} for firecracker,
     * {@code "nitro"} for firecracker-nitro. Null
     * for runtimes that are not VMs.
     */
    public String backend;
    /**
     * How the create that made this sandbox started: {@code "snapshot"} (a
     * Firecracker VM the warm pool had already restored), {@code "parked"} (a
     * container, WASM worker or workerd host started ahead of time) or
     * {@code "none"} (nothing was waiting). Null for a sandbox made before the
     * server sent it, a WASM sandbox moved to another node, or a durable WASM
     * sandbox recreated after its node failed. A Firecracker sandbox moved to
     * another node keeps its value; a gVisor sandbox moved with its memory
     * reports how it was rebuilt.
     */
    public String warm;
    public String durability;
    @JsonProperty("module_ref")
    public String moduleRef;
    @JsonProperty("module_digest")
    public String moduleDigest;
    /** Isolate-group key this sandbox was created under ({@code runtime=isolate} only). */
    @JsonProperty("tenant_id")
    public String tenantId;
    /** GPU configuration this sandbox was created with. Null means no GPU. */
    public GpuOptions gpus;
    /** The sandbox's cloud identity, when it was created with one. */
    public SandboxIdentity identity;
    /** Set only for a confidential sandbox. */
    public SandboxConfidential confidential;

    public SandboxData copy() {
        SandboxData copy = new SandboxData();
        copy.copyFrom(this);
        return copy;
    }

    public void copyFrom(SandboxData other) {
        if (other == null) {
            return;
        }
        id = other.id;
        name = other.name;
        tags = other.tags == null ? null : new LinkedHashMap<>(other.tags);
        image = other.image;
        status = other.status;
        publicUrl = other.publicUrl;
        containerId = other.containerId;
        containerIp = other.containerIp;
        cpu = other.cpu;
        memoryMb = other.memoryMb;
        diskGb = other.diskGb;
        osUser = other.osUser;
        env = other.env == null ? null : new LinkedHashMap<>(other.env);
        networkBlockAll = other.networkBlockAll;
        egressStatus = other.egressStatus;
        egressProfiles = other.egressProfiles;
        egressProfilesApplied = other.egressProfilesApplied;
        networkEgressMode = other.networkEgressMode;
        networkEgressRules = other.networkEgressRules;
        toolboxEnabled = other.toolboxEnabled;
        sshPublicKey = other.sshPublicKey;
        sshPrivateKey = other.sshPrivateKey;
        exposedPorts = other.exposedPorts == null ? null : new ArrayList<>(other.exposedPorts);
        createdAt = other.createdAt;
        updatedAt = other.updatedAt;
        lastActiveAt = other.lastActiveAt;
        lastError = other.lastError;
        statusReason = other.statusReason;
        exitCode = other.exitCode;
        containerCommand = other.containerCommand == null ? null : new ArrayList<>(other.containerCommand);
        lifecycle = other.lifecycle == null ? new Lifecycle() : other.lifecycle.copy();
        failover = other.failover == null ? null : other.failover.copy();
        runtime = other.runtime == null ? "" : other.runtime;
        backend = other.backend;
        warm = other.warm;
        durability = other.durability;
        moduleRef = other.moduleRef;
        moduleDigest = other.moduleDigest;
        tenantId = other.tenantId;
        gpus = other.gpus == null ? null : other.gpus.copy();
        identity = other.identity == null ? null : other.identity.copy();
        confidential = other.confidential == null ? null : other.confidential.copy();
    }
}
