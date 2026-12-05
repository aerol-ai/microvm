package ai.aerol.microvm.model;

import java.util.List;
import java.util.Map;

import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;

@JsonInclude(JsonInclude.Include.NON_NULL)
public class CreateOptions {
    public String image;
    /**
     * Sent as the create's {@code Idempotency-Key} header, never in the body.
     * A create sent again with the same key and the same options returns the
     * sandbox the first one made instead of making a second; the same key
     * with different options throws a 422 {@code MicroVMApiException} whose
     * code is {@code "idempotency_key_reused"}. Keys are scoped to the
     * caller's account.
     *
     * <p>Null makes the SDK send a random key for each {@code create} call,
     * reused on that call's automatic retries, so a retry after a timeout
     * cannot make a second sandbox. Set your own to make your own retries of
     * the whole call safe too, such as after your process restarts.
     */
    @JsonIgnore
    public String idempotencyKey;
    /**
     * Client-side only, never sent: when true, the returned sandbox deletes
     * itself when a try-with-resources block around it ends
     * ({@code Sandbox.close()}). False by default, so the block keeps the
     * sandbox.
     */
    @JsonIgnore
    public boolean destroyOnClose;
    /**
     * Optional name, unique among the caller's sandboxes (another account may
     * use the same name); a repeat create with a held name returns HTTP 409.
     * Names starting with {@code owner:} or shaped like a sandbox ID
     * ({@code sb-} plus 16 hex) are rejected.
     */
    public String name;
    /** Free-form key/value labels; filter on them with {@code MicroVMClient.list(tags)}. */
    public Map<String, String> tags;
    public Double cpu;
    @JsonProperty("memory_mb")
    public Integer memoryMb;
    @JsonProperty("disk_gb")
    public Integer diskGb;
    public Map<String, String> env;
    public String osUser;
    public Boolean networkBlockAll;
    /** Egress allowlist: CIDRs, hostnames, *.suffix wildcards and host:port entries; with networkDenyOut, allow wins. */
    @JsonProperty("network_allow_out")
    public List<String> networkAllowOut;
    /** Egress blocklist of CIDRs (never hostnames); sandbox may reach anything except these. */
    @JsonProperty("network_deny_out")
    public List<String> networkDenyOut;
    /** Named egress profiles whose entries join networkAllowOut; a profile change reaches every sandbox using it. */
    @JsonProperty("egress_profiles")
    public List<String> egressProfiles;
    /** "learn" gives the sandbox open egress and records what it reaches; trusted runs only. Null is "enforce". */
    @JsonProperty("network_egress_mode")
    public String networkEgressMode;
    /**
     * Method and path rules that refine hosts the allow list already admits (at
     * most 32). An inspect rule makes the egress gateway terminate TLS on 443
     * with the node's CA, which only a sandbox created with such a rule trusts,
     * so set inspect rules here rather than adding them later.
     */
    @JsonProperty("network_egress_rules")
    public List<EgressRule> networkEgressRules;
    /**
     * Whether the sandbox is public from boot. Omitted or false creates it
     * private, with no public URL; true makes it public from boot. Either way
     * the first {@code exposePort} makes the sandbox public, so false does not
     * block a later exposure.
     */
    @JsonProperty("allow_public_traffic")
    public Boolean allowPublicTraffic;
    /** Rewrite the upstream Host header on ingress to exposed HTTP ports to this value
     * so frameworks that validate Host (Vite, Django, webpack-dev-server) accept the
     * request. Null/empty passes it through. HTTP-only; TCP/TLS exposures ignore it. */
    @JsonProperty("mask_request_host")
    public String maskRequestHost;
    @JsonProperty("network_bytes_in_limit")
    public Long networkBytesInLimit;
    @JsonProperty("network_bytes_out_limit")
    public Long networkBytesOutLimit;
    public RegistryAuth registry;
    public List<String> containerCommand;
    public List<MountSpec> mounts;
    /** Named, operator-backed persistent volumes to attach by name. Requires the
     * operator to have enabled platform volumes (else the create returns 412). */
    @JsonProperty("platform_volumes")
    public List<PlatformVolumeMount> platformVolumes;
    public Lifecycle lifecycle;
    public Failover failover;
    /**
     * Limit which nodes may run the sandbox, by zone and node labels. Kept on
     * failover. No matching node gives a 409 {@code placement_unsatisfiable}.
     */
    public PlacementRule placement;
    public String runtime;
    /** Survival class across daemon restarts. Null uses the runtime default. */
    public String durability;
    /** WASM module / isolate bundle reference. When runtime is wasm or isolate, may be used instead of image. */
    @JsonProperty("module_ref")
    public String moduleRef;
    /**
     * Isolate-group key for {@code runtime=isolate}. Server-authorized; when
     * omitted the group key falls back to the authenticated identity. Ignored
     * by other runtimes.
     */
    @JsonProperty("tenant_id")
    public String tenantId;
    /** Attach GPU resources to the sandbox. Null means no GPU (CPU-only). */
    public GpuOptions gpus;
    /**
     * Operator-supplied hostnames to attach to the sandbox's HTTP entrypoint
     * at creation time. Each entry travels through the same lifecycle as
     * {@link ai.aerol.microvm.MicroVMClient#addCustomDomain(String, String)}
     * (pending_dns → issuing → ready). The server lowercases each entry on
     * write.
     */
    @JsonProperty("custom_domains")
    public List<String> customDomains;
    /**
     * Firecracker template id (from {@code createTemplate}). Requires
     * {@code runtime="firecracker"} and {@code image}; the sandbox boots from
     * the template's prepared rootfs instead of building one per create, and
     * the template must be ready.
     */
    @JsonProperty("template_id")
    public String templateId;
    /**
     * A short-lived cloud identity token for the sandbox (AWS, GCP, Azure).
     * The role tag must be on your team's allow list.
     */
    public IdentityOptions identity;
    /**
     * Ask for a confidential sandbox (see {@link ConfidentialOptions}).
     * Before the first such create, {@code MicroVMClient.create} checks once
     * that the server knows this option (before every create that seals env,
     * {@link ConfidentialOptions#setEnv}), and sends
     * {@code runtime = "firecracker-nitro"} when {@code runtime} is null.
     */
    public ConfidentialOptions confidential;

    public CreateOptions setImage(String image) {
        this.image = image;
        return this;
    }

    /** See {@link #destroyOnClose}. */
    public CreateOptions setDestroyOnClose(boolean destroyOnClose) {
        this.destroyOnClose = destroyOnClose;
        return this;
    }

    public CreateOptions setIdempotencyKey(String idempotencyKey) {
        this.idempotencyKey = idempotencyKey;
        return this;
    }

    public CreateOptions setCpu(Double cpu) {
        this.cpu = cpu;
        return this;
    }

    public CreateOptions setMemoryMb(Integer memoryMb) {
        this.memoryMb = memoryMb;
        return this;
    }

    public CreateOptions setDiskGb(Integer diskGb) {
        this.diskGb = diskGb;
        return this;
    }

    public CreateOptions setEnv(Map<String, String> env) {
        this.env = env;
        return this;
    }

    public CreateOptions setOsUser(String osUser) {
        this.osUser = osUser;
        return this;
    }

    public CreateOptions setNetworkBlockAll(Boolean networkBlockAll) {
        this.networkBlockAll = networkBlockAll;
        return this;
    }

    public CreateOptions setNetworkAllowOut(List<String> networkAllowOut) {
        this.networkAllowOut = networkAllowOut;
        return this;
    }

    public CreateOptions setNetworkDenyOut(List<String> networkDenyOut) {
        this.networkDenyOut = networkDenyOut;
        return this;
    }

    public CreateOptions setEgressProfiles(List<String> egressProfiles) {
        this.egressProfiles = egressProfiles;
        return this;
    }

    public CreateOptions setNetworkEgressMode(String networkEgressMode) {
        this.networkEgressMode = networkEgressMode;
        return this;
    }

    public CreateOptions setNetworkEgressRules(List<EgressRule> networkEgressRules) {
        this.networkEgressRules = networkEgressRules;
        return this;
    }

    public CreateOptions setAllowPublicTraffic(Boolean allowPublicTraffic) {
        this.allowPublicTraffic = allowPublicTraffic;
        return this;
    }

    public CreateOptions setMaskRequestHost(String maskRequestHost) {
        this.maskRequestHost = maskRequestHost;
        return this;
    }

    public CreateOptions setNetworkBytesInLimit(Long networkBytesInLimit) {
        this.networkBytesInLimit = networkBytesInLimit;
        return this;
    }

    public CreateOptions setNetworkBytesOutLimit(Long networkBytesOutLimit) {
        this.networkBytesOutLimit = networkBytesOutLimit;
        return this;
    }

    public CreateOptions setRegistry(RegistryAuth registry) {
        this.registry = registry;
        return this;
    }

    public CreateOptions setContainerCommand(List<String> containerCommand) {
        this.containerCommand = containerCommand;
        return this;
    }

    public CreateOptions setMounts(List<MountSpec> mounts) {
        this.mounts = mounts;
        return this;
    }

    public CreateOptions setPlatformVolumes(List<PlatformVolumeMount> platformVolumes) {
        this.platformVolumes = platformVolumes;
        return this;
    }

    public CreateOptions setLifecycle(Lifecycle lifecycle) {
        this.lifecycle = lifecycle;
        return this;
    }

    public CreateOptions setFailover(Failover failover) {
        this.failover = failover;
        return this;
    }

    public CreateOptions setPlacement(PlacementRule placement) {
        this.placement = placement;
        return this;
    }

    public CreateOptions setRuntime(String runtime) {
        this.runtime = runtime;
        return this;
    }

    public CreateOptions setDurability(String durability) {
        this.durability = durability;
        return this;
    }

    public CreateOptions setModuleRef(String moduleRef) {
        this.moduleRef = moduleRef;
        return this;
    }

    public CreateOptions setTenantId(String tenantId) {
        this.tenantId = tenantId;
        return this;
    }

    public CreateOptions setGpus(GpuOptions gpus) {
        this.gpus = gpus;
        return this;
    }

    public CreateOptions setCustomDomains(List<String> customDomains) {
        this.customDomains = customDomains;
        return this;
    }

    public CreateOptions setTemplateId(String templateId) {
        this.templateId = templateId;
        return this;
    }

    public CreateOptions setIdentity(IdentityOptions identity) {
        this.identity = identity;
        return this;
    }

    public CreateOptions setConfidential(ConfidentialOptions confidential) {
        this.confidential = confidential;
        return this;
    }
}
