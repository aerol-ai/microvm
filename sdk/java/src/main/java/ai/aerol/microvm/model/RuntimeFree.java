package ai.aerol.microvm.model;

import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * The free room, now, on the nodes that offer a runtime and share one node
 * pool ({@code GET /v1/runtimes}, fleet admins only). A node that offers
 * several runtimes counts under each of them.
 */
public class RuntimeFree {
    /** The nodes' {@code aerolvm.io/pool} label; {@code null} for nodes without one. */
    public String pool;
    /** How many nodes this entry adds up. */
    public int nodes;
    /** CPU their admitters would still admit. */
    public double cpu;
    /** Memory, in MiB, their admitters would still admit. */
    @JsonProperty("memory_mb")
    public long memoryMb;
    /** Free Nitro sandbox vCPUs, on {@code firecracker-nitro} only; {@code null} when not reported. */
    @JsonProperty("nitro_vcpus")
    public Integer nitroVcpus;
    /** Free Nitro VM pool memory, in MiB, on {@code firecracker-nitro} only; {@code null} when not reported. */
    @JsonProperty("nitro_memory_mb")
    public Long nitroMemoryMb;
}
