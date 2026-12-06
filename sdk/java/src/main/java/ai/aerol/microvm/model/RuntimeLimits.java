package ai.aerol.microvm.model;

import com.fasterxml.jackson.annotation.JsonProperty;

/** Fixed limits a runtime has, whatever the operator sets. */
public class RuntimeLimits {
    /**
     * The least memory, in MiB, a create of this runtime may ask for, such as
     * 256 for {@code firecracker-nitro}. A smaller {@code memoryMb} is
     * refused. {@code null} when the runtime has no such floor.
     */
    @JsonProperty("min_memory_mb")
    public Integer minMemoryMb;

    /**
     * The most memory, in MiB, a checkpoint can restore. A bigger sandbox
     * still runs, but cannot come back from a passivation or a move.
     * {@code null} when the runtime has no such limit.
     */
    @JsonProperty("max_checkpoint_memory_mb")
    public Integer maxCheckpointMemoryMb;
}
