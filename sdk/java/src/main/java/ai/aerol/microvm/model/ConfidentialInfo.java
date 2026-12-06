package ai.aerol.microvm.model;

import java.util.ArrayList;
import java.util.List;

/**
 * The body of {@code GET /v1/confidential}, from
 * {@code MicroVMClient.confidentialInfo()}. It never names a node.
 */
public class ConfidentialInfo {
    /** A node that can run a confidential sandbox is up now. */
    public boolean available;
    /** The profiles a create can ask for now, sorted. Never null. */
    public List<String> profiles = new ArrayList<>();
    /**
     * The env key a sealed env is sealed to, when a node that takes creates
     * opens sealed env; null otherwise.
     */
    public ConfidentialEnvKey envKey;
    /**
     * The caller's owner as a confidential guest measures it, which a sealed
     * env's box must name: {@code ""} for an operator. Never null.
     */
    public String owner = "";

    /** See {@link #envKey}. */
    public ConfidentialEnvKey getEnvKey() {
        return envKey;
    }

    /** See {@link #owner}. */
    public String getOwner() {
        return owner;
    }
}
