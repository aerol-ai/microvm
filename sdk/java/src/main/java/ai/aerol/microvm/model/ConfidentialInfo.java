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
}
