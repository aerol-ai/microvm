package ai.aerol.microvm.model;

/** The confidential part of a sandbox, as {@code get} shows it. */
public class SandboxConfidential {
    /** The profile of the node the sandbox runs on: {@code "sealed"} or {@code "open"}. */
    public String profile;

    public SandboxConfidential copy() {
        SandboxConfidential c = new SandboxConfidential();
        c.profile = profile;
        return c;
    }
}
