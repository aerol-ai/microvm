package ai.aerol.microvm.model;

/** The confidential part of a sandbox, as {@code get} shows it. */
public class SandboxConfidential {
    /** The profile of the node the sandbox runs on: {@code "sealed"} or {@code "open"}. */
    public String profile;
    /** The create gave the guest a sealed env ({@link ConfidentialOptions#setEnv}). */
    public boolean sealedEnv;
    /**
     * The sealed env's digest, {@code "sha256:<hex>"} of the box: the guest
     * measures it, and the server keeps it, never the env. Null without one.
     */
    public String envDigest;

    /** See {@link #sealedEnv}. */
    public boolean isSealedEnv() {
        return sealedEnv;
    }

    /** See {@link #envDigest}. */
    public String getEnvDigest() {
        return envDigest;
    }

    public SandboxConfidential copy() {
        SandboxConfidential c = new SandboxConfidential();
        c.profile = profile;
        c.sealedEnv = sealedEnv;
        c.envDigest = envDigest;
        return c;
    }
}
