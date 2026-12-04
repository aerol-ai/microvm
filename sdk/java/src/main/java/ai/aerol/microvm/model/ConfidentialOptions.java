package ai.aerol.microvm.model;

import com.fasterxml.jackson.annotation.JsonInclude;

/**
 * Asks for a confidential sandbox ({@link CreateOptions#setConfidential}): a
 * Firecracker VM on an AWS Nitro node set up for confidential work. An empty
 * {@code new ConfidentialOptions()} takes any profile. The image must be named
 * by digest, and plain {@code env} is refused.
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public class ConfidentialOptions {
    private String profile;

    /**
     * {@code "sealed"} (the host can run nothing in the sandbox and read
     * nothing from it) or {@code "open"} (commands and files work as on any
     * sandbox). Null takes either.
     */
    public String getProfile() {
        return profile;
    }

    public ConfidentialOptions setProfile(String profile) {
        this.profile = profile;
        return this;
    }
}
