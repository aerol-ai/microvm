package ai.aerol.microvm.model;

import java.nio.charset.StandardCharsets;
import java.util.Map;

import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.annotation.JsonInclude;

/**
 * Asks for a confidential sandbox ({@link CreateOptions#setConfidential}): a
 * Firecracker VM on an AWS Nitro node set up for confidential work. An empty
 * {@code new ConfidentialOptions()} takes any profile. The image must be named
 * by digest, and plain {@code env} is refused: pass it with {@link #setEnv}
 * and {@link #setEnvKey(String)} instead, and the SDK seals it.
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public class ConfidentialOptions {
    private String profile;
    // The plain env and the env key stay in this process: create sends only
    // the box it seals from them (confidential.sealed_env).
    @JsonIgnore
    private Map<String, String> env;
    @JsonIgnore
    private byte[] envKey;

    /**
     * {@code "sealed"} (the host can run nothing in the sandbox and read
     * nothing from it) or {@code "open"} (commands and files work as on any
     * sandbox). Null takes either; with {@link #setEnv} it means
     * {@code "sealed"}.
     */
    public String getProfile() {
        return profile;
    }

    public ConfidentialOptions setProfile(String profile) {
        this.profile = profile;
        return this;
    }

    /** The env to seal, as given to {@link #setEnv}; null when none. */
    @JsonIgnore
    public Map<String, String> getEnv() {
        return env;
    }

    /**
     * The sandbox's env, sealed. {@code MicroVMClient.create} seals it in
     * this process to the customer's KMS env key ({@link #setEnvKey(String)},
     * which it needs too) and sends only the sealed box. Only the sandbox's
     * measured guest can open it, with KMS: no AerolVM server or node can,
     * and the plain names and values never leave this process.
     *
     * <p>The box is sealed for this create's image, which must be named by
     * its digest ({@code repo@sha256:...}), its {@code containerCommand},
     * the {@code "sealed"} profile and the owner the server names. Plain
     * {@link CreateOptions#env} on the same create is refused. Each
     * {@code create} call seals anew, so a second call with your own
     * {@link CreateOptions#idempotencyKey} gets {@code idempotency_key_reused}:
     * get the sandbox instead. The automatic retries of one call resend the
     * same box.
     *
     * <p>1 to 1024 names. A name may not be empty or hold {@code '='} or NUL,
     * a value may not hold NUL, and names that start with {@code SB_} or
     * {@code AEROLVM_} (any case) are AerolVM's own.
     */
    public ConfidentialOptions setEnv(Map<String, String> env) {
        this.env = env;
        return this;
    }

    /** A copy of the env key as given to a {@code setEnvKey}; null when none. */
    @JsonIgnore
    public byte[] getEnvKey() {
        return envKey == null ? null : envKey.clone();
    }

    /**
     * The env key's public key, which {@link #setEnv} seals to: the base64
     * text {@code aws kms get-public-key --key-id <env key> --query PublicKey
     * --output text} prints, or a PEM {@code PUBLIC KEY} block. The key is an
     * ECC_NIST_P256 KMS key for key agreement.
     *
     * <p>It is a pin: the SDK seals only to this key. It still reads the
     * server's env key ({@code GET /v1/confidential}) for its ARN and the
     * owner, and refuses the create when the server names another key.
     */
    public ConfidentialOptions setEnvKey(String envKey) {
        this.envKey = envKey == null ? null : envKey.getBytes(StandardCharsets.UTF_8);
        return this;
    }

    /**
     * {@link #setEnvKey(String)} for bytes: the public key's DER
     * (SubjectPublicKeyInfo, as KMS GetPublicKey returns it), or the base64
     * or PEM text's bytes. The array is copied.
     */
    public ConfidentialOptions setEnvKey(byte[] envKey) {
        this.envKey = envKey == null ? null : envKey.clone();
        return this;
    }
}
