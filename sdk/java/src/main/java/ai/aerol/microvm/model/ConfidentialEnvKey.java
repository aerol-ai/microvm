package ai.aerol.microvm.model;

/** The customer's env key as {@code GET /v1/confidential} names it ({@link ConfidentialInfo#envKey}). */
public class ConfidentialEnvKey {
    /** The KMS key's ARN: a sealed env's box names it, and the guest asks it for the shared secret. */
    public String keyArn;
    /**
     * The key's public half as on the wire: base64 of a P-256
     * SubjectPublicKeyInfo in DER, as KMS GetPublicKey returns it.
     */
    public String publicKey;
    /** The box format the key seals: {@code "aerolvm-envbox/1"}. */
    public String alg;

    /** See {@link #keyArn}. */
    public String getKeyArn() {
        return keyArn;
    }

    /** See {@link #publicKey}. */
    public String getPublicKey() {
        return publicKey;
    }

    /** See {@link #alg}. */
    public String getAlg() {
        return alg;
    }
}
