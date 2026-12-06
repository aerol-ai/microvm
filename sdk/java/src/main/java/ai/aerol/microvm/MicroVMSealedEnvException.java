package ai.aerol.microvm;

/**
 * The SDK would not seal a confidential create's env
 * ({@code ConfidentialOptions.setEnv}), so it did not send the create. The
 * env, the env key, the image or the profile is wrong for a sealed env, or
 * the server names another env key than the one you pinned. The message
 * starts with {@code "sealed env: "} and says which; it never quotes an env
 * name or value, as a value can be a secret.
 *
 * <p>It extends {@link MicroVMException}, like every error this SDK throws,
 * so a {@code catch (MicroVMException e)} still catches it.
 */
public class MicroVMSealedEnvException extends MicroVMException {
    private static final long serialVersionUID = 1L;

    public MicroVMSealedEnvException(String message) {
        super(message);
    }

    public MicroVMSealedEnvException(String message, Throwable cause) {
        super(message, cause);
    }
}
