package ai.aerol.microvm;

import java.time.Duration;

/**
 * HTTP 409 with code {@code confidential_unavailable}: a create with
 * {@code confidential} that no node can run now. None runs confidential
 * sandboxes, or none runs the profile asked for; the message says which. It
 * extends {@link MicroVMConflictException}, so a {@code catch} of that still
 * catches it.
 */
public class MicroVMConfidentialUnavailableException extends MicroVMConflictException {
    private static final long serialVersionUID = 1L;

    /** The server's code for this error. */
    public static final String CODE = "confidential_unavailable";

    public MicroVMConfidentialUnavailableException(int statusCode, String code, String message, Duration retryAfter) {
        super(statusCode, code, message, retryAfter);
    }
}
