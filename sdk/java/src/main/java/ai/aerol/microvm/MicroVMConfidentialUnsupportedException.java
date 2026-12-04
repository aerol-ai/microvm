package ai.aerol.microvm;

/**
 * A create asked for {@code confidential}, but the option did not reach a
 * server that knows it. Upgrade sandboxd first.
 *
 * <p>Either the server has no {@code GET /v1/confidential}, so it would drop
 * the option and make an ordinary sandbox; then the SDK does not send the
 * create. Or the create came back as an ordinary sandbox: behind a load
 * balancer the check can reach an upgraded server while the create reaches
 * an older one. Then {@link #getSandboxId()} names that sandbox. The SDK
 * deletes it; when the delete fails, {@link #getCause()} holds why, and you
 * should delete the sandbox yourself.
 */
public class MicroVMConfidentialUnsupportedException extends MicroVMException {
    private static final long serialVersionUID = 1L;

    private static final String MESSAGE =
        "this server does not support confidential sandboxes; upgrade sandboxd before you ask for one";

    private final String sandboxId;

    public MicroVMConfidentialUnsupportedException() {
        super(MESSAGE);
        this.sandboxId = "";
    }

    /**
     * A create that came back as an ordinary sandbox. {@code reason} says
     * how; {@code deleteError} is null when the sandbox was deleted.
     */
    public MicroVMConfidentialUnsupportedException(String sandboxId, String reason, RuntimeException deleteError) {
        super(MESSAGE + ": sandbox " + sandboxId + " " + reason
            + ": a server or node on the way does not know the option. "
            + (deleteError == null
                ? "It was deleted."
                : "Deleting it failed (" + deleteError.getMessage() + "); delete it yourself."),
            deleteError);
        this.sandboxId = sandboxId == null ? "" : sandboxId;
    }

    /** The sandbox a create made without {@code confidential}, or "" when the create was not sent. */
    public String getSandboxId() {
        return sandboxId;
    }
}
