package ai.aerol.microvm;

/**
 * A create asked for {@code confidential}, but the option did not reach a
 * server that knows it. Upgrade sandboxd first.
 *
 * <p>Either the server has no {@code GET /v1/confidential}, so it would drop
 * the option and make an ordinary sandbox; then the SDK does not send the
 * create. Or the create came back as an ordinary sandbox: behind a load
 * balancer the check can reach an upgraded server while the create reaches
 * an older one. Then {@link #getSandboxId()} names that sandbox. When the
 * SDK made the create's idempotency key, it deletes the sandbox; when the
 * delete fails, {@link #getCause()} holds why, and you should delete the
 * sandbox yourself. When the create used your own idempotency key, the
 * sandbox may be one an earlier call made, so the SDK leaves it alone and
 * the message says so: check it, and delete it if it should not run.
 */
public class MicroVMConfidentialUnsupportedException extends MicroVMException {
    private static final long serialVersionUID = 1L;

    private static final String MESSAGE =
        "this server does not support confidential sandboxes; upgrade sandboxd before you ask for one";

    private static final String NOT_DELETED = "It was not deleted: this create used your own idempotency key, "
        + "so an earlier call may have made it; check it, and delete it if it should not run.";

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
        this(sandboxId, reason, deleteError == null
                ? "It was deleted."
                : "Deleting it failed (" + deleteError.getMessage() + "); delete it yourself.",
            deleteError);
    }

    private MicroVMConfidentialUnsupportedException(String sandboxId, String reason, String outcome, RuntimeException cause) {
        super(MESSAGE + ": sandbox " + sandboxId + " " + reason
            + ": a server or node on the way does not know the option. " + outcome, cause);
        this.sandboxId = sandboxId == null ? "" : sandboxId;
    }

    /**
     * A create under the caller's own idempotency key that came back as an
     * ordinary sandbox. The answer does not say whether the server made the
     * sandbox now or replayed one an earlier call made, so it is not deleted.
     */
    static MicroVMConfidentialUnsupportedException notDeleted(String sandboxId, String reason) {
        return new MicroVMConfidentialUnsupportedException(sandboxId, reason, NOT_DELETED, null);
    }

    /** The sandbox a create made without {@code confidential}, or "" when the create was not sent. */
    public String getSandboxId() {
        return sandboxId;
    }
}
