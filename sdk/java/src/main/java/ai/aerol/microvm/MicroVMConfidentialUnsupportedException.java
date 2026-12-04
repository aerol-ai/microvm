package ai.aerol.microvm;

/**
 * A create asked for {@code confidential}, but the server has no
 * {@code GET /v1/confidential}: it is too old to know the option. Such a
 * server would drop it and make an ordinary sandbox, so the SDK does not send
 * the create. Upgrade sandboxd first.
 */
public class MicroVMConfidentialUnsupportedException extends MicroVMException {
    private static final long serialVersionUID = 1L;

    public MicroVMConfidentialUnsupportedException() {
        super("this server does not support confidential sandboxes; upgrade sandboxd before you ask for one");
    }
}
