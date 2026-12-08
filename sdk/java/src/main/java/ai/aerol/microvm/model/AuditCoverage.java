package ai.aerol.microvm.model;

import java.util.ArrayList;
import java.util.List;

/**
 * Which nodes answered an audit read. {@code partial} is true when the page
 * may lack records: {@code missing} nodes did not answer this time (ask
 * again), and {@code removed} nodes left the cluster for good, so their
 * records are only in the audit export ({@code hint} says how to search it).
 */
public class AuditCoverage {
    public List<String> answered = new ArrayList<>();
    public List<String> missing = new ArrayList<>();
    public List<String> removed = new ArrayList<>();
    /** How to read the removed nodes' records; null when none was removed. */
    public String hint;
    public boolean partial;
}
