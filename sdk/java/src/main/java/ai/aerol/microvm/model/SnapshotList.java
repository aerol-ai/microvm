package ai.aerol.microvm.model;

import java.util.ArrayList;
import java.util.List;

import com.fasterxml.jackson.annotation.JsonProperty;

/** One name-ordered page of snapshots from {@code listSnapshots}. */
public class SnapshotList {
    public List<SandboxSnapshot> snapshots = new ArrayList<>();

    /** True when more snapshots remain after this page. */
    @JsonProperty("has_more")
    public boolean hasMore;

    /**
     * True when this page may be missing some of your snapshots. Most often a
     * cluster node that holds some of them did not answer: list again with
     * the same startingAfter. The server leaves it out when the page is complete, so
     * absent reads as false.
     */
    @JsonProperty("partial")
    public boolean partial;
}
