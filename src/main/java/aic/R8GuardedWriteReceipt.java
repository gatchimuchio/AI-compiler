package aic;

import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/** Actual per-slot metered write observation from the trusted host/effect broker.
 * An ordinary file length is never a replacement for its cumulative counters. */
record R8GuardedWriteReceipt(String runId, String operationId, String actionId, String leaseId,
                            String slotId, Path path, String fileEntryIdentity, Long allocatedBytes,
                            long physicalWriteOperations, long physicalWriteBytes, long cumulativeCreatedEntries,
                            Long finalFileBytes, String finalFileSha256,
                            State state, String producerGuardIdentity, String observationId) {
    enum State { KNOWN_COMPLETE, KNOWN_PARTIAL, UNKNOWN }

    R8GuardedWriteReceipt {
        for (String v : new String[]{runId,operationId,actionId,leaseId,slotId,producerGuardIdentity,observationId})
            if(v==null||v.isBlank())throw new IllegalArgumentException("incomplete guarded write identity");
        Objects.requireNonNull(path);Objects.requireNonNull(state);
        if(!path.isAbsolute()||!path.equals(path.normalize())||physicalWriteOperations<0||physicalWriteBytes<0
                ||cumulativeCreatedEntries<0
                ||allocatedBytes!=null&&allocatedBytes<0
                ||finalFileBytes!=null&&finalFileBytes<0
                ||(finalFileBytes==null)!=(finalFileSha256==null)
                ||finalFileSha256!=null&&!finalFileSha256.matches("[0-9a-f]{64}"))
            throw new IllegalArgumentException("invalid guarded write observation");
        if(state!=State.UNKNOWN&&(fileEntryIdentity==null||fileEntryIdentity.isBlank()))
            throw new IllegalArgumentException("observed file entry identity required");
        if(state==State.KNOWN_COMPLETE&&(finalFileBytes==null||finalFileSha256==null||cumulativeCreatedEntries<1))
            throw new IllegalArgumentException("known completion requires exact observed file bytes/hash");
        // The final extent may be smaller than the cumulative writes, and
        // sparse/layout operations may make it larger. Never derive either
        // cumulative counter from the final extent.
    }

    Map<String,Object> evidence() {
        Map<String,Object> e=new LinkedHashMap<>();
        e.put("runId",runId);e.put("operationId",operationId);e.put("actionId",actionId);e.put("leaseId",leaseId);
        e.put("slotId",slotId);e.put("path",path.toString());e.put("fileEntryIdentity",fileEntryIdentity);
        e.put("allocatedBytes",allocatedBytes);e.put("physicalWriteOperations",physicalWriteOperations);
        e.put("physicalWriteBytes",physicalWriteBytes);e.put("finalFileBytes",finalFileBytes);
        e.put("cumulativeCreatedEntries",cumulativeCreatedEntries);
        e.put("finalFileSha256",finalFileSha256);e.put("state",state.name());
        e.put("producerGuardIdentity",producerGuardIdentity);e.put("observationId",observationId);
        return e;
    }
}
