package aic;

import static aic.Archive.known;
import static aic.Archive.unknown;
import static aic.Json.obj;

import java.util.List;
import java.util.Map;

/** Separates logical attempts from physical sends and retains indeterminate reservations. */
final class ModelBudget {
    private final long maxAttempts;
    private final long maxCalls;
    private long attempts;
    private long calls;
    private long indeterminate;
    private Attempt active;

    ModelBudget(long maxAttempts, long maxCalls) {
        this.maxAttempts = maxAttempts;
        this.maxCalls = maxCalls;
    }

    boolean canBegin(int reservations) {
        return active == null && attempts < maxAttempts && reservations <= maxCalls - calls - indeterminate;
    }

    Attempt begin(int reservations) {
        if (!canBegin(reservations)) throw new IllegalStateException("model reservation exceeded");
        attempts++;
        active = new Attempt(reservations == 0 ? List.of() : List.of(new Call("INPUT_TOKEN_COUNT"), new Call("GENERATION")));
        return active;
    }

    Map<String, Object> finish(Attempt attempt) {
        if (attempt != active) throw new IllegalStateException("model reservation is not active");
        int started = 0;
        int unknownCount = 0;
        for (Call call : attempt.calls) {
            switch (call.stop()) {
                case "STARTED" -> started++;
                case "UNKNOWN" -> unknownCount++;
                default -> { }
            }
        }
        int reserved = attempt.calls.size();
        calls += started;
        indeterminate += unknownCount;
        active = null;
        return obj("logical_attempts_used", Wire.u64(attempts), "logical_attempts_limit", Wire.u64(maxAttempts),
                "http_send_limit", Wire.u64(maxCalls), "http_slots_reserved", Wire.u64(reserved),
                "http_starts_observed", Wire.u64(started), "http_slots_unknown", Wire.u64(unknownCount),
                "http_slots_returned", Wire.u64(reserved - started - unknownCount),
                "http_starts_observed_total", Wire.u64(calls), "http_slots_unknown_total", Wire.u64(indeterminate),
                "http_slots_remaining", Wire.u64(maxCalls - calls - indeterminate),
                "http_requests", attempt.calls.stream().map(Call::observation).toList());
    }

    static final class Attempt {
        private final List<Call> calls;

        Attempt(List<Call> calls) { this.calls = calls; }

        Call tokenCount() { return calls.get(0); }
        Call generation() { return calls.get(1); }
    }

    static final class Call {
        private final String purpose;
        private String start = "RESERVED";
        private boolean dispatching;
        private boolean closed;
        private Integer httpStatus;
        private String requestId;
        private Long inputTokens;

        Call(String purpose) { this.purpose = purpose; }

        synchronized void dispatch() { dispatching = true; }

        synchronized boolean beginBody() {
            if (closed) return false;
            start = "STARTED";
            return true;
        }

        synchronized void response(int status, String id) {
            if (closed) return;
            start = "STARTED";
            httpStatus = status;
            requestId = id;
        }

        synchronized String requestId() { return requestId; }
        synchronized Integer httpStatus() { return httpStatus; }
        synchronized Long inputTokens() { return inputTokens; }
        synchronized void recordInputTokens(long count) { inputTokens = count; }

        synchronized String stop() {
            if ("RESERVED".equals(start)) start = dispatching ? "UNKNOWN" : "RETURNED";
            closed = true;
            return start;
        }

        synchronized Map<String, Object> observation() {
            return obj("purpose", purpose, "send_start", start,
                    "http_status", httpStatus == null ? unknown("provider response headers were not obtained") : known(Wire.u64(httpStatus)),
                    "http_request_id", requestId == null ? unknown("provider request id was not obtained") : known(requestId));
        }
    }
}
