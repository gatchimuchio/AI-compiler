package aic;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.math.BigDecimal;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.Map;

/** Resource-reserved acquisition of exact input bytes before interpretation. */
final class R8Inputs {
    record Acquired(byte[] bytes, String sha256, String sourceKind, Path path, String fileIdentity) {
        Acquired { bytes = bytes.clone(); }
        @Override public byte[] bytes() { return bytes.clone(); }
    }

    private R8Inputs() {}

    static Acquired file(R8Policy.Grant grant, R8Budget budget, Path input) {
        requireMatchingBudget(grant,budget);
        requireSeekability(budget,"SEEKABLE");
        grant.require(R8Policy.Action.READ_INPUT);
        Path path = grant.requireRoot(R8Policy.RootAccess.READ_ONLY,input,true);
        BasicFileAttributes before = Archive.fileAttributes(path);
        String identity = R8Policy.stableFileIdentity(path);
        long cap = cap(budget);
        if (before.size() > cap) throw new AicException("E_LIMIT", "Input file exceeds admitted bytes");
        R8Budget.Reservation bytes = budget.reserve(Map.of("aggregate_input_bytes",cap,"io_bytes",cap),BigDecimal.ZERO);
        R8Budget.FileReservation entry;
        try {
            entry = budget.reserveFileEntries(grant.coveringRootIdentities(R8Policy.RootAccess.READ_ONLY,path,true),1);
        } catch (RuntimeException e) {
            budget.settle(bytes,R8Budget.Settlement.PROVEN_UNSENT,BigDecimal.ZERO);
            throw e;
        }
        boolean opened = false;
        boolean entrySettled = false;
        try {
            grant.require(R8Policy.Action.READ_INPUT);
            grant.requireRoot(R8Policy.RootAccess.READ_ONLY,path,true);
            try (InputStream stream = R8FileIdentity.openRead(path)) {
                opened = true;
                budget.consumeFileEntries(entry,1);
                budget.settleFileEntries(entry,R8Budget.Settlement.KNOWN_COMPLETE);
                entrySettled = true;
                if (!identity.equals(R8Policy.stableFileIdentity(path))) {
                    budget.settle(bytes,R8Budget.Settlement.PROVEN_UNSENT,BigDecimal.ZERO);
                    throw new AicException("E_ARTIFACT_CONFLICT", "Input identity changed during open");
                }
                byte[] data = readBounded(stream,cap,budget,bytes);
                BasicFileAttributes after = Archive.fileAttributes(path);
                if (!identity.equals(R8Policy.stableFileIdentity(path)) || before.size() != after.size()
                        || data.length != after.size() || !before.lastModifiedTime().equals(after.lastModifiedTime())) {
                    throw new AicException("E_ARTIFACT_CONFLICT", "Input changed during acquisition");
                }
                return new Acquired(data,Archive.sha256(data),"FILE",path,identity);
            }
        } catch (IOException e) {
            if (!opened) budget.settle(bytes,R8Budget.Settlement.PROVEN_UNSENT,BigDecimal.ZERO);
            if (!entrySettled) budget.settleFileEntries(entry,opened ? R8Budget.Settlement.UNKNOWN : R8Budget.Settlement.PROVEN_UNSENT);
            throw new AicException("E_INPUT", "Input file acquisition failed");
        } catch (AicException e) {
            if (!opened) budget.settle(bytes,R8Budget.Settlement.PROVEN_UNSENT,BigDecimal.ZERO);
            if (!entrySettled) budget.settleFileEntries(entry,opened ? R8Budget.Settlement.UNKNOWN : R8Budget.Settlement.PROVEN_UNSENT);
            throw e;
        }
    }

    static Acquired stream(R8Policy.Grant grant, R8Budget budget, InputStream input) {
        if (input == null) throw new AicException("E_INPUT", "Input stream is unavailable");
        requireMatchingBudget(grant,budget);
        requireSeekability(budget,"NON_SEEKABLE");
        grant.require(R8Policy.Action.READ_INPUT);
        long cap = cap(budget);
        R8Budget.Reservation bytes = budget.reserve(Map.of("aggregate_input_bytes",cap,"io_bytes",cap),BigDecimal.ZERO);
        R8Budget.Reservation object;
        try {
            object = budget.reserve(Map.of("total_file_count",1L),BigDecimal.ZERO);
        } catch (RuntimeException e) {
            budget.settle(bytes,R8Budget.Settlement.PROVEN_UNSENT,BigDecimal.ZERO);
            throw e;
        }
        try {
            grant.require(R8Policy.Action.READ_INPUT);
        } catch (AicException e) {
            budget.settle(bytes,R8Budget.Settlement.PROVEN_UNSENT,BigDecimal.ZERO);
            budget.settle(object,R8Budget.Settlement.PROVEN_UNSENT,BigDecimal.ZERO);
            throw e;
        }
        budget.consume(object,"total_file_count",1);
        budget.settle(object,R8Budget.Settlement.KNOWN_COMPLETE,BigDecimal.ZERO);
        byte[] data = readBounded(input,cap,budget,bytes);
        return new Acquired(data,Archive.sha256(data),"STREAM",null,null);
    }

    private static long cap(R8Budget budget) {
        return Math.min(budget.profile().streamCap(),
                Math.min(budget.profile().cap("per_file_bytes"),
                        Math.min(budget.remaining("aggregate_input_bytes"),budget.remaining("io_bytes"))));
    }

    private static byte[] readBounded(InputStream input, long cap, R8Budget budget, R8Budget.Reservation reservation) {
        ByteArrayOutputStream output = new ByteArrayOutputStream((int)Math.min(cap,8192));
        byte[] buffer = new byte[8192];
        long observed = 0;
        try {
            while (true) {
                int length = (int)Math.min(buffer.length,cap-observed+1);
                int count = input.read(buffer,0,length);
                if (count < 0) break;
                if (count == 0) throw new IOException("Bounded input made no progress");
                observed += count;
                if (observed > cap) {
                    try {
                        try { budget.observeConsumption(reservation,"aggregate_input_bytes",observed); }
                        finally { budget.observeConsumption(reservation,"io_bytes",observed); }
                    }
                    finally { budget.settle(reservation,R8Budget.Settlement.KNOWN_COMPLETE,BigDecimal.ZERO); }
                    throw new AicException("E_LIMIT","Input stream exceeds admitted bytes");
                }
                output.write(buffer,0,count);
            }
        } catch (IOException e) {
            try {
                budget.observeConsumption(reservation,"aggregate_input_bytes",observed);
                budget.observeConsumption(reservation,"io_bytes",observed);
            }finally {budget.settle(reservation,R8Budget.Settlement.UNKNOWN,null);}
            throw new AicException("E_INPUT","Bounded input read failed");
        }
        budget.consume(reservation,"aggregate_input_bytes",observed);
        budget.consume(reservation,"io_bytes",observed);
        budget.settle(reservation,R8Budget.Settlement.KNOWN_COMPLETE,BigDecimal.ZERO);
        return output.toByteArray();
    }

    private static void requireSeekability(R8Budget budget,String actual) {
        String selected=budget.profile().streamSeekability();
        if (!selected.equals(actual) && !selected.equals("EITHER")) {
            throw new AicException("E_INPUT","Actual input stream does not match approved seekability");
        }
    }

    private static void requireMatchingBudget(R8Policy.Grant grant,R8Budget budget) {
        if (grant.profile() != budget.profile()) throw new AicException("E_PERMISSION","Input budget differs from approved profile");
    }
}
