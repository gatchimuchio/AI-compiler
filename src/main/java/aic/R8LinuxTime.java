package aic;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

/** Linux JDK17 clock selection. /proc/uptime is the kernel boot-time clock
 * truncated to centiseconds, not wall time or the Java monotonic clock.
 * Linux fs/proc/uptime.c obtains ktime_get_boottime_ts64 and applies the
 * current time-namespace offset, so verify namespace and retain precision. */
final class R8LinuxTime {
    private static final Path PROC = Path.of("/proc");
    private static final long QUANTUM = 10_000_000L;
    private R8LinuxTime() {}

    static long now(boolean nativeClock) throws Exception {
        if (nativeClock) return R8LinuxClock.boottime();
        if (!Files.getFileStore(PROC).type().equals("proc")
                || !Files.readSymbolicLink(PROC.resolve("self/ns/time"))
                        .equals(Files.readSymbolicLink(PROC.resolve("1/ns/time"))))
            throw new IOException("actual proc boot-time namespace not established");
        String value = Files.readString(PROC.resolve("uptime")).trim().split("\\s+")[0];
        if (!value.matches("[0-9]+[.][0-9]{2}"))
            throw new IOException("unknown proc uptime unit or precision");
        String[] parts = value.split("[.]");
        return Math.addExact(Math.multiplyExact(Long.parseLong(parts[0]), 1_000_000_000L),
                Math.multiplyExact(Long.parseLong(parts[1]), QUANTUM));
    }

    static long elapsedUpper(boolean nativeClock, long start, long end) {
        if (end < start) throw new IllegalArgumentException("boot clock regressed");
        // A floor timestamp denotes [value,value+quantum); use an upper
        // duration bound before accepting a stop/sweep/gap deadline.
        return Math.addExact(end - start, nativeClock ? 0L : QUANTUM - 1L);
    }
}
