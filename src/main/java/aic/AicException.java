package aic;

import java.util.List;

public final class AicException extends RuntimeException {
    final String code;
    final int line;
    final int column;
    NativeInvocation nativeInvocation;

    record NativeInvocation(List<String> argv, boolean started, Integer exitValue, byte[] stdout, byte[] stderr) {}

    AicException(String code, String message) {
        this(code, message, 0, 0);
    }

    AicException(String code, String message, int line, int column) {
        super(message);
        this.code = code;
        this.line = line;
        this.column = column;
    }

    String diagnostic() {
        return "error[" + code + "]" + (line > 0 && column > 0 ? " at " + line + ":" + column : "")
                + ": " + getMessage();
    }

    AicException withNativeInvocation(List<String> argv, boolean started, Integer exitValue, byte[] stdout, byte[] stderr) {
        nativeInvocation = new NativeInvocation(List.copyOf(argv), started, exitValue, stdout, stderr);
        return this;
    }

    public String code() { return code; }
    public int line() { return line; }
    public int column() { return column; }
}
