package aic;

public final class AicException extends RuntimeException {
    final String code;
    final int line;
    final int column;
    NativeStreams nativeStreams;

    record NativeStreams(byte[] stdout, byte[] stderr) {}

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

    AicException withNativeStreams(byte[] stdout, byte[] stderr) {
        nativeStreams = new NativeStreams(stdout, stderr);
        return this;
    }

    public String code() { return code; }
    public int line() { return line; }
    public int column() { return column; }
}
