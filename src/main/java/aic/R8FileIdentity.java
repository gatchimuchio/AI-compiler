package aic;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.List;
import java.util.Locale;

/** Actual filesystem identity. Windows OpenJDK 17 NIO does not expose fileKey. */
final class R8FileIdentity {
    private static final LinkOption NOFOLLOW = LinkOption.NOFOLLOW_LINKS;
    private static R8WindowsFileIdentity windows;

    private R8FileIdentity() {}

    private static boolean isWindows() {
        return System.getProperty("os.name", "").toLowerCase(Locale.ROOT).startsWith("windows");
    }

    /** Trusted host supervisor supplies its independently pinned system DLL. */
    static synchronized void bindWindows(Path kernel, String expectedSha256) {
        if (!isWindows()) throw new AicException("E_PROFILE_UNKNOWN", "Win32 file identity on non-Windows host");
        if (windows != null) {
            windows.requireBinding(kernel, expectedSha256);
            return;
        }
        try {
            windows = new R8WindowsFileIdentity(kernel, expectedSha256);
        } catch (LinkageError e) {
            throw new AicException("E_ENFORCEMENT_UNAVAILABLE", "Qualified Windows Java 17 FFM file identity unavailable");
        }
    }

    private static synchronized R8WindowsFileIdentity windows() {
        if (windows == null) throw new AicException("E_ENFORCEMENT_UNAVAILABLE", "Pinned Win32 filesystem binding unavailable");
        return windows;
    }

    static String identity(Path path) {
        try {
            BasicFileAttributes attributes = Files.readAttributes(path,BasicFileAttributes.class,NOFOLLOW);
            if (attributes.isSymbolicLink() || attributes.isOther() || !path.equals(path.toRealPath())) {
                throw new AicException("E_PERMISSION", "File identity contains an alias or reparse point");
            }
            if (isWindows()) {
                return Archive.sha256(Json.bytes(List.of("Win32-file-id-v1",windows().identity(path),
                        Files.getOwner(path,NOFOLLOW).getName())));
            }
            Object key=attributes.fileKey();
            if (key==null) throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual filesystem identity unavailable");
            var store=Files.getFileStore(path);
            return Archive.sha256(Json.bytes(List.of(store.name(),store.type(),Files.getOwner(path,NOFOLLOW).getName(),key.toString())));
        } catch (IOException | UnsupportedOperationException e) {
            throw new AicException("E_ENFORCEMENT_UNAVAILABLE", "Cannot observe filesystem identity");
        }
    }

    static boolean sameVolume(Path first, Path second) {
        if (isWindows()) return windows().volume(first).equals(windows().volume(second));
        try { return Files.getFileStore(first).equals(Files.getFileStore(second)); }
        catch (IOException e) { throw new AicException("E_ENFORCEMENT_UNAVAILABLE", "Cannot observe publication volume"); }
    }

    static R8WindowsFileIdentity.PinnedImage pinWindowsExecutable(Path path,String sha256,long maximumBytes) throws IOException {
        if (!isWindows()) throw new IOException("Windows executable custody unavailable");
        return windows().pinImage(path,sha256,maximumBytes);
    }

    static InputStream openRead(Path path) throws IOException {
        return isWindows() ? windows().openRead(path) : Files.newInputStream(path,StandardOpenOption.READ,NOFOLLOW);
    }

    static byte[] read(Path path, long maximumBytes) {
        BasicFileAttributes before=Archive.fileAttributes(path);
        if (maximumBytes < 0 || before.size()>maximumBytes || maximumBytes>Integer.MAX_VALUE-8L) {
            throw new AicException("E_LIMIT", "Artifact exceeds actual read bound");
        }
        String expected=identity(path);
        ByteArrayOutputStream result=new ByteArrayOutputStream((int)Math.min(before.size(),8192));
        byte[] buffer=new byte[8192];
        try (InputStream in=openRead(path)) {
            if (!expected.equals(identity(path))) throw new AicException("E_ARTIFACT_CONFLICT", "File changed during open");
            while (true) {
                int count=in.read(buffer,0,(int)Math.min(buffer.length,maximumBytes-result.size()+1));
                if (count<0) break;
                if (count==0) throw new IOException("Read made no progress");
                if (count>maximumBytes-result.size()) throw new AicException("E_LIMIT","Artifact read exceeded bound");
                result.write(buffer,0,count);
            }
        } catch (IOException e) {
            throw new AicException("E_INPUT", "Bounded artifact read failed");
        }
        BasicFileAttributes after=Archive.fileAttributes(path);
        if (!expected.equals(identity(path)) || before.size()!=after.size() || after.size()!=result.size()
                || !before.lastModifiedTime().equals(after.lastModifiedTime())) {
            throw new AicException("E_ARTIFACT_CONFLICT", "Artifact identity changed during bounded read");
        }
        return result.toByteArray();
    }
}
