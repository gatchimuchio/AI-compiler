package aic;

import java.util.Map;

/** Opaque, target-native identity for a file reached through an admitted root. */
interface R8RootedFileIdentity {
    boolean regular();
    boolean sameFile(R8RootedFileIdentity other);
    Map<String, Object> wire();
}
