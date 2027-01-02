package aic;

import aic.R8Product.Target;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;

/** Emits the bounded COFF short-import object form consumed by the native PE linker. */
final class R8CoffShortImport {
    private R8CoffShortImport() { }

    static byte[] namedFunction(Target target, String publicName, String dllName, String importedName) {
        return named(target, 0, publicName, dllName, importedName);
    }

    static byte[] namedData(Target target, String publicName, String dllName, String importedName) {
        return named(target, 1, publicName, dllName, importedName);
    }

    private static byte[] named(Target target, int importType, String publicName, String dllName, String importedName) {
        require(target == Target.T_WX || target == Target.T_WA, "COFF short import requires a Windows target");
        require(importType == 0 || importType == 1, "Unsupported COFF short import type");
        byte[] name = ascii(publicName), dll = ascii(dllName), imported = ascii(importedName);
        long size = (long) name.length + 1 + dll.length + 1 + imported.length + 1;
        require(size <= 0xffff_ffffL, "COFF short import string extent exceeds u32");
        ByteArrayOutputStream data = new ByteArrayOutputStream(Math.toIntExact(size));
        cstring(data, name); cstring(data, dll); cstring(data, imported);
        byte[] strings = data.toByteArray();
        ByteBuffer result = ByteBuffer.allocate(Math.addExact(20, strings.length)).order(ByteOrder.LITTLE_ENDIAN);
        result.putShort((short) 0).putShort((short) 0xffff).putShort((short) 0)
                .putShort((short) (target == Target.T_WX ? 0x8664 : 0xaa64))
                .putInt(0).putInt(strings.length).putShort((short) 0).putShort((short) ((1 << 2) | importType)).put(strings);
        return result.array();
    }

    private static byte[] ascii(String value) {
        require(value != null && !value.isBlank() && value.codePoints().allMatch(c -> c > 0 && c < 0x80 && !Character.isISOControl(c)),
                "COFF short import requires a nonempty printable ASCII value");
        return value.getBytes(StandardCharsets.US_ASCII);
    }

    private static void cstring(ByteArrayOutputStream out, byte[] value) {
        out.writeBytes(value); out.write(0);
    }

    private static void require(boolean condition, String message) {
        if (!condition) throw new AicException("E_LINK", message);
    }
}
