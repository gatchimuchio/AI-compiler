package aic;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

/** Compatibility guard for the adopted AIC producer, not an ELF loader. */
final class NativeElf {
    private static final int PROGBITS = 1, SYMTAB = 2, STRTAB = 3, RELA = 4, DYNAMIC = 6,
            NOTE = 7, NOBITS = 8, REL = 9, DYNSYM = 11, INIT_ARRAY = 14,
            FINI_ARRAY = 15, PREINIT_ARRAY = 16, GROUP = 17, SYMTAB_SHNDX = 18;
    private static final int RESERVED_SECTION_INDEX = 0xff00, EXTENDED_SECTION_INDEX = 0xffff;
    private static final long WRITE = 1, ALLOC = 2, EXEC = 4, MERGE = 0x10,
            LINK_ORDER = 0x80, GROUP_FLAG = 0x200, TLS = 0x400,
            COMPRESSED = 0x800, EXCLUDE = 0x80000000L;

    private record Section(int name, int kind, long flags, long address, long offset,
                           long size, int link, int info, long alignment, long entrySize) {}
    private record Range(long start, long end) {}

    static void verify(byte[] bytes) {
        if (bytes.length > Native.MAX_OBJECT_BYTES)
            throw new AicException("E_LIMIT", "assembler object exceeds the object byte limit");
        ByteBuffer b = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
        if (bytes.length < 64 || bytes[0] != 0x7f || bytes[1] != 'E' || bytes[2] != 'L'
                || bytes[3] != 'F' || bytes[4] != 2 || bytes[5] != 1 || bytes[6] != 1
                || u16(b, 16) != 1 || u16(b, 18) != 62 || b.getInt(20) != 1 || u16(b, 52) != 64)
            throw new AicException("E_OUTPUT",
                    "assembler output is not an ELF64 little-endian x86-64 ET_REL object");

        if (b.getLong(24) != 0) throw unsupported("entry points are unsupported");
        if (b.getLong(32) != 0 || u16(b, 56) != 0)
            throw unsupported("program headers are unsupported");

        long sectionOffset = b.getLong(40);
        int count = u16(b, 60), namesIndex = u16(b, 62);
        if (sectionOffset < 64 || u16(b, 58) != 64 || count >= RESERVED_SECTION_INDEX)
            throw invalid("missing or invalid section header table");

        int table = range(b, sectionOffset, Math.max(1, count) * 64L);
        if (count == 0) {
            // Extended numbering carries the section count in the first header.
            long extendedCount = b.getLong(table + 32);
            if (b.getInt(table + 4) != 0 || extendedCount < RESERVED_SECTION_INDEX
                    || extendedCount > (b.limit() - table) / 64)
                throw invalid("invalid extended section header table");
            if (namesIndex == EXTENDED_SECTION_INDEX) {
                long extendedNamesIndex = u32(b, table + 40);
                if (extendedNamesIndex < RESERVED_SECTION_INDEX || extendedNamesIndex >= extendedCount)
                    throw invalid("extended section names index is out of range");
            } else if (namesIndex >= RESERVED_SECTION_INDEX) {
                throw invalid("reserved section names index");
            }
            throw unsupported("extended section numbering is unsupported");
        }
        if (namesIndex >= RESERVED_SECTION_INDEX)
            throw invalid("reserved section names index for ordinary numbering");
        for (int i = table; i < table + 64; i++)
            if (b.get(i) != 0) throw invalid("section zero must be empty for ordinary numbering");

        var sections = new ArrayList<Section>(count);
        var payloads = new ArrayList<Range>();
        for (int i = 0; i < count; i++) {
            int entry = table + i * 64;
            Section section = new Section(b.getInt(entry), b.getInt(entry + 4), b.getLong(entry + 8),
                    b.getLong(entry + 16), b.getLong(entry + 24), b.getLong(entry + 32),
                    b.getInt(entry + 40), b.getInt(entry + 44), b.getLong(entry + 48),
                    b.getLong(entry + 56));
            sections.add(section);
            if (section.kind() != 0) checkSection(b, section, payloads);
        }
        payloads.sort(Comparator.comparingLong(Range::start));
        for (int i = 1; i < payloads.size(); i++)
            if (payloads.get(i - 1).end() > payloads.get(i).start())
                throw invalid("section payloads overlap");

        if (namesIndex != 0) {
            Section names = section(sections, namesIndex, "section names index");
            checkStrings(b, names);
            for (Section section : sections) {
                if (section.kind() == 0) continue;
                int at = stringIndex(names, section.name());
                if ((section.flags() & EXEC) != 0 && nameAt(b, names, at, ".note.GNU-stack"))
                    throw unsupported("executable GNU-stack sections are unsupported");
            }
        }

        boolean tableSeen = false, entryFound = false;
        for (Section section : sections) {
            if (section.kind() != SYMTAB) continue;
            if ((section.flags() & COMPRESSED) != 0)
                throw unsupported("compressed symbol tables are unsupported");
            if (tableSeen || section.entrySize() != 24 || section.size() % 24 != 0)
                throw invalid("invalid symbol table layout");
            tableSeen = true;
            int begin = range(b, section.offset(), section.size());
            if (section.size() < 24) throw invalid("missing or invalid null symbol");
            for (int at = begin; at < begin + 24; at++)
                if (b.get(at) != 0) throw invalid("missing or invalid null symbol");

            int symbols = (int) section.size() / 24;
            int firstNonlocal = section.info();
            if (firstNonlocal <= 0 || firstNonlocal > symbols)
                throw invalid("invalid first non-local symbol index");
            Section strings = section(sections, section.link(), "symbol table string-table link");
            checkStrings(b, strings);
            for (int index = 0; index < symbols; index++) {
                int at = begin + index * 24;
                int info = Byte.toUnsignedInt(b.get(at + 4));
                int binding = info >>> 4;
                if ((binding == 0) != (index < firstNonlocal))
                    throw invalid("symbol binding disagrees with sh_info ordering");
                int name = stringIndex(strings, b.getInt(at));
                int target = u16(b, at + 6);
                if (index != 0 && target == 0) throw unsupported("undefined symbols are unsupported");
                if (target == 0xfff2 || (info & 15) == 5)
                    throw unsupported("common symbols are unsupported");
                if (target == EXTENDED_SECTION_INDEX)
                    throw invalid("extended symbol section index has no index table");
                if (target < RESERVED_SECTION_INDEX && target >= sections.size())
                    throw invalid("symbol section index is out of range");
                if (!nameAt(b, strings, name, "aic_main")) continue;
                if (entryFound || binding != 1 || (info & 15) != 2 || (b.get(at + 5) & 3) != 0)
                    throw unsupported("aic_main must be one global default-visible function");
                if (target == 0 || target >= RESERVED_SECTION_INDEX)
                    throw unsupported("aic_main must be defined in an ordinary section");
                Section code = sections.get(target);
                long value = b.getLong(at + 8), size = b.getLong(at + 16);
                if (code.kind() != PROGBITS || (code.flags() & (ALLOC | EXEC)) != (ALLOC | EXEC)
                        || (code.flags() & COMPRESSED) != 0 || size == 0)
                    throw unsupported("aic_main must occupy nonempty allocated executable code");
                if (size < 0 || size > code.size() || value < 0 || value > code.size() - size)
                    throw invalid("aic_main is outside allocated executable code");
                entryFound = true;
            }
        }
        if (!entryFound) throw unsupported("missing defined aic_main function");
    }

    private static void checkSection(ByteBuffer b, Section section, List<Range> payloads) {
        long flags = section.flags();
        int kind = section.kind();
        if ((flags & EXCLUDE) != 0) throw unsupported("excluded sections are unsupported");
        if ((flags & MERGE) != 0) throw unsupported("mergeable sections are unsupported");
        if ((flags & LINK_ORDER) != 0) throw unsupported("link-order sections are unsupported");
        if (kind == GROUP || (flags & GROUP_FLAG) != 0)
            throw unsupported("section groups are unsupported");
        if ((flags & TLS) != 0) throw unsupported("thread-local storage is unsupported");
        if (kind == INIT_ARRAY || kind == FINI_ARRAY || kind == PREINIT_ARRAY)
            throw unsupported("initialization and termination arrays are unsupported");
        if (section.size() != 0 && (flags & ALLOC) != 0 && ((flags & EXEC) == 0 || (flags & WRITE) != 0))
            throw unsupported("writable or non-code allocated sections are unsupported");
        if (kind == REL || kind == RELA) throw unsupported("relocation sections are unsupported");
        if (kind == DYNAMIC || kind == DYNSYM) throw unsupported("dynamic tables are unsupported");

        long alignment = section.alignment();
        if (alignment != 0 && Long.bitCount(alignment) != 1)
            throw invalid("section alignment is not zero or a power of two");
        if (Long.compareUnsigned(alignment, 1) > 0
                && Long.remainderUnsigned(section.address(), alignment) != 0)
            throw invalid("section address violates its alignment");

        if (kind != NOBITS) {
            int start = range(b, section.offset(), section.size());
            if (kind == SYMTAB_SHNDX) throw unsupported("extended symbol index tables are unsupported");
            if (kind == NOTE) {
                if ((flags & COMPRESSED) != 0) throw unsupported("compressed note sections are unsupported");
                checkNotes(b, start, (int) section.size());
            }
            if (section.size() != 0)
                payloads.add(new Range(section.offset(), section.offset() + section.size()));
        }
    }

    private static void checkNotes(ByteBuffer b, int base, int length) {
        long offset = 0;
        while (offset < length) {
            if (length - offset < 12) throw invalid("truncated ELF note header");
            int at = base + (int) offset;
            long names = u32(b, at), descriptors = u32(b, at + 4);
            int type = b.getInt(at + 8);
            long nameStart = offset + 12, nameEnd = nameStart + names;
            if (nameEnd > length) throw invalid("ELF note name extends beyond its section");
            long descriptorStart = align(nameEnd, 4), descriptorEnd = descriptorStart + descriptors;
            if (descriptorEnd > length) throw invalid("ELF note descriptor extends beyond its section");
            int name = base + (int) nameStart;
            if (type == 5 && names == 4 && b.get(name) == 'G' && b.get(name + 1) == 'N'
                    && b.get(name + 2) == 'U' && b.get(name + 3) == 0)
                checkProperties(b, base + (int) descriptorStart, (int) descriptors);
            offset = align(descriptorEnd, 4);
            if (offset > length) throw invalid("truncated ELF note padding");
        }
    }

    private static void checkProperties(ByteBuffer b, int base, int length) {
        if (length < 8 || length % 8 != 0) throw invalid("invalid GNU property descriptor size");
        long offset = 0;
        while (offset < length) {
            if (length - offset < 8) throw invalid("truncated GNU property header");
            int at = base + (int) offset;
            int type = b.getInt(at);
            long size = u32(b, at + 4);
            long end = offset + 8 + size;
            if (end > length) throw invalid("GNU property extends beyond its note descriptor");
            if (type == 0xc0008002) {
                if (size != 4) throw invalid("invalid x86 ISA-needed GNU property size");
                if ((b.getInt(at + 8) & ~1) != 0)
                    throw unsupported("x86 ISA requirements exceed the adopted baseline");
            }
            offset = align(end, 8);
            if (offset > length) throw invalid("truncated GNU property padding");
        }
    }

    private static Section section(List<Section> sections, int offset, String field) {
        if (offset < 0 || offset >= sections.size()) throw invalid(field + " is out of range");
        return sections.get(offset);
    }

    private static void checkStrings(ByteBuffer b, Section section) {
        if (section.kind() != STRTAB) throw invalid("expected a string table");
        if ((section.flags() & COMPRESSED) != 0)
            throw unsupported("compressed string tables are unsupported");
        int at = range(b, section.offset(), section.size());
        if (section.size() != 0 && (b.get(at) != 0 || b.get(at + (int) section.size() - 1) != 0))
            throw invalid("string table must start and end with NUL");
    }

    private static int stringIndex(Section table, int offset) {
        if (table.size() == 0 && offset == 0) return (int) table.offset();
        if (Integer.toUnsignedLong(offset) >= table.size())
            throw invalid("string index is outside its table");
        return (int) table.offset() + offset;
    }

    private static boolean nameAt(ByteBuffer b, Section section, int offset, String name) {
        byte[] expected = name.getBytes(StandardCharsets.US_ASCII);
        if (offset + (long) expected.length >= section.offset() + section.size()) return false;
        for (int i = 0; i < expected.length; i++)
            if (b.get(offset + i) != expected[i]) return false;
        return b.get(offset + expected.length) == 0;
    }

    private static int range(ByteBuffer b, long offset, long bytes) {
        if (offset < 0 || bytes < 0 || bytes > b.limit() || offset > b.limit() - bytes)
            throw invalid("file range extends beyond assembler output");
        return (int) offset;
    }

    private static int u16(ByteBuffer b, int offset) {
        return Short.toUnsignedInt(b.getShort(offset));
    }

    private static long u32(ByteBuffer b, int offset) {
        return Integer.toUnsignedLong(b.getInt(offset));
    }

    private static long align(long offset, int n) {
        return (offset + n - 1) & ~(n - 1L);
    }

    private static AicException invalid(String detail) {
        return new AicException("E_OUTPUT", "invalid ELF64 object: " + detail);
    }

    private static AicException unsupported(String detail) {
        return new AicException("E_OUTPUT", "unsupported assembler output: " + detail);
    }
}
