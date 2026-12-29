package aic;

import aic.R8ObjectModel.*;
import aic.R8Product.Target;
import aic.R8SymbolJson.Checkpoint;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.*;

/** ELF64 ET_REL serialization and byte-based structural observation. */
final class R8Elf64Object {
    private static final int HEADER = 64, SHDR = 64, SYMENT = 24, RELENT = 24;
    private static final int PROGBITS = 1, SYMTAB = 2, STRTAB = 3, RELA = 4, NOBITS = 8;
    private static final int INIT_ARRAY = 14, FINI_ARRAY = 15, GROUP = 17, SYMTAB_SHNDX = 18;
    private static final int X86_UNWIND = 0x70000001, RISCV_ATTRIBUTES = 0x70000003;
    private static final int LORESERVE = 0xff00, ABS = 0xfff1, COMMON = 0xfff2, XINDEX = 0xffff;
    private static final long WRITE = 1, ALLOC = 2, EXEC = 4, INFO_LINK = 64, GROUP_FLAG = 0x200, TLS = 0x400;
    private static final byte[] IDENT = HexFormat.of().parseHex("7f454c46020101000000000000000000");
    private static final BigInteger ZERO = BigInteger.ZERO, ONE = BigInteger.ONE;

    private R8Elf64Object() {}

    private record Spec(int type, long flags, long alignment, long entrySize, String kind, int order) {}
    private static final class Entry {
        final String id, name;
        final int type;
        final long flags, alignment, entrySize;
        byte[] raw;
        long size, offset;
        int nameOffset, link, info;
        Entry(String id, String name, int type, long flags, long alignment, long entrySize, long size, byte[] raw) {
            this.id = id; this.name = name; this.type = type; this.flags = flags;
            this.alignment = alignment; this.entrySize = entrySize; this.size = size; this.raw = raw;
        }
        void payload(byte[] bytes) { raw = bytes; size = bytes.length; }
    }
    private record NativeSymbol(String id, String name, int binding, int type, int visibility,
                                int section, boolean special, long value, long size) {}
    private record NativeRelocation(String identity, int section, int table, int index,
                                    long offset, int code, String name, int symbol, long addend,
                                    int width, BigInteger mask) {}
    private record SectionHeader(int nameOffset, int type, long flags, long offset, long size,
                                 int link, int info, long alignment, long entrySize) {}
    private record ReadSymbol(String name, int nameOffset, int binding, int type, int visibility,
                              int section, boolean special, long value, long size) {}
    private record RelKey(int section, long offset) {}
    private record Geometry(int width, int span, BigInteger mask, String kind) {}
    private record FileExtent(long start, long end) {}

    static Written write(Plan plan, Checkpoint check) {
        targetMachine(plan.target());
        long maximum = maximum(plan.maximumBytes());
        Map<String, Section> original = new LinkedHashMap<>();
        for (Section section : plan.sections()) {
            check.check();
            require(original.putIfAbsent(section.id(), section) == null, "Duplicate ELF section identity");
            validateSection(plan.target(), section, maximum);
        }
        List<Section> ordinary = new ArrayList<>(original.values());
        if (ordinary.stream().noneMatch(s -> s.name().equals(".note.GNU-stack"))) {
            ordinary.add(new Section("@elf.gnu-stack", ".note.GNU-stack", "", "NOTE", 1, 0,
                    new byte[0], Set.of(), null, Map.of()));
        }
        if (plan.target() == Target.T_LR && ordinary.stream().noneMatch(s -> s.name().equals(".riscv.attributes"))) {
            byte[] attributes = riscvAttributes();
            ordinary.add(new Section("@elf.riscv.attributes", ".riscv.attributes", "", "ATTRIBUTES", 1,
                    attributes.length, attributes, Set.of(), null, Map.of()));
        }
        ordinary.sort(Comparator.comparingInt((Section s) -> spec(plan.target(), s.name()).order()).thenComparing(Section::id));
        Map<String, Group> groups = new TreeMap<>();
        for (Section s : ordinary) {
            if (s.group() == null) continue;
            Group prior = groups.putIfAbsent(s.group().id(), s.group());
            require(prior == null || prior.selection().equals(s.group().selection())
                            && Objects.equals(prior.keySymbolId(), s.group().keySymbolId()),
                    "Inconsistent ELF section group identity");
            require(Set.of("COMDAT", "GROUP").contains(s.group().selection()), "Unknown ELF section group selection");
        }
        List<Entry> entries = new ArrayList<>();
        entries.add(new Entry(null, "", 0, 0, 0, 0, 0, new byte[0]));
        Map<String, Integer> groupIndices = new LinkedHashMap<>(), sectionIndices = new LinkedHashMap<>();
        Map<String, List<Integer>> members = new LinkedHashMap<>();
        for (Group group : groups.values()) {
            groupIndices.put(group.id(), entries.size());
            members.put(group.id(), new ArrayList<>());
            entries.add(new Entry(null, ".group", GROUP, 0, 4, 4, 0, null));
        }
        for (Section s : ordinary) {
            check.check();
            Spec spec = spec(plan.target(), s.name());
            int index = entries.size();
            require(sectionIndices.putIfAbsent(s.id(), index) == null, "Conflicting generated ELF section identity");
            long flags = spec.flags() | (s.group() == null ? 0 : GROUP_FLAG);
            entries.add(new Entry(s.id(), s.name(), spec.type(), flags, s.alignment(), spec.entrySize(), s.logicalSize(), s.raw()));
            if (s.group() != null) members.get(s.group().id()).add(index);
        }

        Map<Integer, List<Relocation>> bySection = new TreeMap<>();
        Set<String> relocIds = new HashSet<>();
        Map<Integer, Map<Long, Integer>> occupied = new HashMap<>();
        for (Relocation relocation : plan.relocations()) {
            check.check();
            requireRelocation(relocIds.add(relocation.id()), "Duplicate ELF relocation identity");
            Integer index = sectionIndices.get(relocation.sectionId());
            requireRelocation(index != null && original.containsKey(relocation.sectionId()), "ELF relocation has no actual source section");
            Entry source = entries.get(index);
            Map<String, Object> adopted = registry(plan.target()).byName().get(relocation.kind());
            requireRelocation(adopted != null && adopted.equals(relocation.row()), "ELF relocation is not the frozen target row");
            Geometry geometry = geometry(adopted);
            requireRelocation(geometry.width() == relocation.width() && geometry.mask().equals(relocation.mask()),
                    "ELF placed relocation field differs from adopted geometry");
            validateField(plan.target(), source.raw, source.size, source.flags, relocation.offset(), adopted, geometry,
                    occupied.computeIfAbsent(index, ignored -> new HashMap<>()));
            if (relocation.form() != null && !relocation.form().isEmpty()
                    && Json.array(adopted.get("form_operand_binding")).contains(relocation.form())) {
                requireRelocation((source.flags & EXEC) != 0, "Instruction relocation source is not executable");
                int pos = (int) relocation.offset();
                if (plan.target() == Target.T_LX && !geometry.kind().equals("ANNOTATION_ZERO_PATCH")) {
                    requireRelocation(x86Matches(source.raw, pos, geometry.span(), plan.target(), relocation.form(), relocation.kind()),
                            "Actual selected x86 relocation source does not match its adopted form");
                } else if (plan.target() != Target.T_LX) {
                    requireRelocation(wordMatches(plan.target(), relocation.form(), readU32(source.raw, pos)),
                            "Actual selected word relocation source does not match its adopted form");
                }
            } else {
                requireRelocation(!Json.array(adopted.get("metadata_producer_binding")).isEmpty()
                                && geometry.kind().equals("WHOLE_LE_FIELD"),
                        "ELF relocation has no admitted typed instruction or metadata producer");
            }
            bySection.computeIfAbsent(index, ignored -> new ArrayList<>()).add(relocation);
        }
        Map<Integer, Integer> relaIndices = new LinkedHashMap<>();
        for (Map.Entry<Integer, List<Relocation>> item : bySection.entrySet()) {
            Entry source = entries.get(item.getKey());
            int index = entries.size();
            Entry table = new Entry(null, ".rela" + source.name, RELA,
                    INFO_LINK | (source.flags & GROUP_FLAG), 8, RELENT, 0, null);
            table.info = item.getKey();
            entries.add(table);
            relaIndices.put(item.getKey(), index);
            Section section = original.get(source.id);
            if (section.group() != null) members.get(section.group().id()).add(index);
            item.getValue().sort(Comparator.comparingLong(Relocation::offset).thenComparingInt(Relocation::pairOrder).thenComparing(Relocation::id));
        }

        List<NativeSymbol> symbols = new ArrayList<>();
        Set<String> suppliedIds = new HashSet<>();
        Map<Integer, String> sectionSymbolIds = new HashMap<>();
        for (Symbol symbol : plan.symbols()) {
            check.check();
            require(suppliedIds.add(symbol.id()), "Duplicate ELF symbol identity");
            NativeSymbol nativeSymbol = plannedSymbol(symbol, sectionIndices, entries);
            if (nativeSymbol.type() == 3) {
                require(sectionSymbolIds.putIfAbsent(nativeSymbol.section(), symbol.id()) == null,
                        "Duplicate explicit ELF section symbol");
            }
            symbols.add(nativeSymbol);
        }
        for (Section section : ordinary) {
            int index = sectionIndices.get(section.id());
            if (!sectionSymbolIds.containsKey(index)) {
                String id = "@elf.section:" + section.id();
                require(!suppliedIds.contains(id), "Conflicting structural ELF symbol identity");
                sectionSymbolIds.put(index, id);
                symbols.add(new NativeSymbol(id, "", 0, 3, 0, index, false, 0, 0));
            }
            if (plan.target() == Target.T_LA && (entries.get(index).flags & ALLOC) != 0
                    && !section.zeroFill() && section.logicalSize() != 0) {
                addMappingSymbols(section, index, symbols, suppliedIds);
            }
        }
        symbols.sort(Comparator.comparingInt(R8Elf64Object::symbolOrder).thenComparingInt(NativeSymbol::section)
                .thenComparingLong(NativeSymbol::value).thenComparing(NativeSymbol::id));
        symbols.add(0, new NativeSymbol("", "", 0, 0, 0, 0, true, 0, 0));
        Map<String, Integer> allSymbols = new LinkedHashMap<>(), originalSymbols = new LinkedHashMap<>();
        int firstNonlocal = symbols.size();
        boolean extendedSymbols = false;
        for (int i = 1; i < symbols.size(); i++) {
            NativeSymbol s = symbols.get(i);
            require(allSymbols.putIfAbsent(s.id(), i) == null, "Generated ELF symbol identity collision");
            if (suppliedIds.contains(s.id())) originalSymbols.put(s.id(), i);
            if (s.binding() != 0 && firstNonlocal == symbols.size()) firstNonlocal = i;
            if (!s.special() && s.section() >= LORESERVE) extendedSymbols = true;
        }
        for (String sectionId : original.keySet()) {
            Integer symbolIndex = allSymbols.get(sectionSymbolIds.get(sectionIndices.get(sectionId)));
            require(symbolIndex != null && originalSymbols.putIfAbsent(sectionId, symbolIndex) == null,
                    "Missing or ambiguous native ELF structural section symbol alias");
        }

        int symIndex = entries.size();
        Entry symtab = new Entry(null, ".symtab", SYMTAB, 0, 8, SYMENT, 0, null);
        entries.add(symtab);
        Entry extended = null;
        if (extendedSymbols) {
            extended = new Entry(null, ".symtab_shndx", SYMTAB_SHNDX, 0, 4, 4, 0, null);
            extended.link = symIndex;
            entries.add(extended);
        }
        int strIndex = entries.size();
        Entry strtab = new Entry(null, ".strtab", STRTAB, 0, 1, 0, 0, null);
        entries.add(strtab);
        int shstrIndex = entries.size();
        Entry shstrtab = new Entry(null, ".shstrtab", STRTAB, 0, 1, 0, 0, null);
        entries.add(shstrtab);
        symtab.link = strIndex; symtab.info = firstNonlocal;

        Strings symbolStrings = new Strings(maximum), sectionStrings = new Strings(maximum);
        ByteBuffer symbolTable = allocate((long) symbols.size() * SYMENT, maximum);
        ByteBuffer indexTable = extended == null ? null : allocate((long) symbols.size() * 4, maximum);
        List<Map<String, Object>> expectedSymbols = new ArrayList<>();
        for (int i = 0; i < symbols.size(); i++) {
            check.check();
            NativeSymbol s = symbols.get(i);
            int name = symbolStrings.add(s.name());
            boolean xindex = !s.special() && s.section() >= LORESERVE;
            symbolTable.putInt(name).put((byte) ((s.binding() << 4) | s.type())).put((byte) s.visibility())
                    .putShort((short) (xindex ? XINDEX : s.section())).putLong(s.value()).putLong(s.size());
            if (indexTable != null) indexTable.putInt(xindex ? s.section() : 0);
            expectedSymbols.add(symbolObservation(i, name, s.name(), s.binding(), s.type(), s.visibility(), s.section(), s.special(), s.value(), s.size(), xindex));
        }
        symtab.payload(symbolTable.array());
        if (extended != null) extended.payload(indexTable.array());
        strtab.payload(symbolStrings.bytes());

        for (Group group : groups.values()) {
            Integer signature = allSymbols.get(group.keySymbolId());
            require(signature != null, "ELF section group signature is absent");
            NativeSymbol key = symbols.get(signature);
            List<Integer> actual = members.get(group.id());
            require(!key.special() && !key.name().isEmpty()
                    && (!group.selection().equals("COMDAT") || key.binding() == 1 || key.binding() == 2),
                    "ELF section group key is not a defined admitted signature");
            Entry entry = entries.get(groupIndices.get(group.id()));
            entry.link = symIndex; entry.info = signature;
            ByteBuffer payload = allocate((1L + actual.size()) * 4, maximum);
            payload.putInt(group.selection().equals("COMDAT") ? 1 : 0);
            for (int member : actual) payload.putInt(member);
            entry.payload(payload.array());
        }

        List<NativeRelocation> nativeRelocations = new ArrayList<>();
        for (Map.Entry<Integer, List<Relocation>> item : bySection.entrySet()) {
            int tableIndex = relaIndices.get(item.getKey());
            Entry table = entries.get(tableIndex);
            table.link = symIndex;
            ByteBuffer payload = allocate((long) item.getValue().size() * RELENT, maximum);
            int ordinal = 0;
            for (Relocation r : item.getValue()) {
                check.check();
                Integer symbol = allSymbols.get(r.targetId());
                if (symbol == null && sectionIndices.containsKey(r.targetId())) {
                    symbol = allSymbols.get(sectionSymbolIds.get(sectionIndices.get(r.targetId())));
                }
                requireRelocation(symbol != null && symbol != 0, "ELF relocation target has no exact symbol identity");
                int code = integer(r.row().get("code"));
                long addend = explicitAddend(plan.target(), r);
                payload.putLong(r.offset()).putLong(((long) symbol << 32) | Integer.toUnsignedLong(code)).putLong(addend);
                nativeRelocations.add(new NativeRelocation(r.id(), item.getKey(), tableIndex, ordinal++, r.offset(), code,
                        r.kind(), symbol, addend, r.width(), r.mask()));
            }
            table.payload(payload.array());
        }
        for (Entry entry : entries) entry.nameOffset = sectionStrings.add(entry.name);
        shstrtab.payload(sectionStrings.bytes());

        long cursor = HEADER;
        for (int i = 1; i < entries.size(); i++) {
            check.check();
            Entry entry = entries.get(i);
            entry.offset = align(cursor, entry.alignment, maximum);
            if (entry.type != NOBITS) {
                require(entry.raw != null && entry.raw.length == entry.size, "ELF file payload size differs from plan");
                cursor = add(entry.offset, entry.size, maximum);
            }
        }
        long shoff = align(cursor, 8, maximum);
        long fileSize = add(shoff, (long) entries.size() * SHDR, maximum);
        ByteBuffer output = allocate(fileSize, maximum);
        boolean extendedCount = entries.size() >= LORESERVE, extendedNames = shstrIndex >= LORESERVE;
        output.put(IDENT).putShort((short) 1).putShort((short) targetMachine(plan.target())).putInt(1)
                .putLong(0).putLong(0).putLong(shoff).putInt(targetFlags(plan.target()))
                .putShort((short) HEADER).putShort((short) 0).putShort((short) 0).putShort((short) SHDR)
                .putShort((short) (extendedCount ? 0 : entries.size())).putShort((short) (extendedNames ? XINDEX : shstrIndex));
        Entry nullEntry = entries.get(0);
        nullEntry.size = extendedCount ? entries.size() : 0;
        nullEntry.link = extendedNames ? shstrIndex : 0;
        List<Map<String, Object>> expectedSections = new ArrayList<>();
        Map<String, Range> fileRanges = new LinkedHashMap<>(), virtualRanges = new LinkedHashMap<>();
        Map<String, Integer> originalSections = new LinkedHashMap<>();
        for (int i = 0; i < entries.size(); i++) {
            check.check();
            Entry entry = entries.get(i);
            if (i != 0 && entry.type != NOBITS) { output.position((int) entry.offset); output.put(entry.raw); }
            output.position((int) (shoff + (long) i * SHDR));
            output.putInt(entry.nameOffset).putInt(entry.type).putLong(entry.flags).putLong(0)
                    .putLong(entry.offset).putLong(entry.size).putInt(entry.link).putInt(entry.info)
                    .putLong(entry.alignment).putLong(entry.entrySize);
            String hash = i == 0 || entry.type == NOBITS ? null : hash(entry.raw, 0, entry.raw.length);
            expectedSections.add(sectionObservation(i, entry.name, new SectionHeader(entry.nameOffset, entry.type,
                    entry.flags, entry.offset, entry.size, entry.link, entry.info, entry.alignment, entry.entrySize), hash));
            if (entry.id != null && original.containsKey(entry.id)) {
                originalSections.put(entry.id, i);
                virtualRanges.put(entry.id, new Range(0, entry.size));
                if (entry.type != NOBITS) fileRanges.put(entry.id, new Range(entry.offset, entry.size));
            }
        }
        List<Map<String, Object>> expectedRelocations = new ArrayList<>(), evidence = new ArrayList<>();
        for (NativeRelocation r : nativeRelocations) {
            Map<String, Object> row = relocationObservation(r.section(), r.table(), r.index(), r.offset(), r.code(), r.name(),
                    r.symbol(), r.addend(), r.width(), r.mask());
            expectedRelocations.add(row);
            Map<String, Object> actual = new LinkedHashMap<>(row);
            actual.put("intent_id", r.identity());
            long recordOffset = entries.get(r.table()).offset + (long) r.index() * RELENT;
            actual.put("file_offset", recordOffset);
            actual.put("records", List.of(Json.obj("record_offset", recordOffset, "section_id", entries.get(r.section()).id,
                    "r_offset", r.offset(), "symbol_index", r.symbol(), "r_type", r.code(), "r_addend", r.addend())));
            evidence.add(actual);
        }
        Map<String, Object> observation = observation(plan.target(), fileSize, shoff, shstrIndex, expectedSections, expectedSymbols, expectedRelocations);
        return new Written(output.array(), observation, originalSections, originalSymbols, fileRanges, virtualRanges, evidence);
    }

    private static NativeSymbol plannedSymbol(Symbol symbol, Map<String, Integer> sectionIndices, List<Entry> entries) {
        int binding = switch (symbol.binding()) { case "LOCAL" -> 0; case "GLOBAL", "IMPORT" -> 1; case "WEAK" -> 2;
            default -> throw invalid("Unknown ELF symbol binding"); };
        int type = switch (symbol.kind()) { case "NOTYPE" -> 0; case "OBJECT" -> 1; case "FUNCTION", "FUNC" -> 2;
            case "SECTION" -> 3; case "FILE" -> 4; case "COMMON" -> 5; case "TLS" -> 6;
            default -> throw invalid("Unknown ELF symbol type"); };
        int visibility = switch (symbol.visibility()) { case "DEFAULT" -> 0; case "INTERNAL" -> 1;
            case "HIDDEN" -> 2; case "PROTECTED" -> 3; default -> throw invalid("Unknown ELF symbol visibility"); };
        int section; boolean special; long value = symbol.offset();
        switch (symbol.definition()) {
            case "SECTION" -> {
                Integer index = sectionIndices.get(symbol.sectionId());
                require(index != null, "ELF defined symbol has no section");
                section = index; special = false;
            }
            case "ABSOLUTE" -> { section = ABS; special = true; }
            case "UNDEFINED" -> { section = 0; special = true; }
            case "COMMON" -> { section = COMMON; special = true; value = symbol.alignment(); type = 5; }
            default -> throw invalid("Unknown ELF symbol definition");
        }
        NativeSymbol nativeSymbol = new NativeSymbol(symbol.id(), type == 3 ? "" : symbol.name(), binding, type, visibility, section, special, value, symbol.size());
        validateSymbol(nativeSymbol.name(), binding, type, visibility, section, special, value, symbol.size(),
                special ? 0 : entries.get(section).size, special ? 0 : entries.get(section).flags);
        require(symbol.weakFallbackSymbolId() == null, "ELF weak definition cannot carry a COFF weak fallback");
        return nativeSymbol;
    }

    private static int symbolOrder(NativeSymbol symbol) {
        if (symbol.binding() != 0) return 3;
        return symbol.type() == 4 ? 0 : symbol.type() == 3 ? 1 : 2;
    }

    private static void addMappingSymbols(Section section, int index, List<NativeSymbol> symbols, Set<String> suppliedIds) {
        Object ranges = section.attributes().get("ranges");
        if (ranges == null || Json.array(ranges).isEmpty()) {
            require(!section.kind().equals("CODE"), "AArch64 executable section lacks actual code/data range partition");
            mapping(section, index, 0, "$d", symbols, suppliedIds);
            return;
        }
        long cursor = 0;
        String prior = null;
        for (Object raw : Json.array(ranges)) {
            Map<String, Object> range = Json.object(raw);
            long offset = number(range.get("offset")), length = number(range.get("length"));
            require(offset == cursor && length > 0 && length <= section.logicalSize() - offset,
                    "AArch64 mapping range is not a contiguous actual partition");
            String kind = Json.text(range.get("kind"));
            boolean code = kind.equals("INSTRUCTION_BYTES");
            require(!code || section.kind().equals("CODE") && offset % 4 == 0 && length % 4 == 0,
                    "AArch64 code mapping range violates actual instruction alignment");
            String name = code ? "$x" : "$d";
            if (!name.equals(prior)) mapping(section, index, offset, name, symbols, suppliedIds);
            prior = name; cursor += length;
        }
        require(cursor == section.logicalSize(), "AArch64 code/data mapping range coverage differs");
    }

    private static void mapping(Section section, int index, long offset, String name, List<NativeSymbol> symbols, Set<String> suppliedIds) {
        String id = "@elf.mapping:" + section.id() + ":" + offset;
        require(!suppliedIds.contains(id), "Conflicting AArch64 mapping symbol identity");
        symbols.add(new NativeSymbol(id, name, 0, 0, 0, index, false, offset, 0));
    }

    private static long explicitAddend(Target target, Relocation relocation) {
        BigInteger addend = relocation.addend();
        String anchor = Json.text(Json.object(relocation.row().get("geometry")).get("pc_anchor"));
        if (relocation.pcAnchor().equals("NEXT_INSTRUCTION")) {
            requireRelocation(target == Target.T_LX && anchor.equals("FIELD_SITE"), "Unexpected ELF next-PC adjustment");
            Map<String, Object> intentAnchor = Json.object(relocation.intent().get("pc_anchor"));
            long bias = number(intentAnchor.get("bias"));
            requireRelocation(bias >= 4 && bias <= 15, "Invalid actual x86 next-PC displacement bias");
            addend = addend.subtract(BigInteger.valueOf(bias));
        } else {
            requireRelocation(anchor.equals(relocation.pcAnchor()), "ELF relocation PC anchor differs from adopted row");
        }
        requireRelocation(addend.bitLength() <= 63, "ELF RELA explicit addend exceeds signed64");
        return addend.longValueExact();
    }

    /** Independent structural reader. It uses only the object extent and the selected target. */
    static Map<String, Object> read(Target target, byte[] bytes, long maximumBytes, Checkpoint check) {
        long maximum = maximum(maximumBytes);
        require(bytes != null && bytes.length >= HEADER, "ELF object extent invalid");
        if (bytes.length > maximum) throw limit("ELF object extent exceeds actual materialization bound");
        ByteBuffer input = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
        for (int i = 0; i < IDENT.length; i++) require(bytes[i] == IDENT[i], "ELF identification differs from target ET_REL profile");
        require(u16(input, 16) == 1 && u16(input, 18) == targetMachine(target) && input.getInt(20) == 1
                        && input.getLong(24) == 0 && input.getLong(32) == 0 && input.getInt(48) == targetFlags(target)
                        && u16(input, 52) == HEADER && u16(input, 54) == 0 && u16(input, 56) == 0
                        && u16(input, 58) == SHDR, "Invalid ELF ET_REL fixed header fields");
        long shoff = input.getLong(40);
        require(shoff >= HEADER && shoff % 8 == 0 && shoff <= bytes.length - SHDR, "ELF section header table offset invalid");
        SectionHeader zero = readHeader(input, (int) shoff);
        int directCount = u16(input, 60), directNames = u16(input, 62);
        long countLong = directCount == 0 ? zero.size() : directCount;
        require(countLong >= 3 && countLong <= (bytes.length - shoff) / SHDR
                        && shoff + countLong * SHDR == bytes.length, "ELF section header count or extent invalid");
        int count = (int) countLong;
        require(directCount == 0 ? count >= LORESERVE : count < LORESERVE && zero.size() == 0,
                "Invalid ELF extended section count encoding");
        int shstr = directNames == XINDEX ? zero.link() : directNames;
        require(shstr > 0 && shstr < count && (directNames == XINDEX ? shstr >= LORESERVE : shstr < LORESERVE && zero.link() == 0),
                "Invalid ELF extended section name index");
        require(zero.nameOffset() == 0 && zero.type() == 0 && zero.flags() == 0 && zero.offset() == 0
                        && zero.info() == 0 && zero.alignment() == 0 && zero.entrySize() == 0,
                "ELF null section contains non-extension fields");
        List<SectionHeader> headers = new ArrayList<>(count);
        headers.add(zero);
        List<FileExtent> extents = new ArrayList<>();
        extents.add(new FileExtent(0, HEADER));
        extents.add(new FileExtent(shoff, bytes.length));
        for (int i = 1; i < count; i++) {
            check.check();
            SectionHeader sh = readHeader(input, (int) (shoff + (long) i * SHDR));
            require(sh.type() != 0 && powerOfTwo(sh.alignment()) && sh.offset() >= HEADER
                            && sh.offset() <= (sh.type() == NOBITS ? maximum : shoff)
                            && sh.offset() % sh.alignment() == 0 && sh.size() >= 0, "Malformed ELF section header range or alignment");
            require(sh.link() >= 0 && sh.link() < count, "ELF section link outside section table");
            if (sh.type() != NOBITS) {
                require(sh.size() <= shoff - sh.offset(), "ELF file-backed section outside object extent");
                if (sh.size() != 0) extents.add(new FileExtent(sh.offset(), sh.offset() + sh.size()));
            }
            headers.add(sh);
        }
        extents.sort(Comparator.comparingLong(FileExtent::start));
        long end = 0;
        for (FileExtent extent : extents) {
            require(extent.start() >= end, "Overlapping ELF metadata or file-backed sections");
            for (long i = end; i < extent.start(); i++) require(bytes[(int) i] == 0, "Nonzero ELF layout padding");
            end = extent.end();
        }
        SectionHeader nameHeader = headers.get(shstr);
        require(nameHeader.type() == STRTAB, "ELF section names do not reference string table");
        Map<Integer, String> sectionNames = strings(bytes, nameHeader, check);
        List<String> names = new ArrayList<>(count);
        List<Map<String, Object>> observedSections = new ArrayList<>(count);
        int sym = -1, str = -1, extended = -1, stage = 0, noteCount = 0, attributesCount = 0;
        Map<Integer, Integer> observedRelaSections = new HashMap<>();
        for (int i = 0; i < count; i++) {
            check.check();
            SectionHeader sh = headers.get(i);
            String name = sectionNames.get(sh.nameOffset());
            require(name != null && (i == 0 ? name.isEmpty() : !name.isEmpty()), "ELF section name offset is not a complete string");
            names.add(name);
            String hash = i == 0 || sh.type() == NOBITS ? null : hash(bytes, (int) sh.offset(), (int) sh.size());
            observedSections.add(sectionObservation(i, name, sh, hash));
            if (i == 0) continue;
            switch (sh.type()) {
                case GROUP -> {
                    require(stage == 0 && name.equals(".group") && sh.flags() == 0 && sh.alignment() == 4
                                    && sh.entrySize() == 4 && sh.size() >= 8 && sh.size() % 4 == 0,
                            "Invalid ELF group section geometry or order");
                }
                case RELA -> {
                    require(stage <= 2 && name.startsWith(".rela.") && sh.alignment() == 8 && sh.entrySize() == RELENT
                                    && sh.size() > 0 && sh.size() % RELENT == 0 && sh.info() > 0 && sh.info() < i
                                    && observedRelaSections.putIfAbsent(sh.info(), i) == null,
                            "Invalid ELF RELA section geometry, source index or order");
                    stage = 2;
                    SectionHeader source = headers.get(sh.info());
                    require(sh.flags() == (INFO_LINK | (source.flags() & GROUP_FLAG)) && source.type() != NOBITS
                                    && source.type() != GROUP && name.equals(".rela" + names.get(sh.info())),
                            "ELF RELA section source/name/flags differ");
                }
                case SYMTAB -> {
                    require(stage <= 2 && sym == -1 && name.equals(".symtab") && sh.flags() == 0 && sh.alignment() == 8
                            && sh.entrySize() == SYMENT && sh.size() >= SYMENT && sh.size() % SYMENT == 0,
                            "Invalid ELF symbol table geometry or order");
                    stage = 3; sym = i;
                }
                case SYMTAB_SHNDX -> {
                    require(stage == 3 && i == sym + 1 && extended == -1 && name.equals(".symtab_shndx")
                                    && sh.flags() == 0 && sh.link() == sym && sh.info() == 0 && sh.alignment() == 4
                                    && sh.entrySize() == 4 && sh.size() % 4 == 0, "Malformed ELF extended symbol index table");
                    stage = 4; extended = i;
                }
                case STRTAB -> {
                    require(stage >= 3 && sh.flags() == 0 && sh.link() == 0 && sh.info() == 0
                                    && sh.alignment() == 1 && sh.entrySize() == 0,
                            "Invalid ELF string table geometry or order");
                    if (i == shstr) require(name.equals(".shstrtab") && i == count - 1 && str != -1, "Invalid section name table order");
                    else { require(str == -1 && name.equals(".strtab") && i == count - 2, "Invalid symbol name table order"); str = i; }
                    stage = 5;
                }
                default -> {
                    require(stage <= 1, "Ordinary ELF section follows table section");
                    stage = 1;
                    Spec spec = spec(target, name);
                    require(sh.type() == spec.type() && (sh.flags() & ~GROUP_FLAG) == spec.flags()
                                    && sh.alignment() >= spec.alignment() && sh.entrySize() == spec.entrySize()
                                    && sh.link() == 0 && sh.info() == 0,
                            "ELF section header does not match admitted target section catalog");
                    if (name.equals(".note.GNU-stack")) {
                        require(++noteCount == 1 && sh.size() == 0 && sh.flags() == 0 && sh.alignment() == 1,
                                "Invalid GNU-stack non-executable-stack intent");
                    }
                    if (name.equals(".riscv.attributes")) {
                        require(++attributesCount == 1 && sh.flags() == 0 && sh.alignment() == 1 && sh.size() == 76
                                        && Arrays.equals(Arrays.copyOfRange(bytes, (int) sh.offset(), (int) (sh.offset() + sh.size())), riscvAttributes()),
                                "Invalid RISC-V attributes record");
                    }
                    require((sh.type() != INIT_ARRAY && sh.type() != FINI_ARRAY) || sh.size() % 8 == 0, "Malformed ELF entry array");
                }
            }
        }
        require(sym > 0 && str > sym && shstr == count - 1 && sym + (extended == -1 ? 1 : 2) == str
                        && noteCount == 1 && attributesCount == (target == Target.T_LR ? 1 : 0), "ELF required tables or target metadata are absent");
        SectionHeader st = headers.get(sym);
        int symbolCount = (int) (st.size() / SYMENT);
        require(st.link() == str && st.info() >= 1 && st.info() <= symbolCount, "ELF symbol table links/local boundary invalid");
        if (extended != -1) require(headers.get(extended).size() == (long) symbolCount * 4, "ELF extended symbol index population differs");
        Map<Integer, String> symbolStrings = strings(bytes, headers.get(str), check);
        List<ReadSymbol> symbols = new ArrayList<>(symbolCount);
        List<Map<String, Object>> observedSymbols = new ArrayList<>(symbolCount);
        boolean hasExtended = false;
        int order = 0;
        Set<Integer> sectionSymbolSet = new HashSet<>();
        for (int i = 0; i < symbolCount; i++) {
            check.check();
            int pos = (int) (st.offset() + (long) i * SYMENT);
            int nameOffset = boundedInt(u32(input, pos), "ELF symbol name index");
            String name = symbolStrings.get(nameOffset);
            require(name != null, "ELF symbol name is outside complete strings");
            int info = bytes[pos + 4] & 255, visibility = bytes[pos + 5] & 255;
            int binding = info >>> 4, type = info & 15, encodedSection = u16(input, pos + 6);
            long value = input.getLong(pos + 8), size = input.getLong(pos + 16);
            int companion = extended == -1 ? 0 : boundedInt(u32(input, (int) (headers.get(extended).offset() + (long) i * 4)), "ELF extended symbol index");
            boolean xindex = encodedSection == XINDEX;
            int section = xindex ? companion : encodedSection;
            boolean special = !xindex && (section == 0 || section == ABS || section == COMMON);
            require(xindex ? extended != -1 && section >= LORESERVE && section < count : companion == 0,
                    "ELF symbol extension is absent or inconsistent");
            require(special || section > 0 && section < count && (xindex || section < LORESERVE), "ELF symbol section index invalid");
            if (xindex) hasExtended = true;
            if (i == 0) {
                require(nameOffset == 0 && info == 0 && visibility == 0 && encodedSection == 0 && value == 0 && size == 0,
                        "ELF null symbol is not all zero");
            } else {
                require((i < st.info()) == (binding == 0), "ELF local/global symbol ordering differs");
                int currentOrder = binding != 0 ? 3 : type == 4 ? 0 : type == 3 ? 1 : 2;
                require(currentOrder >= order, "ELF file/section/local/external symbol ordering differs");
                order = currentOrder;
                validateSymbol(name, binding, type, visibility, section, special, value, size,
                        special ? 0 : headers.get(section).size(), special ? 0 : headers.get(section).flags());
                if (type == 3) require(sectionSymbolSet.add(section), "ELF duplicate section symbol");
                if (!special) require(headers.get(section).type() != GROUP && headers.get(section).type() != SYMTAB
                        && headers.get(section).type() != STRTAB && headers.get(section).type() != RELA
                        && headers.get(section).type() != SYMTAB_SHNDX, "ELF symbol refers to a structural table section");
            }
            symbols.add(new ReadSymbol(name, nameOffset, binding, type, visibility, section, special, value, size));
            observedSymbols.add(symbolObservation(i, nameOffset, name, binding, type, visibility, section, special, value, size, xindex));
        }
        require(hasExtended == (extended != -1), "Unnecessary or missing ELF extended symbol companion");
        validateGroups(input, headers, sym, symbols, names, check);
        if (target == Target.T_LA) validateMappingSymbols(headers, symbols);

        List<Map<String, Object>> observedRelocations = new ArrayList<>();
        Map<Integer, List<NativeRelocation>> bySection = new LinkedHashMap<>();
        Map<RelKey, NativeRelocation> singleRelocs = new HashMap<>();
        Registries registry = registry(target);
        for (int i = 1; i < count; i++) {
            SectionHeader rela = headers.get(i);
            if (rela.type() != RELA) continue;
            require(rela.link() == sym, "ELF RELA links wrong symbol table");
            SectionHeader source = headers.get(rela.info());
            byte[] sectionBytes = Arrays.copyOfRange(bytes, (int) source.offset(), (int) (source.offset() + source.size()));
            long prior = -1;
            Map<Long, Integer> occupied = new HashMap<>();
            List<NativeRelocation> actualRelocs = new ArrayList<>();
            for (int j = 0; j < rela.size() / RELENT; j++) {
                check.check();
                int pos = (int) (rela.offset() + (long) j * RELENT);
                long offset = input.getLong(pos), info = input.getLong(pos + 8), addend = input.getLong(pos + 16);
                int symbol = (int) (info >>> 32), code = (int) info;
                requireRelocation(symbol > 0 && symbol < symbols.size() && offset >= prior, "ELF RELA symbol index or source order invalid");
                prior = offset;
                Map<String, Object> row = registry.byCode().get(code);
                requireRelocation(row != null, "Unknown ELF target relocation code");
                Geometry geometry = geometry(row);
                validateField(target, sectionBytes, source.size(), source.flags(), offset, row, geometry, occupied);
                String name = Json.text(row.get("name"));
                NativeRelocation nativeRelocation = new NativeRelocation(null, rela.info(), i, j, offset, code, name,
                        symbol, addend, geometry.width(), geometry.mask());
                actualRelocs.add(nativeRelocation);
                requireRelocation(singleRelocs.putIfAbsent(new RelKey(rela.info(), offset), nativeRelocation) == null,
                        "Overlapping or duplicate ELF relocation records");
                observedRelocations.add(relocationObservation(rela.info(), i, j, offset, code, name, symbol, addend, geometry.width(), geometry.mask()));
            }
            bySection.put(rela.info(), actualRelocs);
        }
        validatePairBindings(target, bySection, symbols, headers, bytes, check);
        validateMetadata(target, headers, names, symbols, singleRelocs, bytes, check);
        return observation(target, bytes.length, shoff, shstr, observedSections, observedSymbols, observedRelocations);
    }

    private static SectionHeader readHeader(ByteBuffer input, int pos) {
        require(input.getLong(pos + 16) == 0, "ELF ET_REL section virtual address must be zero");
        return new SectionHeader(boundedInt(u32(input, pos), "ELF section name index"), input.getInt(pos + 4), input.getLong(pos + 8),
                input.getLong(pos + 24), input.getLong(pos + 32), boundedInt(u32(input, pos + 40), "ELF section link"),
                boundedInt(u32(input, pos + 44), "ELF section info"), input.getLong(pos + 48), input.getLong(pos + 56));
    }

    private static void validateGroups(ByteBuffer input, List<SectionHeader> headers, int sym, List<ReadSymbol> symbols,
                                       List<String> names, Checkpoint check) {
        Map<Integer, Integer> membership = new HashMap<>();
        for (int i = 1; i < headers.size(); i++) {
            SectionHeader group = headers.get(i);
            if (group.type() != GROUP) continue;
            require(group.link() == sym && group.info() > 0 && group.info() < symbols.size(), "ELF group signature index invalid");
            ReadSymbol signature = symbols.get(group.info());
            int flags = input.getInt((int) group.offset());
            require((flags == 0 || flags == 1) && !signature.special() && !signature.name().isEmpty()
                            && (flags == 0 || signature.binding() == 1 || signature.binding() == 2),
                    "ELF group signature or COMDAT flag invalid");
            int prior = i;
            for (long pos = group.offset() + 4; pos < group.offset() + group.size(); pos += 4) {
                check.check();
                int member = boundedInt(u32(input, (int) pos), "ELF group member index");
                require(member > prior && member < headers.size() && headers.get(member).type() != GROUP
                                && (headers.get(member).flags() & GROUP_FLAG) != 0 && membership.putIfAbsent(member, i) == null,
                        "ELF group member outside admitted unique forward membership");
                prior = member;
            }
        }
        for (int i = 1; i < headers.size(); i++) {
            SectionHeader sh = headers.get(i);
            require(((sh.flags() & GROUP_FLAG) != 0) == membership.containsKey(i), "ELF SHF_GROUP/membership mismatch");
            if (sh.type() == RELA) require(Objects.equals(membership.get(i), membership.get(sh.info())), "ELF relocation table has mismatched group lifetime");
        }
    }

    private static void validateMappingSymbols(List<SectionHeader> sections, List<ReadSymbol> symbols) {
        Map<Integer, List<ReadSymbol>> mapping = new HashMap<>();
        for (ReadSymbol symbol : symbols) {
            if (!symbol.name().matches("\\$[xd](?:\\..+)?")) continue;
            require(symbol.binding() == 0 && symbol.type() == 0 && symbol.visibility() == 0 && !symbol.special() && symbol.size() == 0,
                    "Invalid AArch64 mapping symbol");
            mapping.computeIfAbsent(symbol.section(), ignored -> new ArrayList<>()).add(symbol);
        }
        for (Map.Entry<Integer, List<ReadSymbol>> item : mapping.entrySet()) {
            SectionHeader section = sections.get(item.getKey());
            List<ReadSymbol> actual = item.getValue();
            actual.sort(Comparator.comparingLong(ReadSymbol::value));
            long prior = -1; String previous = "";
            for (ReadSymbol symbol : actual) {
                String kind = symbol.name().substring(0, 2);
                require(symbol.value() > prior && symbol.value() < section.size() && !kind.equals(previous)
                        && (!kind.equals("$x") || (section.flags() & EXEC) != 0 && symbol.value() % 4 == 0),
                        "Invalid AArch64 mapping transition or code coordinate");
                if (previous.equals("$x")) require((symbol.value() - prior) % 4 == 0, "AArch64 instruction mapping range is unaligned");
                prior = symbol.value(); previous = kind;
            }
            require(actual.get(0).value() == 0 && (!previous.equals("$x") || (section.size() - prior) % 4 == 0),
                    "AArch64 code/data mapping range starts or ends incorrectly");
        }
        for (int i = 1; i < sections.size(); i++) {
            SectionHeader section = sections.get(i);
            require(section.size() == 0 || (section.flags() & EXEC) == 0 || mapping.containsKey(i),
                    "AArch64 executable section lacks mapping symbols");
        }
    }

    private record Registries(Map<String, Map<String, Object>> byName, Map<Integer, Map<String, Object>> byCode) {}
    private static final class Relocations {
        static final Map<Target, Registries> ALL = load();
        private static Map<Target, Registries> load() {
            Map<Target, Registries> result = new EnumMap<>(Target.class);
            List<Map<String, Object>> rows = R8Product.current().linesAsset("DP13_FinalRelocationRegistry.jsonl");
            for (Target target : List.of(Target.T_LX, Target.T_LA, Target.T_LR)) {
                Map<String, Map<String, Object>> names = new HashMap<>();
                Map<Integer, Map<String, Object>> codes = new HashMap<>();
                for (Map<String, Object> row : rows) if (target.id.equals(row.get("target"))) {
                    requireRelocation(names.putIfAbsent(Json.text(row.get("name")), row) == null
                                    && codes.putIfAbsent(integer(row.get("code")), row) == null,
                            "Duplicate adopted ELF relocation code or name");
                }
                result.put(target, new Registries(Map.copyOf(names), Map.copyOf(codes)));
            }
            return Map.copyOf(result);
        }
    }
    private static Registries registry(Target target) {
        Registries result = Relocations.ALL.get(target);
        requireRelocation(result != null, "Selected target has no ELF relocation registry");
        return result;
    }

    private static Geometry geometry(Map<String, Object> row) {
        String state = Json.text(row.get("state"));
        requireRelocation(state.equals("TYPED_WRITER_OR_FORM_CANDIDATE") || state.equals("OBJECT_TRANSITION_ONLY_WITH_LINK_RELAXATION"),
                "Recognized but unselected ELF relocation: " + row.get("name"));
        Map<String, Object> wire = Json.object(row.get("geometry"));
        String kind = Json.text(wire.get("field_kind"));
        BigInteger mask = ZERO;
        int width = 0;
        for (Object raw : Json.array(wire.get("slices"))) {
            Map<String, Object> slice = Json.object(raw);
            int bit = integer(slice.get("instruction_or_field_byte_offset")) * 8 + integer(slice.get("destination_bit_lsb"));
            int count = integer(slice.get("width"));
            requireRelocation(bit >= 0 && count > 0 && count <= 64 && bit <= 128 - count, "Invalid ELF relocation registry slice");
            BigInteger part = ONE.shiftLeft(count).subtract(ONE).shiftLeft(bit);
            requireRelocation(mask.and(part).signum() == 0, "Overlapping ELF registry relocation slices");
            mask = mask.or(part); width += count;
        }
        int span;
        if (kind.equals("ANNOTATION_ZERO_PATCH")) {
            requireRelocation(width == 0 && row.get("name").equals("R_X86_64_TLSDESC_CALL"), "Unknown ELF zero-patch marker");
            span = 2;
        } else if (kind.equals("WHOLE_LE_FIELD")) {
            requireRelocation((width == 32 || width == 64) && mask.equals(ONE.shiftLeft(width).subtract(ONE)), "Invalid ELF whole-field geometry");
            span = width / 8;
        } else if (kind.equals("RV_CALL_PAIR")) {
            requireRelocation(width > 0 && mask.bitLength() <= 64, "Invalid ELF compound relocation geometry");
            span = 8;
        } else {
            requireRelocation((kind.equals("A64_WORD") || Set.of("RV_B_WORD", "RV_J_WORD", "RV_U_WORD", "RV_I_WORD", "RV_S_WORD").contains(kind))
                            && width > 0 && mask.bitLength() <= 32, "Unsupported ELF relocation field geometry");
            span = 4;
        }
        return new Geometry(width, span, mask, kind);
    }

    private static void validateField(Target target, byte[] raw, long logicalSize, long flags, long offset,
                                      Map<String, Object> row, Geometry geometry, Map<Long, Integer> occupied) {
        requireRelocation(raw != null && raw.length == logicalSize && offset >= 0 && offset <= logicalSize - geometry.span(),
                "ELF relocation field exceeds materialized source bytes");
        int pos = (int) offset;
        BigInteger word = ZERO;
        for (int i = 0; i < geometry.span(); i++) {
            int mask = geometry.mask().shiftRight(i * 8).intValue() & 255;
            int value = raw[pos + i] & 255;
            word = word.or(BigInteger.valueOf(value).shiftLeft(i * 8));
            if (mask != 0) {
                int previous = occupied.getOrDefault(offset + i, 0);
                requireRelocation((previous & mask) == 0 && (value & mask) == 0,
                        "ELF RELA field overlaps another patch or contains an implicit addend");
                occupied.put(offset + i, previous | mask);
            }
        }
        if (geometry.kind().equals("ANNOTATION_ZERO_PATCH")) {
            requireRelocation((flags & EXEC) != 0 && word.equals(BigInteger.valueOf(0x10ff)), "ELF TLSDESC_CALL is not the exact ff10 call");
        } else if (!geometry.kind().equals("WHOLE_LE_FIELD")) {
            requireRelocation((flags & EXEC) != 0 && offset % 4 == 0, "ELF instruction relocation does not address aligned executable code");
            List<Object> forms = Json.array(row.get("form_operand_binding"));
            requireRelocation(!forms.isEmpty(), "ELF relocation has no exact adopted instruction form");
            boolean matches;
            if (geometry.kind().equals("RV_CALL_PAIR")) {
                long high = readU32(raw, pos), low = readU32(raw, pos + 4);
                matches = wordMatches(target, "auipc", high) && wordMatches(target, "jalr", low)
                        && ((high >>> 7) & 31) == ((low >>> 15) & 31);
            } else {
                long instruction = word.longValue();
                matches = forms.stream().anyMatch(f -> wordMatches(target, Json.text(f), instruction));
            }
            requireRelocation(matches, "ELF relocation opcode fixed bits do not match an admitted form");
        } else if ((flags & EXEC) != 0 && target == Target.T_LX) {
            List<Object> forms = Json.array(row.get("form_operand_binding"));
            boolean matches = forms.stream().anyMatch(f -> x86Matches(raw, pos, geometry.span(), target, Json.text(f), Json.text(row.get("name"))));
            requireRelocation(matches || !Json.array(row.get("metadata_producer_binding")).isEmpty(),
                    "ELF x86 relocation has no admitted actual instruction or data field");
        } else {
            requireRelocation(!Json.array(row.get("metadata_producer_binding")).isEmpty(),
                    "ELF direct code relocation appears in a data section");
        }
    }

    private static boolean wordMatches(Target target, String formId, long word) {
        R8MirForms.Form form = R8MirForms.form(target, formId);
        Map<String, Object> packing = Json.object(form.payload().get("word"));
        long base = hexWord(Json.text(packing.get("base"))), mask = hexWord(Json.text(packing.get("fixed_mask")));
        return (word & mask) == (base & mask);
    }

    private static boolean x86Matches(byte[] raw, int patch, int width, Target target, String formId, String kind) {
        R8MirForms.Form form = R8MirForms.form(target, formId);
        if (form.specialized()) {
            Map<String, Object> adopted = Json.object(form.payload().get("specialized_form"));
            if (adopted.get("field") == null || adopted.get("fixed_bytes") == null) return false;
            Map<String, Object> field = Json.object(adopted.get("field"));
            int start = patch - integer(field.get("offset"));
            if (start < 0 || width != integer(field.get("width")) || start + integer(adopted.get("size_bytes")) > raw.length) return false;
            List<Object> fixed = Json.array(adopted.get("fixed_bytes"));
            for (int i = 0; i < fixed.size(); i++) if ((raw[start + i] & 255) != integer(fixed.get(i))) return false;
            return true;
        }
        Map<String, Object> packing = Json.object(form.variant().get("packing"));
        byte[] prefixes = hexBytes(Json.array(packing.get("legacy_prefix_bytes"))), opcode = hexBytes(Json.array(packing.get("opcode_bytes")));
        int varying = packing.get("opcode_low3_reg_role") != null ? 7 : packing.get("opcode_low4_cc_role") != null ? 15 : 0;
        for (int start = Math.max(0, patch - 15); start <= patch; start++) {
            int cursor = start;
            if (!at(raw, cursor, prefixes)) continue;
            cursor += prefixes.length;
            int rex = 0;
            if (cursor < raw.length && (raw[cursor] & 0xf0) == 0x40) rex = raw[cursor++] & 15;
            if (((rex & 8) != 0) != Boolean.TRUE.equals(packing.get("rex_w")) || cursor + opcode.length > raw.length) continue;
            boolean matched = true;
            for (int i = 0; i < opcode.length; i++) {
                int mask = i == opcode.length - 1 ? 255 & ~varying : 255;
                if ((raw[cursor + i] & mask) != (opcode[i] & mask)) { matched = false; break; }
            }
            if (!matched) continue;
            cursor += opcode.length;
            int displacement = -1, displacementWidth = 0;
            if (packing.get("modrm") != null) {
                if (cursor >= raw.length) continue;
                int modrm = raw[cursor++] & 255, mod = modrm >>> 6, rm = modrm & 7;
                Map<String, Object> rule = Json.object(packing.get("modrm"));
                if (rule.get("reg_digit") != null && ((modrm >>> 3) & 7) != integer(rule.get("reg_digit"))) continue;
                if (mod != 3 && rm == 4) {
                    if (cursor >= raw.length) continue;
                    int sib = raw[cursor++] & 255;
                    if (mod == 0 && (sib & 7) == 5) cursor += 4;
                }
                if (mod == 0 && rm == 5 && (rex & 3) == 0) { displacement = cursor; displacementWidth = 4; }
                cursor += mod == 1 ? 1 : mod == 2 || mod == 0 && rm == 5 ? 4 : 0;
            }
            if (displacement == patch && width == displacementWidth && kind.matches("R_X86_64_(?:PC32|GOTPCREL|GOTPC32_TLSDESC)")) {
                if (!kind.equals("R_X86_64_GOTPC32_TLSDESC") || start + 3 == patch && at(raw, start, new byte[]{0x48, (byte) 0x8d, 0x05})) return true;
            }
            if (packing.get("immediate_field") != null) {
                int size = integer(Json.object(packing.get("immediate_field")).get("encoded_bits")) / 8;
                if (cursor == patch && size == width && cursor <= raw.length - size && kind.matches("R_X86_64_(?:64|32|32S)")) return true;
                cursor += size;
            }
            if (packing.get("relative_field") != null) {
                int size = integer(Json.object(packing.get("relative_field")).get("width_bits")) / 8;
                if (cursor == patch && size == width && cursor <= raw.length - size && (kind.equals("R_X86_64_PC32") || kind.equals("R_X86_64_PLT32"))) return true;
            }
        }
        return false;
    }

    private static void validatePairBindings(Target target, Map<Integer, List<NativeRelocation>> bySection,
                                             List<ReadSymbol> symbols, List<SectionHeader> headers, byte[] bytes, Checkpoint check) {
        for (Map.Entry<Integer, List<NativeRelocation>> item : bySection.entrySet()) {
            List<NativeRelocation> actual = item.getValue();
            Map<Long, NativeRelocation> atOffset = new HashMap<>();
            for (NativeRelocation r : actual) atOffset.put(r.offset(), r);
            Set<Long> paired = new HashSet<>();
            int base = (int) headers.get(item.getKey()).offset();
            for (NativeRelocation r : actual) {
                check.check();
                ReadSymbol symbol = symbols.get(r.symbol());
                requireRelocation(!symbol.name().matches("\\$[xd](?:\\..+)?") || target != Target.T_LA, "ELF relocation refers to an AArch64 mapping symbol");
                if (target == Target.T_LX && r.name().equals("R_X86_64_GOTPC32_TLSDESC")) {
                    NativeRelocation marker = atOffset.get(r.offset() + 4);
                    requireRelocation(symbol.type() == 6 && r.addend() == -4 && marker != null && marker.name().equals("R_X86_64_TLSDESC_CALL")
                            && marker.symbol() == r.symbol() && marker.addend() == 0 && paired.add(marker.offset()),
                            "ELF TLS descriptor LEA/CALL pairing differs");
                } else if (target == Target.T_LX && r.name().equals("R_X86_64_TLSDESC_CALL")) {
                    requireRelocation(paired.contains(r.offset()), "ELF TLS descriptor marker has no matching preceding LEA");
                } else if (target == Target.T_LX && r.name().equals("R_X86_64_TLSGD")) {
                    NativeRelocation call = atOffset.get(r.offset() + 8);
                    requireRelocation(symbol.type() == 6 && call != null && call.name().equals("R_X86_64_PLT32")
                                    && symbols.get(call.symbol()).name().equals("__tls_get_addr") && call.addend() == -4
                                    && at(bytes, base + (int) call.offset() - 4, new byte[]{0x66, 0x66, 0x48, (byte) 0xe8}),
                            "ELF general-dynamic TLS sequence differs from adopted object transition");
                } else if (target == Target.T_LR && Set.of("R_RISCV_PCREL_LO12_I", "R_RISCV_PCREL_LO12_S").contains(r.name())) {
                    NativeRelocation high = atOffset.get(symbol.value());
                    requireRelocation(!symbol.special() && symbol.binding() == 0 && symbol.section() == r.section() && r.addend() == 0
                                    && high != null && high.offset() < r.offset() && isRvHigh(high.name()),
                            "ELF RV64 low relocation has no actual AUIPC anchor symbol");
                    long highWord = readU32(bytes, base + (int) high.offset()), lowWord = readU32(bytes, base + (int) r.offset());
                    requireRelocation(((highWord >>> 7) & 31) == ((lowWord >>> 15) & 31), "ELF RV64 high/low relocation register linkage differs");
                    paired.add(high.offset());
                } else if (target == Target.T_LA && a64Low(r.name())) {
                    long lowWord = readU32(bytes, base + (int) r.offset());
                    NativeRelocation high = null;
                    for (NativeRelocation candidate : actual) {
                        if (candidate.offset() >= r.offset()) break;
                        if (candidate.symbol() == r.symbol() && candidate.addend() == r.addend() && a64Lows(candidate.name()).contains(r.name())
                                && (readU32(bytes, base + (int) candidate.offset()) & 31) == ((lowWord >>> 5) & 31)) high = candidate;
                    }
                    requireRelocation(high != null, "ELF AArch64 low relocation has no matching preceding page relocation");
                    if (r.name().equals("R_AARCH64_TLSGD_ADD_LO12_NC")) requireRelocation(symbol.type() == 6 && (lowWord & 31) == 0
                                    && ((lowWord >>> 5) & 31) == 0, "ELF AArch64 TLSGD register or symbol differs");
                    paired.add(high.offset());
                }
            }
            for (NativeRelocation r : actual) {
                if (target == Target.T_LR && isRvHigh(r.name()) || target == Target.T_LA && !a64Lows(r.name()).isEmpty()) {
                    requireRelocation(paired.contains(r.offset()), "ELF page/high relocation lacks an actual low relocation");
                }
            }
        }
    }

    private static boolean isRvHigh(String kind) {
        return Set.of("R_RISCV_PCREL_HI20", "R_RISCV_GOT_HI20", "R_RISCV_TLS_GD_HI20").contains(kind);
    }
    private static Set<String> a64Lows(String high) {
        return switch (high) {
            case "R_AARCH64_ADR_PREL_PG_HI21" -> Set.of("R_AARCH64_ADD_ABS_LO12_NC", "R_AARCH64_LDST8_ABS_LO12_NC", "R_AARCH64_LDST16_ABS_LO12_NC", "R_AARCH64_LDST32_ABS_LO12_NC", "R_AARCH64_LDST64_ABS_LO12_NC", "R_AARCH64_LDST128_ABS_LO12_NC");
            case "R_AARCH64_ADR_GOT_PAGE" -> Set.of("R_AARCH64_LD64_GOT_LO12_NC");
            case "R_AARCH64_TLSGD_ADR_PAGE21" -> Set.of("R_AARCH64_TLSGD_ADD_LO12_NC");
            default -> Set.of();
        };
    }
    private static boolean a64Low(String kind) {
        return a64Lows("R_AARCH64_ADR_PREL_PG_HI21").contains(kind) || a64Lows("R_AARCH64_ADR_GOT_PAGE").contains(kind)
                || a64Lows("R_AARCH64_TLSGD_ADR_PAGE21").contains(kind);
    }

    private static void validateMetadata(Target target, List<SectionHeader> headers, List<String> names,
                                         List<ReadSymbol> symbols, Map<RelKey, NativeRelocation> relocations,
                                         byte[] bytes, Checkpoint check) {
        String absolute = switch (target) {
            case T_LX -> "R_X86_64_64"; case T_LA -> "R_AARCH64_ABS64"; case T_LR -> "R_RISCV_64";
            default -> throw invalid("Unexpected ELF target");
        };
        for (int index = 1; index < headers.size(); index++) {
            check.check();
            SectionHeader sh = headers.get(index);
            String name = names.get(index);
            if (sh.type() == INIT_ARRAY || sh.type() == FINI_ARRAY) {
                for (long off = 0; off < sh.size(); off += 8) {
                    check.check();
                    NativeRelocation relocation = relocations.get(new RelKey(index, off));
                    requireRelocation(relocation != null && relocation.name().equals(absolute) && relocation.addend() == 0
                                    && symbols.get(relocation.symbol()).type() == 2,
                            "ELF init/fini array entry has no exact native function pointer relocation");
                }
            }
            if (family(name, ".eh_frame")) validateCfi(target, index, sh, relocations, headers, names, symbols, bytes, check);
            if (family(name, ".gcc_except_table")) validateLsda(sh, bytes, check);
        }
    }

    private static void validateCfi(Target target, int index, SectionHeader section, Map<RelKey, NativeRelocation> relocations,
                                    List<SectionHeader> headers, List<String> names, List<ReadSymbol> symbols, byte[] bytes, Checkpoint check) {
        String pcKind = switch (target) {
            case T_LX -> "R_X86_64_PC32"; case T_LA -> "R_AARCH64_PREL32"; case T_LR -> "R_RISCV_32_PCREL";
            default -> throw invalid("Unexpected ELF target");
        };
        int ra = switch (target) { case T_LX -> 16; case T_LA -> 30; case T_LR -> 1; default -> throw invalid("Unexpected ELF target"); };
        int base = (int) section.offset(), end = (int) (section.offset() + section.size());
        Map<Integer, Boolean> cies = new HashMap<>();
        Map<Integer, Long> lastFunctionEnd = new HashMap<>();
        Set<Long> usedFixups = new HashSet<>();
        int pos = base;
        while (pos < end) {
            check.check();
            require(end - pos >= 8 && (pos - base) % 8 == 0, "Unaligned or truncated ELF CFI record");
            long length = readU32(bytes, pos);
            require(length >= 4 && length < 0xfffffff0L && length <= end - pos - 4 && (length + 4) % 8 == 0,
                    "ELF CFI record length invalid");
            int next = pos + 4 + (int) length;
            long ciePointer = readU32(bytes, pos + 4);
            Cursor cursor = new Cursor(bytes, pos + 8, next);
            if (ciePointer == 0) {
                require(cursor.u8() == 1, "ELF CIE version invalid");
                String augmentation = cursor.ntbs();
                require(augmentation.equals("zR") || augmentation.equals("zPLR"), "ELF CIE augmentation invalid");
                boolean handler = augmentation.equals("zPLR");
                require(cursor.uleb() == 1 && cursor.sleb() == -8 && cursor.u8() == ra, "ELF CIE alignment or return register invalid");
                require(cursor.uleb() == (handler ? 7 : 1), "ELF CIE augmentation length invalid");
                if (handler) {
                    require(cursor.u8() == 27, "ELF personality pointer encoding invalid");
                    long field = cursor.position - base;
                    NativeRelocation reloc = requiredCfiFixup(index, field, pcKind, relocations, usedFixups);
                    ReadSymbol personality = symbols.get(reloc.symbol());
                    requireRelocation(cursor.u32() == 0 && personality.type() == 2 && !personality.special()
                                    && (personality.binding() == 0 || personality.visibility() == 2),
                            "ELF CIE personality is not a defined private function");
                    require(cursor.u8() == 27, "ELF LSDA encoding invalid");
                }
                require(cursor.u8() == 27, "ELF CIE FDE pointer encoding invalid");
                cies.put(pos - base, handler);
                cfiProgram(cursor, 0, check);
            } else {
                require(ciePointer <= pos + 4L - base, "ELF FDE CIE reference exceeds preceding extent");
                Boolean handler = cies.get((int) (pos + 4L - base - ciePointer));
                require(handler != null, "ELF FDE does not refer to actual preceding CIE");
                long field = cursor.position - base;
                NativeRelocation reloc = requiredCfiFixup(index, field, pcKind, relocations, usedFixups);
                ReadSymbol function = symbols.get(reloc.symbol());
                requireRelocation(cursor.u32() == 0 && function.type() == 2 && !function.special()
                        && (headers.get(function.section()).flags() & EXEC) != 0, "ELF FDE initial location is not an executable function");
                long extent = cursor.u32();
                require(extent > 0 && extent <= Integer.MAX_VALUE && extent <= function.size(), "ELF FDE function range is outside actual symbol extent");
                long prior = lastFunctionEnd.getOrDefault(function.section(), -1L);
                require(function.value() >= prior, "ELF FDE function ranges overlap or are unordered");
                lastFunctionEnd.put(function.section(), function.value() + extent);
                require(cursor.uleb() == (handler ? 4 : 0), "ELF FDE handler augmentation invalid");
                if (handler) {
                    long lsdaField = cursor.position - base;
                    NativeRelocation lsdaFixup = requiredCfiFixup(index, lsdaField, pcKind, relocations, usedFixups);
                    ReadSymbol lsda = symbols.get(lsdaFixup.symbol());
                    requireRelocation(cursor.u32() == 0 && !lsda.special() && family(names.get(lsda.section()), ".gcc_except_table")
                                    && lsda.value() <= headers.get(lsda.section()).size() - 64
                                    && at(bytes, (int) (headers.get(lsda.section()).offset() + lsda.value()), LSDA_MAGIC),
                            "ELF FDE LSDA does not reference the actual native exception table");
                    int table = (int) (headers.get(lsda.section()).offset() + lsda.value());
                    requireRelocation(lsda.type() == 1 && lsda.size() == readU32(bytes, table + 16)
                                    && readU32(bytes, table + 24) == function.size()
                                    && readU32(bytes, table + 28) == 0 && readU32(bytes, table + 32) == extent,
                            "ELF FDE LSDA record identity or actual function range differs");
                }
                cfiProgram(cursor, extent, check);
            }
            pos = next;
        }
        require(pos == end, "ELF CFI extent differs");
        for (RelKey key : relocations.keySet()) if (key.section() == index) {
            requireRelocation(usedFixups.contains(key.offset()), "Unexpected relocation in ELF unwind metadata");
        }
    }

    private static NativeRelocation requiredCfiFixup(int index, long offset, String kind,
                                                      Map<RelKey, NativeRelocation> relocations, Set<Long> used) {
        NativeRelocation relocation = relocations.get(new RelKey(index, offset));
        requireRelocation(relocation != null && relocation.name().equals(kind) && relocation.addend() == 0 && used.add(offset),
                "ELF CFI field lacks exact PC-relative RELA A0 binding");
        return relocation;
    }

    private static void cfiProgram(Cursor cursor, long extent, Checkpoint check) {
        long pc = 0; int depth = 0;
        while (cursor.position < cursor.limit) {
            check.check();
            int op = cursor.u8();
            int family = op & 0xc0;
            if (family == 0x40) pc += op & 63;
            else if (family == 0x80) cursor.uleb();
            else if (family == 0xc0) { /* restore compact register */ }
            else switch (op) {
                case 0 -> { }
                case 2 -> pc += cursor.u8();
                case 3 -> pc += cursor.u16();
                case 4 -> pc += cursor.u32();
                case 5, 9, 12 -> { cursor.uleb(); cursor.uleb(); }
                case 6, 8, 13, 14 -> cursor.uleb();
                case 0x11, 0x12 -> { cursor.uleb(); cursor.sleb(); }
                case 0x13 -> cursor.sleb();
                case 10 -> { require(depth < 1024, "ELF CFI state depth exceeds selected stack limit"); depth++; }
                case 11 -> { require(depth > 0, "Unbalanced ELF CFI restore-state"); depth--; }
                default -> throw invalid("Unadmitted ELF DWARF CFI opcode");
            }
            require(pc <= extent, "ELF CFI advance exceeds actual frame range");
        }
        require(depth == 0, "Unbalanced ELF CFI state at record boundary");
    }

    private static final byte[] LSDA_MAGIC = HexFormat.of().parseHex("4149434e45483100");
    private static void validateLsda(SectionHeader section, byte[] bytes, Checkpoint check) {
        int pos = (int) section.offset(), end = (int) (section.offset() + section.size());
        while (pos < end) {
            check.check();
            require(end - pos >= 64 && (pos - section.offset()) % 8 == 0 && at(bytes, pos, LSDA_MAGIC), "Invalid AIC native LSDA header");
            long length = readU32(bytes, pos + 16), function = readU32(bytes, pos + 24), offset = readU32(bytes, pos + 28);
            long fragment = readU32(bytes, pos + 32), sites = readU32(bytes, pos + 36), actions = readU32(bytes, pos + 40);
            require(readU32(bytes, pos + 8) == 1 && readU32(bytes, pos + 12) == 64 && readU32(bytes, pos + 20) == 0
                            && readU32(bytes, pos + 44) == 0 && length == 64 + sites * 32 + actions * 24 && length <= end - pos
                            && function > 0 && fragment > 0 && offset <= function && fragment <= function - offset
                            && readLong(bytes, pos + 48) != 0 && readLong(bytes, pos + 56) != 0,
                    "AIC native LSDA extent, flags or version invalid");
            long previous = 0;
            int entry = pos + 64;
            for (long i = 0; i < sites; i++, entry += 32) {
                check.check();
                long start = readU32(bytes, entry), stop = readU32(bytes, entry + 4), landing = readU32(bytes, entry + 8), action = readU32(bytes, entry + 12);
                require(start >= previous && stop > start && stop <= fragment && landing < fragment && action < actions
                        && readLong(bytes, entry + 16) != 0
                        && readU32(bytes, entry + 24) == 0 && readU32(bytes, entry + 28) == 0,
                        "AIC native LSDA site range or action invalid");
                previous = stop;
            }
            for (long i = 0; i < actions; i++, entry += 24) {
                check.check();
                long kind = readU32(bytes, entry);
                long mapping = readLong(bytes, entry + 8), type = readLong(bytes, entry + 16);
                require(kind <= 2 && readU32(bytes, entry + 4) == 0 && (kind == 1 ? mapping != 0 && type != 0 : mapping == 0 && type == 0),
                        "AIC native LSDA action encoding invalid");
            }
            pos += (int) length;
        }
    }

    private static final class Cursor {
        final byte[] bytes;
        final int limit;
        int position;
        Cursor(byte[] bytes, int position, int limit) { this.bytes = bytes; this.position = position; this.limit = limit; }
        int u8() { require(position < limit, "Truncated ELF CFI field"); return bytes[position++] & 255; }
        int u16() { return u8() | (u8() << 8); }
        long u32() { return Integer.toUnsignedLong(u16() | (u16() << 16)); }
        String ntbs() {
            StringBuilder value = new StringBuilder();
            int ch;
            while ((ch = u8()) != 0) { require(ch < 128 && value.length() < 8, "Invalid ELF CFI augmentation text"); value.append((char) ch); }
            return value.toString();
        }
        long uleb() {
            long result = 0;
            for (int shift = 0; shift < 63; shift += 7) {
                int value = u8(); result |= (long) (value & 127) << shift;
                if ((value & 128) == 0) { require(shift == 0 || value != 0, "Nonminimal ELF CFI ULEB128"); return result; }
            }
            throw invalid("ELF CFI ULEB128 exceeds admitted range");
        }
        long sleb() {
            long result = 0;
            for (int shift = 0; shift < 63; shift += 7) {
                int value = u8(); result |= (long) (value & 127) << shift;
                if ((value & 128) == 0) return (value & 64) != 0 ? result | (-1L << (shift + 7)) : result;
            }
            throw invalid("ELF CFI SLEB128 exceeds admitted range");
        }
    }

    private static Spec spec(Target target, String name) {
        if (family(name, ".text")) return new Spec(PROGBITS, ALLOC | EXEC, target == Target.T_LX ? 1 : 4, 0, "CODE", 0);
        if (family(name, ".rodata")) return new Spec(PROGBITS, ALLOC, 1, 0, "RODATA", 1);
        if (family(name, ".data")) return new Spec(PROGBITS, ALLOC | WRITE, 1, 0, "DATA", 2);
        if (family(name, ".bss")) return new Spec(NOBITS, ALLOC | WRITE, 1, 0, "BSS", 3);
        if (family(name, ".tdata")) return new Spec(PROGBITS, ALLOC | WRITE | TLS, 1, 0, "TLS_DATA", 4);
        if (family(name, ".tbss")) return new Spec(NOBITS, ALLOC | WRITE | TLS, 1, 0, "TLS_BSS", 5);
        if (family(name, ".init_array")) return new Spec(INIT_ARRAY, ALLOC | WRITE, 8, 8, "INIT_ARRAY", 6);
        if (family(name, ".fini_array")) return new Spec(FINI_ARRAY, ALLOC | WRITE, 8, 8, "FINI_ARRAY", 7);
        if (family(name, ".eh_frame")) return new Spec(target == Target.T_LX ? X86_UNWIND : PROGBITS, ALLOC, 8, 0, "UNWIND", 8);
        if (family(name, ".gcc_except_table")) return new Spec(PROGBITS, ALLOC, 8, 0, "EXCEPTION", 9);
        if (name.equals(".note.GNU-stack")) return new Spec(PROGBITS, 0, 1, 0, "NOTE", 10);
        if (target == Target.T_LR && name.equals(".riscv.attributes")) return new Spec(RISCV_ATTRIBUTES, 0, 1, 0, "ATTRIBUTES", 11);
        throw invalid("Unknown or unadmitted target ELF section name: " + name);
    }

    private static void validateSection(Target target, Section section, long maximum) {
        Spec format = spec(target, section.name());
        require(section.kind().equals(format.kind()) && section.alignment() >= format.alignment() && powerOfTwo(section.alignment())
                        && section.zeroFill() == (format.type() == NOBITS),
                "ELF section semantic type or alignment differs from admitted catalog: " + section.name());
        require(section.permissions().contains("WRITE") == ((format.flags() & WRITE) != 0)
                        && section.permissions().contains("EXECUTE") == ((format.flags() & EXEC) != 0)
                        && ((format.flags() & ALLOC) == 0 || section.permissions().contains("READ")),
                "ELF section permissions differ from native catalog: " + section.name());
        if (section.alignment() > maximum || !section.zeroFill() && section.logicalSize() > maximum)
            throw limit("ELF section alignment or materialized extent exceeds resource bound");
        if (section.name().equals(".note.GNU-stack")) require(section.logicalSize() == 0 && section.alignment() == 1 && section.group() == null,
                "Invalid ELF GNU-stack note shape");
        if (section.name().equals(".riscv.attributes")) require(Arrays.equals(section.raw(), riscvAttributes()) && section.alignment() == 1 && section.group() == null,
                "Invalid actual RISC-V attributes payload");
        if (format.entrySize() != 0) require(section.logicalSize() % format.entrySize() == 0, "ELF table logical extent is not an exact entry multiple");
    }

    private static void validateSymbol(String name, int binding, int type, int visibility, int section, boolean special,
                                       long value, long size, long sectionSize, long flags) {
        require(binding >= 0 && binding <= 2 && type >= 0 && type <= 6 && visibility >= 0 && visibility <= 3 && size >= 0,
                "Invalid ELF symbol type, binding, visibility or extent");
        if (type == 3) {
            require(binding == 0 && visibility == 0 && name.isEmpty() && !special && value == 0 && size == 0,
                    "Invalid ELF section symbol");
        } else {
            require(!name.isEmpty(), "Named ELF symbol is empty");
            checkName(name);
        }
        if (type == 4) require(binding == 0 && special && section == ABS && value == 0 && size == 0
                        && !name.startsWith("/") && !name.startsWith("\\") && !name.matches("^[A-Za-z]:.*")
                        && Arrays.stream(name.split("[/\\\\]")).noneMatch(part -> part.equals("..")),
                "ELF file symbol is not an admitted relative source identity");
        if (special) {
            if (section == 0) require(binding != 0 && value == 0 && size == 0 && type != 3 && type != 4 && type != 5,
                    "Invalid ELF undefined symbol");
            else if (section == COMMON) require(binding != 0 && type == 5 && powerOfTwo(value) && size > 0, "Invalid ELF tentative COMMON symbol");
            else require(section == ABS && type != 3 && type != 5 && type != 6, "Invalid ELF absolute symbol");
        } else {
            require(value >= 0 && value <= sectionSize && size <= sectionSize - value && type != 4 && type != 5,
                    "ELF defined symbol outside actual section extent");
            if (type == 6) require((flags & TLS) != 0, "ELF TLS symbol does not refer to a TLS template");
            if (type == 2) require((flags & EXEC) != 0, "ELF function symbol does not refer to executable code");
        }
    }

    private static byte[] riscvAttributes() {
        return HexFormat.of().parseHex("414b000000726973637600014100000004100572763634693270315f6d3270305f613270315f663270325f643270325f633270305f7a696373723270305f7a6966656e636569327030000600");
    }
    private static boolean family(String name, String base) { return name.equals(base) || name.startsWith(base + "."); }
    private static int targetMachine(Target target) {
        return switch (target) {
            case T_LX -> 62; case T_LA -> 183; case T_LR -> 243;
            default -> throw invalid("Selected target does not use ELF64");
        };
    }
    private static int targetFlags(Target target) { return target == Target.T_LR ? 5 : 0; }

    private static Map<String, Object> observation(Target target, long size, long shoff, int shstr,
                                                    List<Map<String, Object>> sections, List<Map<String, Object>> symbols,
                                                    List<Map<String, Object>> relocations) {
        return Json.obj("format", "ELF64_RELA", "target", target.id, "object_kind", "ET_REL", "machine", targetMachine(target),
                "flags", targetFlags(target), "size_bytes", size, "section_header_offset", shoff, "section_names_index", shstr,
                "sections", sections, "symbols", symbols, "relocations", relocations);
    }
    private static Map<String, Object> sectionObservation(int index, String name, SectionHeader sh, String hash) {
        return Json.obj("index", index, "name", name, "name_offset", sh.nameOffset(), "sh_type", sh.type(), "sh_flags", sh.flags(),
                "sh_addr", 0, "sh_offset", sh.offset(), "sh_size", sh.size(), "sh_link", sh.link(), "sh_info", sh.info(),
                "sh_addralign", sh.alignment(), "sh_entsize", sh.entrySize(), "zero_fill", sh.type() == NOBITS, "sha256", hash);
    }
    private static Map<String, Object> symbolObservation(int index, int nameOffset, String name, int binding, int type,
                                                         int visibility, int section, boolean special, long value, long size, boolean xindex) {
        return Json.obj("index", index, "name", name, "st_name", nameOffset, "binding", binding, "type", type, "visibility", visibility,
                "st_shndx", xindex ? XINDEX : section, "actual_section_index", section, "special_section", special,
                "st_value", Long.toUnsignedString(value), "st_size", size);
    }
    private static Map<String, Object> relocationObservation(int section, int table, int index, long offset, int code,
                                                              String name, int symbol, long addend, int width, BigInteger mask) {
        return Json.obj("section_index", section, "relocation_section_index", table, "record_index", index, "r_offset", offset,
                "r_type", code, "name", name, "symbol_index", symbol, "r_addend", addend, "width_bits", width, "mask", mask.toString(16));
    }

    private static final class Strings {
        final ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        final Map<String, Integer> existing = new HashMap<>();
        final long maximum;
        Strings(long maximum) { this.maximum = maximum; bytes.write(0); existing.put("", 0); }
        int add(String value) {
            Integer prior = existing.get(value);
            if (prior != null) return prior;
            checkName(value);
            byte[] utf8 = value.getBytes(StandardCharsets.UTF_8);
            R8Elf64Object.add(bytes.size(), (long) utf8.length + 1, maximum);
            int offset = bytes.size();
            bytes.writeBytes(utf8); bytes.write(0); existing.put(value, offset);
            return offset;
        }
        byte[] bytes() { return bytes.toByteArray(); }
    }
    private static Map<Integer, String> strings(byte[] bytes, SectionHeader header, Checkpoint check) {
        int base = (int) header.offset(), end = (int) (header.offset() + header.size());
        require(header.size() >= 1 && bytes[base] == 0 && bytes[end - 1] == 0, "ELF string table terminators invalid");
        Map<Integer, String> result = new HashMap<>();
        Set<String> unique = new HashSet<>();
        result.put(0, "");
        int start = base + 1;
        while (start < end) {
            check.check();
            int pos = start;
            while (pos < end && bytes[pos] != 0) pos++;
            require(pos < end && pos > start, "ELF string table contains empty or unterminated entry");
            String decoded;
            try {
                decoded = StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                        .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes, start, pos - start)).toString();
            } catch (java.nio.charset.CharacterCodingException e) { throw invalid("ELF string table contains invalid UTF-8"); }
            checkName(decoded);
            require(unique.add(decoded), "ELF string table contains duplicated complete string");
            result.put(start - base, decoded);
            start = pos + 1;
        }
        return result;
    }
    private static void checkName(String value) {
        require(!value.isEmpty() && !value.contains("\u0000") && StandardCharsets.UTF_8.newEncoder().canEncode(value)
                        && value.codePoints().noneMatch(Character::isISOControl), "ELF name is not a valid complete UTF-8 string");
    }

    private static String hash(byte[] bytes, int offset, int count) {
        try { MessageDigest hash = MessageDigest.getInstance("SHA-256"); hash.update(bytes, offset, count); return HexFormat.of().formatHex(hash.digest()); }
        catch (NoSuchAlgorithmException e) { throw new IllegalStateException(e); }
    }
    private static byte[] hexBytes(List<Object> strings) {
        byte[] result = new byte[strings.size()];
        for (int i = 0; i < result.length; i++) result[i] = (byte) Integer.parseInt(Json.text(strings.get(i)), 16);
        return result;
    }
    private static long hexWord(String value) { return Long.parseUnsignedLong(value.substring(2), 16); }
    private static boolean at(byte[] bytes, int offset, byte[] expected) {
        if (offset < 0 || offset > bytes.length - expected.length) return false;
        for (int i = 0; i < expected.length; i++) if (bytes[offset + i] != expected[i]) return false;
        return true;
    }
    private static long readU32(byte[] bytes, int offset) {
        require(offset >= 0 && offset <= bytes.length - 4, "ELF field outside object extent");
        return Integer.toUnsignedLong((bytes[offset] & 255) | ((bytes[offset + 1] & 255) << 8)
                | ((bytes[offset + 2] & 255) << 16) | ((bytes[offset + 3] & 255) << 24));
    }
    private static long readLong(byte[] bytes, int offset) { return readU32(bytes, offset) | (readU32(bytes, offset + 4) << 32); }
    private static int u16(ByteBuffer bytes, int offset) { return Short.toUnsignedInt(bytes.getShort(offset)); }
    private static long u32(ByteBuffer bytes, int offset) { return Integer.toUnsignedLong(bytes.getInt(offset)); }
    private static long number(Object value) { return new BigInteger(value.toString()).longValueExact(); }
    private static int integer(Object value) { return new BigInteger(value.toString()).intValueExact(); }
    private static boolean powerOfTwo(long value) { return value > 0 && (value & (value - 1)) == 0; }
    private static int boundedInt(long value, String field) {
        require(value >= 0 && value <= Integer.MAX_VALUE, field + " exceeds actual object index capacity"); return (int) value;
    }
    private static long maximum(long maximum) {
        require(maximum > 0 && maximum <= Integer.MAX_VALUE, "Invalid ELF resource bound"); return maximum;
    }
    private static long add(long cursor, long size, long maximum) {
        if (cursor < 0 || size < 0 || cursor > maximum || size > maximum - cursor) throw limit("ELF object materialization exceeds resource bound");
        return cursor + size;
    }
    private static long align(long cursor, long alignment, long maximum) {
        require(powerOfTwo(alignment), "Invalid ELF alignment");
        long padding = (-cursor) & (alignment - 1);
        return add(cursor, padding, maximum);
    }
    private static ByteBuffer allocate(long size, long maximum) { return ByteBuffer.allocate((int) add(0, size, maximum)).order(ByteOrder.LITTLE_ENDIAN); }
    private static void require(boolean condition, String detail) { if (!condition) throw invalid(detail); }
    private static void requireRelocation(boolean condition, String detail) { if (!condition) throw new AicException("E_RELOCATION", detail); }
    private static AicException invalid(String detail) { return new AicException("E_OBJECT", detail); }
    private static AicException limit(String detail) { return new AicException("E_LIMIT", detail); }
}
