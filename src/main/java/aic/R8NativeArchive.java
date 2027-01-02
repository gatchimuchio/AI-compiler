package aic;

import aic.R8Product.Target;
import aic.R8SymbolJson.Checkpoint;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.*;

/** Direct native static archive serialization and independent bounded archive/index observation. */
final class R8NativeArchive {
    private static final byte[] MAGIC = "!<arch>\n".getBytes(StandardCharsets.US_ASCII);
    private static final int HEADER = 60;
    private static final long CAP = 512L * 1024 * 1024;
    private static final String GNU = "ELF_SVR4_GNU", COFF = "COFF_DUAL_LINKER", MACH = "MACH_BSD_ALIGNED";
    private static final byte[] BIGOBJ_ID = HexFormat.of().parseHex("c7a1bad1eebaa94baf20faf66aa4dcb8");
    private R8NativeArchive() {}

    record Member(String id, String name, byte[] object, List<String> eligibleSymbols) {
        Member {
            require(id != null && !id.isBlank() && object != null && object.length > 0, "Archive member identity or object is missing");
            safeName(name);
            object = object.clone(); eligibleSymbols = List.copyOf(eligibleSymbols);
            for (String symbol : eligibleSymbols) safeSymbol(symbol);
        }
        @Override public byte[] object() { return object.clone(); }
    }
    record MemberLocation(String id, long headerOffset, long namePrefixBytes, long payloadOffset,
                          long originalSize, long storedPayloadSize, long padBytes, String originalSha256,
                          String storedSha256, List<String> symbols) {
        MemberLocation { symbols = List.copyOf(symbols); }
    }
    record Written(byte[] bytes, List<MemberLocation> members, Map<String, Object> expectedObservation) {
        Written { bytes = bytes.clone(); members = List.copyOf(members); expectedObservation = R8ObjectModel.freezeMap(expectedObservation); }
        @Override public byte[] bytes() { return bytes.clone(); }
    }
    private record NativeSymbols(String kind, List<String> eligible, Map<String, Object> importInfo) {
        NativeSymbols { eligible = List.copyOf(eligible); }
    }
    private record Candidate(int member, String symbol) {}
    private static final class Entry {
        final Member member;
        final NativeSymbols nativeSymbols;
        final byte[] name;
        String headerName;
        int prefix, stored, outside, pad;
        long header;
        Entry(Member member, NativeSymbols symbols) { this.member = member; nativeSymbols = symbols; name = utf8(member.name()); }
        long payloadOffset() { return header + HEADER + prefix; }
        long declaredSize() { return (long) prefix + stored; }
    }
    private record IndexEntry(String symbol, long offset, int member, Long stringOffset) {}
    private record HeaderFields(long offset, String name, String date, String uid, String gid, String mode,
                                long size, int outsidePad) {
        long payload() { return offset + HEADER; }
        long next() { return payload() + size + outsidePad; }
    }
    private record ObservedMember(String name, HeaderFields header, int prefix, long storedSize,
                                  String hash, NativeSymbols nativeSymbols) {}
    private record Special(String role, HeaderFields header, int prefix, String name, byte[] payload) {}
    private record Indexes(List<IndexEntry> primary, List<IndexEntry> secondary, List<Long> memberOffsets,
                           boolean wide, boolean sorted) {}

    record Layout(Target target, String format, long maximum, List<Entry> entries,
                  List<Candidate> primaryOrder, List<Candidate> lexical, boolean machSorted,
                  byte[] longTable, long firstSize, long secondSize, long symbolCount,
                  long symbolBytes, long extent) {}

    static Written write(Target target, List<Member> members, long maximumBytes, Checkpoint check) {
        return write(layout(target, members, maximumBytes, check), check);
    }

    static Layout layout(Target target, List<Member> members, long maximumBytes, Checkpoint check) {
        long maximum = bound(maximumBytes);
        String format = format(target);
        require(members != null && !members.isEmpty(), "Static archive requires actual native object members");
        if (format.equals(COFF)) require(members.size() <= 65535, "COFF second linker member index exceeds u16");
        Set<String> ids = new HashSet<>();
        List<Entry> entries = new ArrayList<>();
        long rawPopulation = 0;
        for (Member member : members) {
            check.check();
            require(ids.add(member.id()), "Duplicate archive member identity");
            rawPopulation = add(rawPopulation, member.object.length, maximum);
            if (format.equals(COFF)) require(ascii(member.name()), "COFF archive member basename is not ASCII");
            NativeSymbols nativeSymbols = nativeSymbols(target, member.object, check);
            boolean importMember = format.equals(COFF) && nativeSymbols.kind().equals("SHORT_IMPORT");
            require((nativeSymbols.kind().equals("OBJECT") || importMember)
                            && multiset(member.eligibleSymbols()).equals(multiset(nativeSymbols.eligible())),
                    "Archive supplied symbol index population differs from actual native member definitions");
            entries.add(new Entry(member, nativeSymbols));
        }
        List<Candidate> memberOrder = new ArrayList<>();
        long symbolBytes = 0;
        for (int i = 0; i < entries.size(); i++) {
            List<String> names = new ArrayList<>(entries.get(i).nativeSymbols.eligible());
            if (!format.equals(MACH)) names.sort(R8NativeArchive::compareText);
            for (String name : names) {
                check.check();
                symbolBytes = add(symbolBytes, utf8(name).length + 1L, maximum);
                add(symbolBytes, 4L * (memberOrder.size() + 1L), maximum);
                memberOrder.add(new Candidate(i, name));
            }
        }
        List<Candidate> lexical = new ArrayList<>(memberOrder);
        lexical.sort(Comparator.comparing(Candidate::symbol, R8NativeArchive::compareText).thenComparingInt(Candidate::member));
        boolean machSorted = format.equals(MACH) && lexical.stream().map(Candidate::symbol).distinct().count() == lexical.size();
        List<Candidate> primaryOrder = machSorted ? lexical : memberOrder;

        ByteArrayOutputStream longNames = new ByteArrayOutputStream();
        Map<String, Integer> longOffsets = new LinkedHashMap<>();
        for (Entry entry : entries) {
            check.check();
            int size = entry.member.object.length;
            if (format.equals(MACH)) {
                entry.prefix = (int) add(align(entry.name.length, 8, maximum), 4, maximum);
                entry.headerName = "#1/" + entry.prefix;
                entry.stored = (int) align(size, 8, maximum);
                entry.pad = entry.stored - size;
            } else {
                entry.stored = size;
                entry.outside = size & 1;
                entry.pad = entry.outside;
                if (ascii(entry.member.name()) && entry.name.length <= 15) {
                    entry.headerName = entry.member.name() + "/";
                } else {
                    Integer offset = longOffsets.get(entry.member.name());
                    if (offset == null) {
                        offset = longNames.size();
                        add(offset, entry.name.length + (format.equals(GNU) ? 2L : 1L), maximum);
                        longOffsets.put(entry.member.name(), offset);
                        longNames.writeBytes(entry.name);
                        if (format.equals(GNU)) { longNames.write('/'); longNames.write('\n'); }
                        else longNames.write(0);
                    }
                    entry.headerName = "/" + offset;
                }
            }
            require(entry.headerName.length() <= 16, "Archive member native name field overflow");
        }
        if (format.equals(GNU) && (longNames.size() & 1) != 0) longNames.write('\n');
        byte[] longTable = longNames.toByteArray();
        long firstSize, secondSize = 0;
        long symbolCount = memberOrder.size();
        if (format.equals(MACH)) {
            firstSize = add(28 + 8 * symbolCount, align(symbolBytes, 8, maximum), maximum);
        } else {
            firstSize = add(4 + 4 * symbolCount, symbolBytes, maximum);
            if (format.equals(GNU)) firstSize = align(firstSize, 2, maximum);
            else secondSize = add(8 + 4L * entries.size() + 2 * symbolCount, symbolBytes, maximum);
        }
        long cursor = memberEnd(MAGIC.length, firstSize, maximum);
        if (format.equals(COFF)) cursor = memberEnd(cursor, secondSize, maximum);
        if (longTable.length != 0) cursor = memberEnd(cursor, longTable.length, maximum);
        for (Entry entry : entries) {
            entry.header = cursor;
            cursor = memberEnd(cursor, entry.declaredSize(), maximum);
            require(entry.header <= 0xffffffffL && (!format.equals(MACH) || entry.header % 8 == 0 && entry.payloadOffset() % 8 == 0),
                    "Native archive member header offset is not representable or aligned");
        }
        return new Layout(target,format,maximum,List.copyOf(entries),List.copyOf(primaryOrder),
                List.copyOf(lexical),machSorted,longTable,firstSize,secondSize,symbolCount,symbolBytes,cursor);
    }

    static Written write(Layout layout, Checkpoint check) {
        Target target=layout.target();String format=layout.format();long maximum=layout.maximum();
        List<Entry> entries=layout.entries();List<Candidate> primaryOrder=layout.primaryOrder(),lexical=layout.lexical();
        boolean machSorted=layout.machSorted();byte[] longTable=layout.longTable();
        long firstSize=layout.firstSize(),secondSize=layout.secondSize(),symbolCount=layout.symbolCount(),symbolBytes=layout.symbolBytes();
        byte[] archive = new byte[Math.toIntExact(layout.extent())];
        System.arraycopy(MAGIC, 0, archive, 0, MAGIC.length);
        List<Map<String, Object>> specials = new ArrayList<>(), observedMembers = new ArrayList<>();
        List<IndexEntry> primary = new ArrayList<>(), secondary = new ArrayList<>();
        List<Long> memberOffsets = entries.stream().map(e -> e.header).toList();
        long next = MAGIC.length;
        if (format.equals(MACH)) {
            String tocName = machSorted ? "__.SYMDEF SORTED" : "__.SYMDEF";
            HeaderFields header = writeHeader(archive, next, "#1/20", firstSize, format, true);
            copy(archive, header.payload(), utf8(tocName));
            ByteBuffer toc = buffer((int) (firstSize - 20), ByteOrder.LITTLE_ENDIAN);
            toc.putInt((int) (8 * symbolCount));
            int stringOffset = 0;
            for (Candidate candidate : primaryOrder) {
                check.check(); Entry e = entries.get(candidate.member());
                toc.putInt(stringOffset).putInt((int) e.header);
                primary.add(new IndexEntry(candidate.symbol(), e.header, candidate.member(), (long) stringOffset));
                stringOffset += utf8(candidate.symbol()).length + 1;
            }
            toc.putInt((int) align(symbolBytes, 8, maximum));
            for (Candidate candidate : primaryOrder) toc.put(utf8(candidate.symbol())).put((byte) 0);
            byte[] payload = toc.array();
            copy(archive, header.payload() + 20, payload);
            specials.add(specialObservation("RANLIB", tocName, header, 20, hash(payload, 0, payload.length)));
            next = header.next();
        } else {
            HeaderFields header = writeHeader(archive, next, "/", firstSize, format, true);
            ByteBuffer first = buffer((int) firstSize, ByteOrder.BIG_ENDIAN);
            first.putInt((int) symbolCount);
            for (Candidate candidate : primaryOrder) {
                Entry e = entries.get(candidate.member()); first.putInt((int) e.header);
                primary.add(new IndexEntry(candidate.symbol(), e.header, candidate.member(), null));
            }
            for (Candidate candidate : primaryOrder) first.put(utf8(candidate.symbol())).put((byte) 0);
            copy(archive, header.payload(), first.array());
            specials.add(specialObservation("FIRST_LINKER", "/", header, 0, hash(first.array(), 0, first.array().length)));
            next = header.next();
            if (format.equals(COFF)) {
                header = writeHeader(archive, next, "/", secondSize, format, true);
                ByteBuffer second = buffer((int) secondSize, ByteOrder.LITTLE_ENDIAN);
                second.putInt(entries.size());
                for (Entry entry : entries) second.putInt((int) entry.header);
                second.putInt((int) symbolCount);
                for (Candidate candidate : lexical) {
                    Entry e = entries.get(candidate.member()); second.putShort((short) (candidate.member() + 1));
                    secondary.add(new IndexEntry(candidate.symbol(), e.header, candidate.member(), null));
                }
                for (Candidate candidate : lexical) second.put(utf8(candidate.symbol())).put((byte) 0);
                copy(archive, header.payload(), second.array());
                specials.add(specialObservation("SECOND_LINKER", "/", header, 0, hash(second.array(), 0, second.array().length)));
                next = header.next();
            }
            if (longTable.length != 0) {
                header = writeHeader(archive, next, "//", longTable.length, format, true);
                copy(archive, header.payload(), longTable);
                specials.add(specialObservation("LONG_NAMES", "//", header, 0, hash(longTable, 0, longTable.length)));
                next = header.next();
            }
        }
        List<MemberLocation> locations = new ArrayList<>();
        for (Entry entry : entries) {
            check.check();
            require(entry.header == next, "Archive member index plan and header layout differ");
            HeaderFields header = writeHeader(archive, next, entry.headerName, entry.declaredSize(), format, false);
            if (entry.prefix != 0) copy(archive, header.payload(), entry.name);
            copy(archive, entry.payloadOffset(), entry.member.object);
            if (format.equals(MACH)) Arrays.fill(archive, (int) entry.payloadOffset() + entry.member.object.length,
                    (int) entry.payloadOffset() + entry.stored, (byte) '\n');
            String originalHash = hash(entry.member.object, 0, entry.member.object.length);
            String storedHash = hash(archive, (int) entry.payloadOffset(), entry.stored);
            locations.add(new MemberLocation(entry.member.id(), entry.header, entry.prefix, entry.payloadOffset(), entry.member.object.length,
                    entry.stored, entry.pad, originalHash, storedHash, entry.nativeSymbols.eligible()));
            observedMembers.add(memberObservation(entry.member.name(), header, entry.prefix, entry.stored, storedHash, entry.nativeSymbols));
            next = header.next();
        }
        require(next == archive.length, "Archive serialization did not reach planned extent");
        Indexes indexes = new Indexes(primary, secondary, memberOffsets, false, machSorted || format.equals(COFF));
        return new Written(archive, locations, observation(target, format, archive.length, specials, observedMembers, indexes));
    }

    /** Reopens actual header, name, member and index structures. Source extent is supplied separately by ArchiveManifest. */
    static Map<String, Object> read(Target target, byte[] archive, long maximumBytes, Checkpoint check) {
        long maximum = bound(maximumBytes);
        String format = format(target);
        require(archive != null && archive.length >= MAGIC.length + HEADER && at(archive, 0, MAGIC),
                "Invalid native archive magic or bounded extent");
        if (archive.length > maximum) throw limit("Native archive exceeds actual materialization bound");
        List<Special> specials = new ArrayList<>();
        List<ObservedMember> members = new ArrayList<>();
        Map<Integer, String> longNames = Map.of();
        boolean first = false, second = false, longTable = false, wide = false, machAligned = format.equals(MACH), importMembers = false;
        long cursor = MAGIC.length;
        while (cursor < archive.length) {
            check.check();
            HeaderFields header = readHeader(archive, cursor, format);
            String field = header.name();
            int prefix = 0;
            String name = field;
            if (format.equals(MACH)) {
                if (field.startsWith("#1/")) {
                    prefix = checkedInt(decimal(field.substring(3), "BSD extended member name length"));
                    require(prefix > 0 && prefix <= header.size(), "BSD extended name exceeds marked member size");
                    int start = (int) header.payload(), stop = start;
                    while (stop < start + prefix && archive[stop] != 0) stop++;
                    name = decode(archive, start, stop - start);
                    require(!name.isEmpty(), "BSD extended archive member name is empty");
                    for (int p = stop; p < start + prefix; p++) require(archive[p] == 0, "BSD archive name has nonzero padding");
                    long canonical = align(utf8(name).length, 8, maximum) + 4;
                    if (name.equals("__.SYMDEF") || name.equals("__.SYMDEF SORTED") || name.equals("__.SYMDEF_64")) canonical = 20;
                    else if (name.equals("__.SYMDEF_64 SORTED")) canonical = 28;
                    machAligned &= prefix == canonical && header.offset() % 8 == 0 && (header.payload() + prefix) % 8 == 0
                            && (header.size() - prefix) % 8 == 0 && header.outsidePad() == 0;
                } else {
                    machAligned = false;
                    if (field.endsWith("/")) name = field.substring(0, field.length() - 1);
                }
                if (Set.of("__.SYMDEF", "__.SYMDEF SORTED", "__.SYMDEF_64", "__.SYMDEF_64 SORTED").contains(name)) {
                    require(!first && specials.isEmpty() && members.isEmpty(), "Mach archive ranlib TOC is missing or out of order");
                    wide = name.contains("_64"); first = true;
                    specials.add(new Special("RANLIB", header, prefix, name, slice(archive, header.payload() + prefix, header.size() - prefix)));
                    cursor = header.next(); continue;
                }
                require(first, "Mach archive normal member precedes ranlib TOC");
            } else if (field.equals("/") || field.equals("/SYM64/")) {
                require(members.isEmpty() && !longTable, "Archive linker index follows a normal member or long-name table");
                if (!first) { first = true; wide = field.equals("/SYM64/"); require(!wide || format.equals(GNU), "Wide GNU archive map on non-GNU target"); }
                else { require(format.equals(COFF) && !second && field.equals("/"), "Unexpected duplicate native archive linker member"); second = true; }
                specials.add(new Special(second ? "SECOND_LINKER" : "FIRST_LINKER", header, 0, field, slice(archive, header.payload(), header.size())));
                cursor = header.next(); continue;
            } else if (field.equals("//")) {
                require(first && (!format.equals(COFF) || second) && !longTable && members.isEmpty(), "Archive long-name table order differs");
                longTable = true;
                byte[] table = slice(archive, header.payload(), header.size());
                longNames = parseLongNames(table, format, check);
                specials.add(new Special("LONG_NAMES", header, 0, field, table));
                cursor = header.next(); continue;
            } else {
                require(first && (!format.equals(COFF) || second), "Archive normal member precedes required linker index");
                if (field.startsWith("/")) {
                    int offset = checkedInt(decimal(field.substring(1), "Archive long-name offset"));
                    name = longNames.get(offset);
                    require(name != null, "Archive long-name reference is not a bounded name start");
                } else {
                    require(field.endsWith("/"), "SVR4/COFF archive short name lacks terminator");
                    name = field.substring(0, field.length() - 1);
                    require(ascii(name) && utf8(name).length <= 15, "Noncanonical short archive name");
                }
            }
            safeName(name);
            if (format.equals(COFF)) require(ascii(name), "COFF member archive name is not ASCII");
            long storedSize = header.size() - prefix;
            require(storedSize > 0, "Archive member has no actual native payload");
            long storedOffset = header.payload() + prefix;
            byte[] stored = slice(archive, storedOffset, storedSize);
            NativeSymbols nativeSymbols = nativeSymbols(target, stored, check);
            importMembers |= nativeSymbols.kind().equals("SHORT_IMPORT");
            members.add(new ObservedMember(name, header, prefix, storedSize, hash(stored, 0, stored.length), nativeSymbols));
            cursor = header.next();
        }
        require(cursor == archive.length && first && (!format.equals(COFF) || second) && !members.isEmpty(), "Archive missing required native index or member population");
        if (format.equals(COFF)) require(members.size() <= 65535, "COFF linker-member index exceeds u16");
        Map<Long, Integer> memberOffsets = new LinkedHashMap<>();
        for (int i = 0; i < members.size(); i++) require(memberOffsets.put(members.get(i).header().offset(), i) == null, "Duplicate archive header coordinate");
        Indexes indexes;
        if (format.equals(MACH)) indexes = readRanlib(specials.get(0), memberOffsets, check);
        else {
            List<IndexEntry> primary = readFirst(specials.get(0), wide, format, memberOffsets, check);
            List<IndexEntry> secondary = format.equals(COFF) ? readSecond(specials.get(1), memberOffsets, check) : List.of();
            if (format.equals(COFF)) require(indexMultiset(primary).equals(indexMultiset(secondary)), "COFF first and second linker indices differ");
            indexes = new Indexes(primary, secondary, List.copyOf(memberOffsets.keySet()), wide, format.equals(COFF));
        }
        verifyIndexPopulation(indexes.primary(), members, check);
        if (format.equals(MACH) && !indexes.sorted()) {
            List<Candidate> nativeOrder = new ArrayList<>();
            for (int i = 0; i < members.size(); i++) for (String symbol : members.get(i).nativeSymbols().eligible()) nativeOrder.add(new Candidate(i, symbol));
            require(nativeOrder.equals(indexes.primary().stream().map(e -> new Candidate(e.member(), e.symbol())).toList()),
                    "Unsorted Mach ranlib entries differ from actual member-symbol order");
        }
        String actualFormat = format;
        if (format.equals(GNU) && wide) actualFormat += "_SYM64";
        if (format.equals(COFF) && importMembers) actualFormat += "_IMPORT_DEPENDENCY";
        if (format.equals(MACH) && !machAligned) actualFormat = "MACH_BSD_GENERAL";
        if (format.equals(MACH) && wide) actualFormat += "_RANLIB64";
        List<Map<String, Object>> observedMembers = new ArrayList<>(), observedSpecials = new ArrayList<>();
        for (ObservedMember member : members) observedMembers.add(memberObservation(member.name(), member.header(), member.prefix(), member.storedSize(), member.hash(), member.nativeSymbols()));
        for (Special special : specials) observedSpecials.add(specialObservation(special.role(), special.name(), special.header(), special.prefix(), hash(special.payload(), 0, special.payload().length)));
        return observation(target, actualFormat, archive.length, observedSpecials, observedMembers, indexes);
    }

    private static List<IndexEntry> readFirst(Special special, boolean wide, String format,
                                              Map<Long, Integer> members, Checkpoint check) {
        byte[] payload = special.payload();
        NativeReader reader = new NativeReader(payload, ByteOrder.BIG_ENDIAN);
        int stride = wide ? 8 : 4;
        long count = reader.unsigned(0, stride);
        require(count <= (payload.length - stride) / stride, "Archive first linker index count exceeds stored extent");
        int positions = stride + (int) count * stride;
        List<IndexEntry> result = new ArrayList<>((int) count);
        long previous = -1;
        for (int i = 0; i < count; i++) {
            check.check();
            long offset = reader.unsigned(stride + (long) i * stride, stride);
            Integer member = members.get(offset);
            require(member != null && offset >= previous, "Archive first linker record does not refer to ascending actual member header");
            previous = offset;
            Text text = textAt(payload, positions, payload.length);
            if(format.equals(COFF))safeCoffIndexSymbol(text.value());else safeSymbol(text.value()); positions = text.end();
            result.add(new IndexEntry(text.value(), offset, member, null));
        }
        long expected = format.equals(GNU) ? align(positions, wide ? 8 : 2, payload.length) : positions;
        require(expected == payload.length, "Archive first linker member size/padding differs");
        zeros(payload, positions, payload.length);
        return List.copyOf(result);
    }

    private static List<IndexEntry> readSecond(Special special, Map<Long, Integer> members, Checkpoint check) {
        byte[] payload = special.payload();
        NativeReader reader = new NativeReader(payload, ByteOrder.LITTLE_ENDIAN);
        long count = reader.unsigned(0, 4);
        require(count == members.size() && count <= 65535 && count <= (payload.length - 8L) / 4,
                "COFF second linker member count differs from actual normal members");
        long[] offsets = new long[(int) count];
        long previous = -1;
        for (int i = 0; i < offsets.length; i++) {
            check.check(); long offset = reader.unsigned(4 + 4L * i, 4);
            require(offset > previous && Objects.equals(members.get(offset), i), "COFF second linker member offset array is not the actual header order");
            offsets[i] = offset; previous = offset;
        }
        long countOffset = 4 + 4 * count;
        long symbolCount = reader.unsigned(countOffset, 4);
        long indexOffset = countOffset + 4;
        require(symbolCount <= (payload.length - indexOffset) / 2, "COFF second linker symbol index array exceeds extent");
        int textOffset = (int) (indexOffset + 2 * symbolCount);
        List<IndexEntry> result = new ArrayList<>((int) symbolCount);
        String previousName = null; int previousMember = -1;
        for (int i = 0; i < symbolCount; i++) {
            check.check();
            int nativeIndex = (int) reader.unsigned(indexOffset + 2L * i, 2);
            require(nativeIndex > 0 && nativeIndex <= count, "COFF linker symbol has invalid one-based member index");
            int member = nativeIndex - 1;
            Text text = textAt(payload, textOffset, payload.length); textOffset = text.end(); safeCoffIndexSymbol(text.value());
            require(previousName == null || compareText(previousName, text.value()) < 0
                            || previousName.equals(text.value()) && member >= previousMember,
                    "COFF second linker symbol names are not in lexical/member order");
            previousName = text.value(); previousMember = member;
            result.add(new IndexEntry(text.value(), offsets[member], member, null));
        }
        require(textOffset == payload.length, "COFF second linker member contains trailing bytes");
        return List.copyOf(result);
    }

    private static Indexes readRanlib(Special special, Map<Long, Integer> members, Checkpoint check) {
        byte[] payload = special.payload();
        NativeReader reader = new NativeReader(payload, ByteOrder.LITTLE_ENDIAN);
        boolean wide = special.name().contains("_64"), sorted = special.name().endsWith(" SORTED");
        int word = wide ? 8 : 4, stride = 2 * word;
        long arraySize = reader.unsigned(0, word);
        require(arraySize % stride == 0 && arraySize <= payload.length - 2L * word, "Mach ranlib array extent invalid");
        long stringHeader = word + arraySize;
        long stringSize = reader.unsigned(stringHeader, word);
        require(stringSize % 8 == 0 && stringSize == payload.length - stringHeader - word,
                "Mach ranlib rounded string table extent differs");
        int stringBase = (int) (stringHeader + word);
        Map<Integer, String> names = new LinkedHashMap<>();
        int cursor = stringBase;
        while (cursor < payload.length && payload[cursor] != 0) {
            check.check(); Text text = textAt(payload, cursor, payload.length); safeSymbol(text.value());
            names.put(cursor - stringBase, text.value()); cursor = text.end();
        }
        require(payload.length - cursor <= 7, "Mach ranlib string table contains excessive padding");
        zeros(payload, cursor, payload.length);
        Set<Integer> referencedStrings = new HashSet<>();
        List<IndexEntry> entries = new ArrayList<>((int) (arraySize / stride));
        String previous = null; int lastMember = -1;
        for (long pos = word; pos < stringHeader; pos += stride) {
            check.check();
            long strx = reader.unsigned(pos, word), offset = reader.unsigned(pos + word, word);
            Integer member = members.get(offset);
            String name = names.get(checkedInt(strx));
            require(member != null && name != null, "Mach ranlib index does not refer to actual member header or complete string");
            if (sorted) require(previous == null || compareText(previous, name) < 0, "Sorted Mach ranlib index is not strictly lexical");
            else require(member >= lastMember, "Unsorted Mach ranlib member-symbol order differs");
            previous = name; lastMember = member;
            referencedStrings.add((int) strx);
            entries.add(new IndexEntry(name, offset, member, strx));
        }
        require(referencedStrings.equals(names.keySet()), "Mach ranlib has unreferenced symbol name entries");
        return new Indexes(List.copyOf(entries), List.of(), List.copyOf(members.keySet()), wide, sorted);
    }

    private static void verifyIndexPopulation(List<IndexEntry> index, List<ObservedMember> members, Checkpoint check) {
        List<List<String>> actual = new ArrayList<>();
        for (int i = 0; i < members.size(); i++) actual.add(new ArrayList<>());
        for (IndexEntry entry : index) actual.get(entry.member()).add(entry.symbol());
        for (int i = 0; i < members.size(); i++) {
            check.check(); NativeSymbols nativeSymbols = members.get(i).nativeSymbols();
            if (nativeSymbols.kind().equals("OBJECT")) {
                require(multiset(actual.get(i)).equals(multiset(nativeSymbols.eligible())), "Archive index population differs from native eligible member symbols");
            } else {
                // Short-import records identify potential public/import-pointer names, not a native definition table.
                Set<String> indexed = new HashSet<>(actual.get(i));
                require(!indexed.isEmpty() && indexed.size() == actual.get(i).size() && nativeSymbols.eligible().containsAll(indexed),
                        "COFF import archive index refers to a name outside its encoded import binding");
            }
        }
    }

    private static Map<String, Integer> multiset(List<String> names) {
        Map<String, Integer> result = new HashMap<>();
        for (String name : names) result.merge(name, 1, Integer::sum);
        return result;
    }
    private static Map<Candidate, Integer> indexMultiset(List<IndexEntry> index) {
        Map<Candidate, Integer> result = new HashMap<>();
        for (IndexEntry entry : index) result.merge(new Candidate(entry.member(), entry.symbol()), 1, Integer::sum);
        return result;
    }

    private static Map<Integer, String> parseLongNames(byte[] payload, String format, Checkpoint check) {
        require(payload.length > 0, "Empty archive long-name table");
        Map<Integer, String> names = new LinkedHashMap<>();
        int cursor = 0;
        if (format.equals(GNU)) {
            require((payload.length & 1) == 0, "GNU long-name table is not rounded to even size");
            while (cursor < payload.length) {
                check.check();
                if (cursor == payload.length - 1 && payload[cursor] == '\n') break;
                int end = cursor;
                while (end + 1 < payload.length && !(payload[end] == '/' && payload[end + 1] == '\n')) end++;
                require(end + 1 < payload.length && end > cursor, "GNU long-name table entry has no exact slash-LF terminator");
                String name = decode(payload, cursor, end - cursor); safeName(name);
                names.put(cursor, name);
                cursor = end + 2;
            }
        } else {
            while (cursor < payload.length) {
                check.check(); Text text = textAt(payload, cursor, payload.length); safeName(text.value());
                require(ascii(text.value()), "COFF long-name entry is non-ASCII");
                names.put(cursor, text.value()); cursor = text.end();
            }
        }
        require(!names.isEmpty(), "Archive long-name table has no valid names");
        return Collections.unmodifiableMap(names);
    }

    /** Used by the archive integration after it has independently observed the actual source object. */
    static List<String> eligibleSymbols(Target target, byte[] object, Checkpoint check) {
        NativeSymbols nativeSymbols = nativeSymbols(target, object, check);
        require(nativeSymbols.kind().equals("OBJECT"), "An import library member is not a directly emitted native object");
        return nativeSymbols.eligible();
    }

    private static NativeSymbols nativeSymbols(Target target, byte[] object, Checkpoint check) {
        require(object != null && object.length > 0, "Native archive member extent invalid");
        if (object.length > CAP) throw limit("Native archive member exceeds actual materialization bound");
        return switch (target) {
            case T_LX, T_LA, T_LR -> new NativeSymbols("OBJECT", elfSymbols(target, object, check), null);
            case T_WX, T_WA -> coffSymbols(target, object, check);
            case T_MX, T_MA -> new NativeSymbols("OBJECT", machSymbols(target, object, check), null);
        };
    }

    private record ElfTable(int type, long offset, long size, long link, long info, long entry) {}
    private static List<String> elfSymbols(Target target, byte[] bytes, Checkpoint check) {
        NativeReader reader = new NativeReader(bytes, ByteOrder.LITTLE_ENDIAN);
        reader.range(0, 64);
        require(at(bytes, 0, new byte[]{0x7f, 'E', 'L', 'F', 2, 1, 1}) && reader.unsigned(16, 2) == 1
                        && reader.unsigned(18, 2) == (switch (target) { case T_LX -> 62; case T_LA -> 183; case T_LR -> 243; default -> 0; })
                        && reader.unsigned(20, 4) == 1 && reader.unsigned(48, 4) == (target == Target.T_LR ? 5 : 0)
                        && reader.unsigned(24, 8) == 0 && reader.unsigned(32, 8) == 0 && reader.unsigned(56, 2) == 0
                        && reader.unsigned(52, 2) == 64 && reader.unsigned(58, 2) == 64,
                "Archive ELF member target, class, type or flags differ");
        long shoff = reader.unsigned(40, 8);
        require(shoff >= 64 && shoff % 8 == 0, "Archive ELF section table overlaps header or is unaligned");
        reader.range(shoff, 64);
        long direct = reader.unsigned(60, 2), count = direct == 0 ? reader.unsigned(shoff + 32, 8) : direct;
        require(count > 0 && count <= (bytes.length - shoff) / 64 && (direct == 0 ? count >= 0xff00 : count < 0xff00),
                "Archive ELF member section table extent or extension invalid");
        int sym = -1, companion = -1;
        for (int i = 0; i < count; i++) {
            check.check(); long p = shoff + i * 64L;
            int type = (int) reader.unsigned(p + 4, 4);
            long offset = reader.unsigned(p + 24, 8), size = reader.unsigned(p + 32, 8), link = reader.unsigned(p + 40, 4);
            long info = reader.unsigned(p + 44, 4), entry = reader.unsigned(p + 56, 8);
            if (i != 0 && type != 8) reader.range(offset, size);
            if (type == 2) { require(sym == -1, "Archive ELF member has multiple ordinary symbol tables"); sym = i; }
            if (type == 18) { require(companion == -1, "Archive ELF member has multiple extended symbol index tables"); companion = i; }
        }
        if (sym < 0) { require(companion == -1, "Archive ELF extended index table without symbol table"); return List.of(); }
        ElfTable table = elfTable(reader, shoff + sym * 64L);
        require(table.entry() == 24 && table.size() >= 24 && table.size() % 24 == 0 && table.link() > 0 && table.link() < count,
                "Archive ELF symbol table geometry invalid");
        long symbols = table.size() / 24;
        ElfTable strings = elfTable(reader, shoff + table.link() * 64L);
        require(strings.type() == 3 && strings.size() >= 1 && bytes[(int) strings.offset()] == 0
                        && bytes[(int) (strings.offset() + strings.size() - 1)] == 0 && table.info() >= 1 && table.info() <= symbols,
                "Archive ELF symbol names or local boundary invalid");
        ElfTable indices = companion < 0 ? null : elfTable(reader, shoff + companion * 64L);
        if (indices != null) require(indices.link() == sym && indices.entry() == 4 && indices.size() == symbols * 4,
                "Archive ELF extended index table does not match symbol table");
        List<String> eligible = new ArrayList<>();
        for (int i = 1; i < symbols; i++) {
            check.check(); long p = table.offset() + i * 24L;
            int info = (int) reader.unsigned(p + 4, 1), binding = info >>> 4, type = info & 15;
            int shndx = (int) reader.unsigned(p + 6, 2);
            long actual = shndx;
            if (shndx == 0xffff) {
                require(indices != null, "Archive ELF symbol extended section index absent");
                actual = reader.unsigned(indices.offset() + i * 4L, 4);
                require(actual >= 0xff00 && actual < count, "Archive ELF extended symbol index out of range");
            } else {
                if (indices != null) require(reader.unsigned(indices.offset() + i * 4L, 4) == 0, "Unexpected extended section index on ordinary ELF symbol");
                require(shndx == 0 || shndx == 0xfff1 || shndx == 0xfff2 || shndx < 0xff00 && shndx < count,
                        "Archive ELF native symbol section index outside member");
            }
            require((i < table.info()) == (binding == 0), "Archive ELF symbol binding order differs");
            long nameIndex = reader.unsigned(p, 4);
            require(nameIndex < strings.size(), "Archive ELF symbol name index outside string table");
            if ((binding == 1 || binding == 2) && actual != 0 && type != 3 && type != 4) {
                require(type <= 6, "Archive ELF external symbol has unadmitted native type");
                String name = boundedText(bytes, strings.offset() + nameIndex, strings.offset() + strings.size());
                safeSymbol(name); eligible.add(name);
            }
        }
        return List.copyOf(eligible);
    }

    private static ElfTable elfTable(NativeReader reader, long p) {
        return new ElfTable((int) reader.unsigned(p + 4, 4), reader.unsigned(p + 24, 8), reader.unsigned(p + 32, 8),
                reader.unsigned(p + 40, 4), reader.unsigned(p + 44, 4), reader.unsigned(p + 56, 8));
    }

    private static NativeSymbols coffSymbols(Target target, byte[] bytes, Checkpoint check) {
        NativeReader reader = new NativeReader(bytes, ByteOrder.LITTLE_ENDIAN);
        reader.range(0, 20);
        int machine = target == Target.T_WX ? 0x8664 : 0xaa64;
        boolean anonymous = reader.unsigned(0, 2) == 0 && reader.unsigned(2, 2) == 0xffff;
        boolean big = anonymous && reader.unsigned(4, 2) == 2;
        if (anonymous && !big) return shortImport(machine, bytes, reader);
        long sections, symbolOffset, symbolCount;
        int header, stride;
        if (big) {
            reader.range(0, 56);
            require(reader.unsigned(6, 2) == machine && at(bytes, 12, BIGOBJ_ID), "Archive BigObj target or class mismatch");
            sections = reader.unsigned(44, 4); symbolOffset = reader.unsigned(48, 4); symbolCount = reader.unsigned(52, 4);
            header = 56; stride = 20;
        } else {
            require(reader.unsigned(0, 2) == machine && reader.unsigned(16, 2) == 0, "Archive COFF member target or object header differs");
            sections = reader.unsigned(2, 2); symbolOffset = reader.unsigned(8, 4); symbolCount = reader.unsigned(12, 4);
            header = 20; stride = 18;
        }
        require(sections > 0 && sections <= (bytes.length - header) / 40, "Archive COFF section table extends outside member");
        long sectionEnd = header + sections * 40;
        if (symbolCount == 0) { require(symbolOffset == 0 || symbolOffset >= sectionEnd && symbolOffset <= bytes.length - 4, "Archive COFF empty symbol table offset invalid"); return new NativeSymbols("OBJECT", List.of(), null); }
        require(symbolOffset >= sectionEnd && symbolOffset <= bytes.length - 4 && symbolCount <= (bytes.length - symbolOffset - 4) / stride,
                "Archive COFF symbol table extent invalid");
        long stringOffset = symbolOffset + symbolCount * stride, stringSize = reader.unsigned(stringOffset, 4);
        require(stringSize >= 4 && stringSize <= bytes.length - stringOffset, "Archive COFF string table extent invalid");
        List<String> eligible = new ArrayList<>();
        for (long i = 0; i < symbolCount;) {
            check.check(); long p = symbolOffset + i * stride;
            long value = reader.unsigned(p + 8, 4);
            long section = big ? (int) reader.unsigned(p + 12, 4) : (short) reader.unsigned(p + 12, 2);
            int tail = big ? 18 : 16;
            int storage = (int) reader.unsigned(p + tail, 1), aux = (int) reader.unsigned(p + tail + 1, 1);
            require(section >= -2 && section <= sections && aux < symbolCount - i, "Archive COFF symbol has invalid section or auxiliary extent");
            if ((storage == 2 || storage == 105) && (section > 0 || section == -1 || section == 0 && value != 0)) {
                String name;
                if (reader.unsigned(p, 4) == 0) {
                    long index = reader.unsigned(p + 4, 4);
                    require(index >= 4 && index < stringSize, "Archive COFF long symbol name points outside strings");
                    name = boundedText(bytes, stringOffset + index, stringOffset + stringSize);
                } else {
                    int start = (int) p, stop = start;
                    while (stop < start + 8 && bytes[stop] != 0) stop++;
                    name = decode(bytes, start, stop - start);
                }
                safeCoffIndexSymbol(name); eligible.add(name);
            }
            i += 1 + aux;
        }
        return new NativeSymbols("OBJECT", eligible, null);
    }

    private static NativeSymbols shortImport(int machine, byte[] bytes, NativeReader reader) {
        require(reader.unsigned(4, 2) == 0 && reader.unsigned(6, 2) == machine, "Unsupported COFF short import version or machine");
        long size = reader.unsigned(12, 4), hint = reader.unsigned(16, 2), flags = reader.unsigned(18, 2);
        int type = (int) flags & 3, nameType = ((int) flags >>> 2) & 7;
        require((flags & ~31L) == 0 && type <= 2 && nameType <= 4 && size == bytes.length - 20L,
                "COFF short import has invalid type, reserved bits or data extent");
        Text symbol = textAt(bytes, 20, bytes.length); safeSymbol(symbol.value());
        Text dll = textAt(bytes, symbol.end(), bytes.length); safeName(dll.value());
        String imported = symbol.value(); int end = dll.end();
        if (nameType == 0) imported = null;
        else if (nameType == 2 || nameType == 3) {
            if (!imported.isEmpty() && "?@_".indexOf(imported.charAt(0)) >= 0) imported = imported.substring(1);
            if (nameType == 3 && imported.contains("@")) imported = imported.substring(0, imported.indexOf('@'));
        } else if (nameType == 4) {
            Text export = textAt(bytes, end, bytes.length); imported = export.value(); end = export.end();
        }
        require(end == bytes.length && (nameType == 0 || imported != null && !imported.isEmpty()), "COFF short import string population or import name differs");
        if (imported != null) safeSymbol(imported);
        Map<String, Object> importInfo = Json.obj("machine", machine, "version", 0, "timestamp", reader.unsigned(8, 4), "data_size", size,
                "import_type", type, "name_type", nameType, "ordinal_or_hint", hint, "public_symbol", symbol.value(),
                "dll", dll.value(), "imported_name", imported, "ordinal", nameType == 0 ? hint : null);
        List<String> eligible = type == 1 ? List.of("__imp_" + symbol.value()) : List.of(symbol.value(), "__imp_" + symbol.value());
        return new NativeSymbols("SHORT_IMPORT", eligible, importInfo);
    }

    private static List<String> machSymbols(Target target, byte[] bytes, Checkpoint check) {
        NativeReader reader = new NativeReader(bytes, ByteOrder.LITTLE_ENDIAN);
        reader.range(0, 32);
        require(reader.unsigned(0, 4) == 0xfeedfacfL && reader.unsigned(4, 4) == (target == Target.T_MX ? 0x01000007 : 0x0100000c)
                        && (reader.unsigned(8, 4) & 0x00ffffff) == (target == Target.T_MX ? 3 : 0) && reader.unsigned(12, 4) == 1,
                "Archive Mach member target, subtype or MH_OBJECT header differs");
        long ncmds = reader.unsigned(16, 4), commandSize = reader.unsigned(20, 4);
        require(commandSize <= bytes.length - 32L && ncmds <= commandSize / 8, "Archive Mach load command table extent invalid");
        long commandsEnd = 32 + commandSize, cursor = 32, symoff = -1, nsyms = 0, stroff = 0, strsize = 0, sections = 0;
        for (long i = 0; i < ncmds; i++) {
            check.check();
            require(cursor <= commandsEnd - 8, "Archive Mach command header truncated");
            long cmd = reader.unsigned(cursor, 4), size = reader.unsigned(cursor + 4, 4);
            require(size >= 8 && size % 8 == 0 && size <= commandsEnd - cursor, "Archive Mach load command extent invalid");
            if (cmd == 2) {
                require(size == 24 && symoff == -1, "Archive Mach duplicate or malformed LC_SYMTAB");
                symoff = reader.unsigned(cursor + 8, 4); nsyms = reader.unsigned(cursor + 12, 4);
                stroff = reader.unsigned(cursor + 16, 4); strsize = reader.unsigned(cursor + 20, 4);
            } else if (cmd == 0x19) {
                require(size >= 72, "Archive Mach LC_SEGMENT_64 is truncated");
                long nsects = reader.unsigned(cursor + 64, 4);
                require(size == 72 + 80 * nsects && nsects <= 255 - sections, "Archive Mach section extent/count invalid");
                long fileoff = reader.unsigned(cursor + 40, 8), filesize = reader.unsigned(cursor + 48, 8);
                reader.range(fileoff, filesize); sections += nsects;
            }
            cursor += size;
        }
        require(cursor == commandsEnd && sections > 0, "Archive Mach object load command or section population invalid");
        if (symoff < 0) return List.of();
        require(symoff >= commandsEnd && symoff <= bytes.length && nsyms <= (bytes.length - symoff) / 16
                        && stroff >= symoff + 16 * nsyms && strsize <= bytes.length - stroff,
                "Archive Mach nlist/string table extent invalid");
        List<String> eligible = new ArrayList<>();
        for (long i = 0; i < nsyms; i++) {
            check.check(); long p = symoff + 16 * i;
            long strx = reader.unsigned(p, 4), value = reader.bits64(p + 8);
            int nType = (int) reader.unsigned(p + 4, 1), section = (int) reader.unsigned(p + 5, 1), kind = nType & 14;
            require(strx < strsize && section <= sections, "Archive Mach nlist name/section index invalid");
            if ((nType & 0xe0) == 0 && (nType & 1) != 0) {
                require(kind == 0 || kind == 2 || kind == 14, "Archive Mach external symbol type unadmitted");
                if (kind == 14 || kind == 2 || kind == 0 && value != 0) {
                    require(kind == 14 ? section != 0 : section == 0, "Archive Mach defined symbol section discriminator differs");
                    String name = boundedText(bytes, stroff + strx, stroff + strsize);
                    safeSymbol(name); eligible.add(name);
                }
            }
        }
        return List.copyOf(eligible);
    }

    private static Map<String, Object> observation(Target target, String format, long length,
                                                    List<Map<String, Object>> specials, List<Map<String, Object>> members, Indexes indexes) {
        return Json.obj("target", target.id, "format_profile", format, "size_bytes", length, "special_members", specials,
                "members", members, "primary_index", indexes.primary().stream().map(R8NativeArchive::indexObservation).toList(),
                "secondary_index", indexes.secondary().stream().map(R8NativeArchive::indexObservation).toList(),
                "member_header_offsets", indexes.memberOffsets(), "wide_index", indexes.wide(), "sorted_index", indexes.sorted());
    }
    private static Map<String, Object> indexObservation(IndexEntry entry) {
        return Json.obj("symbol", entry.symbol(), "member_header_offset", entry.offset(), "member_ordinal", entry.member(),
                "ranlib_string_offset", entry.stringOffset());
    }
    private static Map<String, Object> headerObservation(HeaderFields header) {
        return Json.obj("header_offset", header.offset(), "native_header_name", header.name(), "date", header.date(), "uid", header.uid(),
                "gid", header.gid(), "mode_octal", header.mode(), "declared_size", header.size(), "outside_pad_bytes", header.outsidePad());
    }
    private static Map<String, Object> memberObservation(String name, HeaderFields header, int prefix, long storedSize,
                                                          String hash, NativeSymbols symbols) {
        Map<String, Object> result = new LinkedHashMap<>(headerObservation(header));
        result.put("name", name); result.put("name_prefix_bytes", prefix); result.put("stored_payload_offset", header.payload() + prefix);
        result.put("stored_payload_size", storedSize); result.put("stored_payload_sha256", hash);
        result.put("member_kind", symbols.kind()); result.put("eligible_symbols", symbols.eligible());
        result.put("import_binding", symbols.importInfo());
        return result;
    }
    private static Map<String, Object> specialObservation(String role, String name, HeaderFields header, int prefix, String hash) {
        Map<String, Object> result = new LinkedHashMap<>(headerObservation(header));
        result.put("role", role); result.put("name", name); result.put("name_prefix_bytes", prefix);
        result.put("payload_offset", header.payload() + prefix); result.put("payload_size", header.size() - prefix);
        result.put("payload_sha256", hash);
        return result;
    }

    private static HeaderFields writeHeader(byte[] bytes, long offset, String name, long size, String format, boolean special) {
        String date = "0", uid = format.equals(COFF) ? "" : "0", gid = uid, mode = special ? "0" : "644";
        long end = memberEnd(offset, size, bytes.length);
        int pos = (int) offset;
        field(bytes, pos, 16, name); field(bytes, pos + 16, 12, date); field(bytes, pos + 28, 6, uid);
        field(bytes, pos + 34, 6, gid); field(bytes, pos + 40, 8, mode); field(bytes, pos + 48, 10, Long.toString(size));
        bytes[pos + 58] = '`'; bytes[pos + 59] = '\n';
        int pad = (int) (size & 1);
        if (pad != 0) bytes[(int) end - 1] = '\n';
        return new HeaderFields(offset, name, date, uid, gid, mode, size, pad);
    }
    private static HeaderFields readHeader(byte[] bytes, long offset, String format) {
        require(offset >= MAGIC.length && offset <= bytes.length - HEADER && offset % 2 == 0, "Archive member header is out of bounded extent or alignment");
        int pos = (int) offset;
        require(bytes[pos + 58] == '`' && bytes[pos + 59] == '\n', "Archive member header trailer invalid");
        String name = field(bytes, pos, 16), date = field(bytes, pos + 16, 12), uid = field(bytes, pos + 28, 6), gid = field(bytes, pos + 34, 6);
        String mode = field(bytes, pos + 40, 8), textSize = field(bytes, pos + 48, 10);
        require(!name.isEmpty(), "Archive header native name is empty");
        boolean special = name.equals("/") || name.equals("//") || name.equals("/SYM64/");
        if (!special || !date.isEmpty()) decimal(date, "Archive date");
        if ((!format.equals(COFF) && !special) || !uid.isEmpty()) decimal(uid, "Archive uid");
        if ((!format.equals(COFF) && !special) || !gid.isEmpty()) decimal(gid, "Archive gid");
        require((special || !mode.isEmpty()) && mode.chars().allMatch(c -> c >= '0' && c <= '7'), "Archive mode field is not valid octal");
        long size = decimal(textSize, "Archive stored member size");
        require(size <= bytes.length - offset - HEADER, "Archive member declared extent exceeds actual bytes");
        int pad = (int) (size & 1);
        if (pad != 0) require(offset + HEADER + size < bytes.length && bytes[(int) (offset + HEADER + size)] == '\n',
                "Archive odd member has no exact LF padding");
        return new HeaderFields(offset, name, date, uid, gid, mode, size, pad);
    }
    private static void field(byte[] bytes, int offset, int width, String value) {
        require(ascii(value) && value.length() <= width, "Archive fixed ASCII field width exceeds format");
        Arrays.fill(bytes, offset, offset + width, (byte) ' ');
        byte[] raw = value.getBytes(StandardCharsets.US_ASCII);
        System.arraycopy(raw, 0, bytes, offset, raw.length);
    }
    private static String field(byte[] bytes, int offset, int width) {
        int end = offset + width;
        while (end > offset && bytes[end - 1] == ' ') end--;
        for (int i = offset; i < end; i++) require(bytes[i] >= 32 && bytes[i] < 127, "Archive fixed header field contains non-ASCII data");
        return new String(bytes, offset, end - offset, StandardCharsets.US_ASCII);
    }
    private static long decimal(String text, String field) {
        require(!text.isEmpty() && text.chars().allMatch(c -> c >= '0' && c <= '9'), field + " is not an unsigned decimal");
        long result = 0;
        for (int i = 0; i < text.length(); i++) {
            int digit = text.charAt(i) - '0';
            require(result <= (Long.MAX_VALUE - digit) / 10, field + " overflows actual bound");
            result = result * 10 + digit;
        }
        return result;
    }

    private record Text(String value, int end) {}
    private static Text textAt(byte[] bytes, int offset, int limit) {
        require(offset >= 0 && offset < limit && limit <= bytes.length, "Archive string offset is outside bounded member table");
        int end = offset;
        while (end < limit && bytes[end] != 0) end++;
        require(end < limit && end > offset, "Archive string is empty or has no bounded NUL terminator");
        return new Text(decode(bytes, offset, end - offset), end + 1);
    }
    private static String boundedText(byte[] bytes, long offset, long end) { return textAt(bytes, checkedInt(offset), checkedInt(end)).value(); }
    private static String decode(byte[] bytes, int offset, int size) {
        try { return StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes, offset, size)).toString(); }
        catch (CharacterCodingException e) { throw invalid("Archive member name or symbol table is not valid UTF-8"); }
    }
    private static byte[] utf8(String value) { return value.getBytes(StandardCharsets.UTF_8); }
    private static int compareText(String a, String b) { return Arrays.compareUnsigned(utf8(a), utf8(b)); }
    private static boolean ascii(String value) { return value.chars().allMatch(c -> c >= 32 && c < 127); }
    private static void safeSymbol(String value) {
        require(value != null && !value.isEmpty() && StandardCharsets.UTF_8.newEncoder().canEncode(value)
                        && value.codePoints().noneMatch(Character::isISOControl), "Archive index symbol is empty, malformed or contains controls");
    }
    /** Native COFF import library null-thunk sentinel is an actual symbol, never a path or generated user name. */
    private static void safeCoffIndexSymbol(String value) {
        if(value!=null&&value.startsWith("\u007f")&&value.substring(1).matches("[A-Za-z0-9_.$?@-]+_NULL_THUNK_DATA"))return;
        safeSymbol(value);
    }
    private static void safeName(String name) {
        safeSymbol(name);
        require(!name.isBlank() && !name.equals(".") && !name.equals("..") && !name.contains("/") && !name.contains("\\")
                        && !name.contains(":") && !name.startsWith("__.SYMDEF"), "Archive member basename is unsafe or reserved");
    }

    private static final class NativeReader {
        final byte[] bytes;
        final ByteBuffer input;
        NativeReader(byte[] bytes, ByteOrder order) { this.bytes = bytes; input = ByteBuffer.wrap(bytes).order(order); }
        void range(long offset, long width) { require(offset >= 0 && width >= 0 && offset <= bytes.length && width <= bytes.length - offset,
                "Native archive member field/table is outside actual bytes"); }
        long unsigned(long offset, int width) {
            range(offset, width); int p = (int) offset;
            long result = switch (width) { case 1 -> bytes[p] & 255L; case 2 -> Short.toUnsignedLong(input.getShort(p));
                case 4 -> Integer.toUnsignedLong(input.getInt(p)); case 8 -> input.getLong(p); default -> throw invalid("Unknown native field width"); };
            require(result >= 0, "Native offset/count exceeds actual bounded unsigned range");
            return result;
        }
        long bits64(long offset) { range(offset, 8); return input.getLong((int) offset); }
    }

    private static String format(Target target) {
        return switch (target) { case T_LX, T_LA, T_LR -> GNU; case T_WX, T_WA -> COFF; case T_MX, T_MA -> MACH; };
    }
    private static long bound(long maximum) {
        require(maximum > 0, "Invalid archive materialization bound"); return Math.min(maximum, CAP);
    }
    private static long add(long start, long length, long maximum) {
        if (start < 0 || length < 0 || start > maximum || length > maximum - start) throw limit("Archive extent exceeds actual materialization bound");
        return start + length;
    }
    private static long align(long start, int alignment, long maximum) { return add(start, (-start) & (alignment - 1), maximum); }
    private static long memberEnd(long offset, long size, long maximum) { return add(add(add(offset, HEADER, maximum), size, maximum), size & 1, maximum); }
    private static int checkedInt(long number) { require(number >= 0 && number <= Integer.MAX_VALUE, "Archive offset/count exceeds addressable range"); return (int) number; }
    private static ByteBuffer buffer(int size, ByteOrder order) { return ByteBuffer.allocate(size).order(order); }
    private static void copy(byte[] target, long offset, byte[] bytes) {
        require(offset >= 0 && offset <= target.length - bytes.length, "Archive serialized payload exceeds planned extent");
        System.arraycopy(bytes, 0, target, (int) offset, bytes.length);
    }
    private static byte[] slice(byte[] source, long offset, long size) {
        require(offset >= 0 && size >= 0 && offset <= source.length && size <= source.length - offset, "Archive stored payload exceeds actual extent");
        return Arrays.copyOfRange(source, (int) offset, (int) (offset + size));
    }
    private static boolean at(byte[] bytes, long offset, byte[] expected) {
        if (offset < 0 || offset > bytes.length - expected.length) return false;
        for (int i = 0; i < expected.length; i++) if (bytes[(int) offset + i] != expected[i]) return false;
        return true;
    }
    private static void zeros(byte[] bytes, int start, int end) {
        require(start >= 0 && start <= end && end <= bytes.length, "Archive pad extent invalid");
        for (int i = start; i < end; i++) require(bytes[i] == 0, "Archive index/name pad must be zero");
    }
    private static String hash(byte[] bytes, int offset, int size) {
        try { MessageDigest digest = MessageDigest.getInstance("SHA-256"); digest.update(bytes, offset, size); return HexFormat.of().formatHex(digest.digest()); }
        catch (NoSuchAlgorithmException e) { throw new IllegalStateException(e); }
    }
    private static void require(boolean condition, String detail) { if (!condition) throw invalid(detail); }
    private static AicException invalid(String detail) { return new AicException("E_OBJECT", detail); }
    private static AicException limit(String detail) { return new AicException("E_LIMIT", detail); }
}
