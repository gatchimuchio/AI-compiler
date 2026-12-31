package aic;

import aic.R8ObjectModel.*;
import aic.R8Product.Target;
import aic.R8SymbolJson.Checkpoint;

import java.math.BigInteger;
import java.util.*;

/** Deterministic D15 internal selection, symbol resolution and section-relative relocation plan. */
final class R8StaticLinker {
    private static final BigInteger ZERO = BigInteger.ZERO, ONE = BigInteger.ONE;
    private static final long MAX_IMAGE = 512L * 1024 * 1024;
    private R8StaticLinker() {}

    record Linkage(String version, String abiSha256, String signatureSha256, boolean required,
                   boolean weakGuarded, String dependencyId) {
        Linkage {
            identity(version); digest(abiSha256); digest(signatureSha256);
            if (dependencyId != null) identity(dependencyId);
            require(!required || !weakGuarded, "A required native declaration cannot be marked optional weak");
        }
    }
    record DependencyLock(String id, String version, String sha256, String abiSha256, String kind, List<String> verifiedObjectProviders) {
        DependencyLock {
            identity(id); identity(version); digest(sha256); digest(abiSha256); identity(kind);
            verifiedObjectProviders = List.copyOf(verifiedObjectProviders);
            require(new HashSet<>(verifiedObjectProviders).size() == verifiedObjectProviders.size(), "Duplicate exact object provider binding");
            for (String provider : verifiedObjectProviders) identity(provider);
            require(verifiedObjectProviders.isEmpty() || kind.equals("AIC_MODULE"), "Derived object provider binding is only valid for an actual AIC source-module dependency");
        }
        DependencyLock(String id, String version, String sha256, String abiSha256, String kind) {
            this(id, version, sha256, abiSha256, kind, List.of());
        }
    }
    record SymbolId(String objectId, String symbolId) {
        SymbolId { identity(objectId); identity(symbolId); }
        Map<String, Object> wire() { return Json.obj("object_id", objectId, "symbol_id", symbolId); }
    }
    record SectionId(String objectId, String sectionId) {
        SectionId { identity(objectId); identity(sectionId); }
        Map<String, Object> wire() { return Json.obj("object_id", objectId, "section_id", sectionId); }
    }
    record ExternalKey(String nativeName, String version, String abiSha256, String signatureSha256, String kind) {
        ExternalKey { identity(nativeName); identity(version); digest(abiSha256); digest(signatureSha256); identity(kind); }
        Map<String, Object> wire() { return Json.obj("native_name", nativeName, "version", version, "abi_sha256", abiSha256, "signature_sha256", signatureSha256, "kind", kind); }
    }
    record ApprovedSelection(String externalName, List<SymbolId> candidates, SymbolId winner, String proofSha256) {
        ApprovedSelection {
            identity(externalName); digest(proofSha256); candidates = List.copyOf(candidates); Objects.requireNonNull(winner);
            require(candidates.size() > 1 && new HashSet<>(candidates).size() == candidates.size() && candidates.contains(winner),
                    "Approved native symbol selection lacks exact candidate/winner identities");
        }
    }
    record ObjectUnit(String id, Plan plan, byte[] object, Map<String, Linkage> linkage) {
        ObjectUnit {
            identity(id); Objects.requireNonNull(plan); Objects.requireNonNull(object); require(object.length > 0, "Native link object is empty");
            object = object.clone(); linkage = Map.copyOf(linkage);
        }
        @Override public byte[] object() { return object.clone(); }
    }
    sealed interface Input permits ObjectInput, ArchiveInput, ArchiveGroup {}
    record ObjectInput(ObjectUnit object) implements Input { ObjectInput { Objects.requireNonNull(object); } }
    record ArchiveMember(String id, String name, long headerOffset, long originalSize, ObjectUnit object) {
        ArchiveMember { identity(id); identity(name); require(headerOffset >= 8 && originalSize > 0, "Invalid frozen archive member coordinate"); Objects.requireNonNull(object); }
    }
    record ArchiveInput(String id, byte[] archive, List<ArchiveMember> members) implements Input {
        ArchiveInput { identity(id); Objects.requireNonNull(archive); archive = archive.clone(); members = List.copyOf(members); require(!members.isEmpty(), "Native archive member plan is empty"); }
        @Override public byte[] archive() { return archive.clone(); }
    }
    record ArchiveGroup(String id, List<ArchiveInput> archives) implements Input {
        ArchiveGroup { identity(id); archives = List.copyOf(archives); require(!archives.isEmpty(), "Explicit native archive rescan group is empty"); }
    }
    record Request(Target target, List<Input> inputs, List<String> requiredExternalNames, boolean completeInputRescan,
                   long baseAddress, long maximumBytes, List<ApprovedSelection> approvedSelections,
                   Map<String, DependencyLock> dependencies) {
        Request {
            Objects.requireNonNull(target); inputs = List.copyOf(inputs); requiredExternalNames = List.copyOf(requiredExternalNames);
            approvedSelections = List.copyOf(approvedSelections); dependencies = Map.copyOf(dependencies);
            require(!inputs.isEmpty() && baseAddress >= 0 && maximumBytes > 0 && maximumBytes <= MAX_IMAGE,
                    "Invalid static native link extent or input population");
            require(baseAddress <= Long.MAX_VALUE - maximumBytes, "Static native image-coordinate range cannot be represented");
            require(new HashSet<>(requiredExternalNames).size() == requiredExternalNames.size(), "Duplicate required native link root");
            for (String name : requiredExternalNames) identity(name);
            for (Map.Entry<String, DependencyLock> lock : dependencies.entrySet()) require(lock.getKey().equals(lock.getValue().id()), "Dependency lock identity differs from lookup key");
        }
        Request(Target target, List<Input> inputs, List<String> requiredExternalNames, boolean completeInputRescan, long baseAddress, long maximumBytes) {
            this(target, inputs, requiredExternalNames, completeInputRescan, baseAddress, maximumBytes, List.of(), Map.of());
        }
        Request(Target target, List<Input> inputs, List<String> requiredExternalNames, boolean completeInputRescan, long baseAddress, long maximumBytes,
                List<ApprovedSelection> approvedSelections) {
            this(target, inputs, requiredExternalNames, completeInputRescan, baseAddress, maximumBytes, approvedSelections, Map.of());
        }
    }
    record SelectedObject(ObjectUnit object, String objectSha256, String archiveId, String archiveSha256, String memberId,
                          Long memberHeaderOffset, Long memberPayloadOffset, Long originalSize, String reason) {
        Map<String, Object> wire() {
            return Json.obj("object_id", object.id(), "object_sha256", objectSha256, "archive_id", archiveId, "archive_sha256", archiveSha256,
                    "member_id", memberId, "member_header_offset", decimal(memberHeaderOffset), "member_payload_offset", decimal(memberPayloadOffset),
                    "original_size", decimal(originalSize), "selection_reason", reason);
        }
    }
    record GroupDecision(String signature, String selection, List<SectionId> selected, List<SectionId> discarded,
                         String proofSha256, boolean requiresReserialization) {
        GroupDecision { selected = List.copyOf(selected); discarded = List.copyOf(discarded); }
        Map<String, Object> wire() { return Json.obj("signature", signature, "selection", selection, "selected", selected.stream().map(SectionId::wire).toList(),
                "discarded", discarded.stream().map(SectionId::wire).toList(), "proof_sha256", proofSha256, "requires_reserialization", requiresReserialization); }
    }
    record SectionPlacement(SectionId source, String kind, String nativeName, int regionIndex, long address,
                            long regionOffset, long logicalSize, long alignment, boolean zeroFill, boolean tlsTemplate) {
        Map<String, Object> wire() { return Json.obj("source", source.wire(), "kind", kind, "name", nativeName, "region_index", Integer.toString(regionIndex),
                "address", Long.toString(address), "region_offset", Long.toString(regionOffset), "logical_size", Long.toString(logicalSize),
                "alignment", Long.toString(alignment), "zero_fill", zeroFill, "tls_template", tlsTemplate); }
    }
    record Region(int index, String segment, String nativeName, String kind, Set<String> permissions, long address, long size, long alignment) {
        Region { permissions = Set.copyOf(permissions); }
        Map<String, Object> wire() { return Json.obj("index", Integer.toString(index), "segment", segment, "name", nativeName, "kind", kind,
                "permissions", permissions.stream().sorted().toList(), "address", Long.toString(address), "size", Long.toString(size), "alignment", Long.toString(alignment)); }
    }
    record SymbolBinding(SymbolId reference, ExternalKey key, String state, SymbolId definition, SectionId section,
                         BigInteger address, Integer regionIndex, BigInteger sectionBase, long size, long alignment, String dependencyId) {
        Map<String, Object> wire() { return Json.obj("reference", reference.wire(), "external_key", key == null ? null : key.wire(), "state", state,
                "definition", definition == null ? null : definition.wire(), "section", section == null ? null : section.wire(),
                "address", address == null ? null : address.toString(), "region_index", regionIndex == null ? null : regionIndex.toString(),
                "section_base", sectionBase == null ? null : sectionBase.toString(), "size", Long.toString(size), "alignment", Long.toString(alignment), "dependency_id", dependencyId); }
    }
    record Obligation(String kind, String objectId, String sourceId, String reason, Map<String, Object> binding) {
        Obligation { binding = R8ObjectModel.freezeMap(binding); }
        Map<String, Object> wire() { return Json.obj("kind", kind, "object_id", objectId, "source_id", sourceId, "reason", reason, "binding", binding); }
    }
    record RelocationResult(String objectId, String intentId, String kind, SectionId source, long sourceOffset,
                            String state, SymbolId selectedTarget, BigInteger logicalValue, BigInteger encodedValue, String pairGroup) {
        Map<String, Object> wire() { return Json.obj("object_id", objectId, "intent_id", intentId, "kind", kind, "source", source.wire(),
                "source_offset", Long.toString(sourceOffset), "state", state, "target", selectedTarget == null ? null : selectedTarget.wire(),
                "logical_value", logicalValue == null ? null : logicalValue.toString(), "encoded_value", encodedValue == null ? null : encodedValue.toString(), "pair_group", pairGroup); }
    }
    record PatchedSection(SectionId source, byte[] bytes, String originalSha256, String patchedSha256) {
        PatchedSection { bytes = bytes.clone(); }
        @Override public byte[] bytes() { return bytes.clone(); }
        Map<String, Object> wire() { return Json.obj("source", source.wire(), "size_bytes", Integer.toString(bytes.length), "original_sha256", originalSha256, "patched_sha256", patchedSha256); }
    }
    record Result(Target target, List<SelectedObject> selectedObjects, List<GroupDecision> groups,
                  List<SectionPlacement> placements, List<Region> regions, List<SymbolBinding> symbols,
                  List<RelocationResult> relocations, List<PatchedSection> patchedSections, List<Obligation> adapterObligations,
                  List<SectionId> discardedSections, long placedBytes, boolean internalResolutionComplete) {
        Result {
            selectedObjects = List.copyOf(selectedObjects); groups = List.copyOf(groups); placements = List.copyOf(placements);
            regions = List.copyOf(regions); symbols = List.copyOf(symbols); relocations = List.copyOf(relocations);
            patchedSections = List.copyOf(patchedSections); adapterObligations = List.copyOf(adapterObligations); discardedSections = List.copyOf(discardedSections);
        }
        Map<String, Object> wire() {
            return Json.obj("kind", "INTERNAL_STATIC_LINK_PLAN", "target", target.id, "selected_objects", selectedObjects.stream().map(SelectedObject::wire).toList(),
                    "groups", groups.stream().map(GroupDecision::wire).toList(), "placements", placements.stream().map(SectionPlacement::wire).toList(),
                    "regions", regions.stream().map(Region::wire).toList(), "symbols", symbols.stream().map(SymbolBinding::wire).toList(),
                    "relocations", relocations.stream().map(RelocationResult::wire).toList(), "patched_sections", patchedSections.stream().map(PatchedSection::wire).toList(),
                    "adapter_obligations", adapterObligations.stream().map(Obligation::wire).toList(), "discarded_sections", discardedSections.stream().map(SectionId::wire).toList(),
                    "placed_bytes", Long.toString(placedBytes), "internal_resolution_complete", internalResolutionComplete,
                    "coordinate_scope", "INTERNAL_CHECKED_LAYOUT_NOT_NATIVE_IMAGE");
        }
    }

    private record Validated(ObjectUnit unit, String sha, Map<String, Symbol> symbols, Map<String, Section> sections,
                             Map<String, ExternalKey> externalKeys, Set<String> eligibleNames) {}
    private record MemberSource(ArchiveMember member, Validated object, long payloadOffset) {}
    private record ValidatedArchive(ArchiveInput input, String sha, List<MemberSource> members, Map<String, List<Integer>> indexedMembers) {}
    private record Candidate(Validated owner, Symbol symbol, ExternalKey key) {
        SymbolId id() { return new SymbolId(owner.unit().id(), symbol.id()); }
        SectionId section() { return symbol.sectionId() == null ? null : new SectionId(owner.unit().id(), symbol.sectionId()); }
        Linkage linkage() { return owner.unit().linkage().get(symbol.id()); }
        boolean common() { return symbol.definition().equals("COMMON"); }
        boolean strong() { return !common() && !symbol.binding().equals("WEAK"); }
    }
    private record Need(ExternalKey key, String dependencyId, boolean required) {}
    private record GlobalChoice(Candidate winner, List<Candidate> commonCandidates) {}
    private record GroupCandidate(Validated object, String id, String selection, Candidate key, List<Section> sections,
                                  Section root, Set<ExternalKey> publicNames, String equivalence) {
        List<SectionId> identities() { return sections.stream().map(s -> new SectionId(object.unit().id(), s.id())).toList(); }
    }
    private record GroupAnalysis(Set<SectionId> discarded, List<GroupDecision> decisions, Set<SectionId> rebuildSections,
                                 List<Obligation> obligations) {}
    private record Analysis(GroupAnalysis groups, Map<ExternalKey, GlobalChoice> choices, Map<ExternalKey, List<Candidate>> declarations,
                            Set<Need> needs) {}
    private record RegionKey(String segment, String name, String kind, Set<String> permissions, boolean zeroFill) {}
    private record CommonAllocation(ExternalKey key, GlobalChoice choice, long size, long alignment) {}
    private record Layout(Map<SectionId, SectionPlacement> placements, List<Region> regions,
                          Map<ExternalKey, SymbolBinding> commonSymbols, long extent) {}
    private record Resolved(SymbolBinding binding, boolean adapter) {}
    private record Computation(BigInteger logical, BigInteger encoded) {}

    private static final class Engine {
        final Request request;
        final Checkpoint check;
        final Map<String, Validated> all = new LinkedHashMap<>();
        final Map<String, SelectedObject> selected = new LinkedHashMap<>();
        final Map<String, ValidatedArchive> archives = new LinkedHashMap<>();
        final Map<String, Set<ExternalKey>> keysByName = new LinkedHashMap<>();
        final Set<String> inputIdentities = new HashSet<>();
        final List<Obligation> obligations = new ArrayList<>();

        Engine(Request request, Checkpoint check) { this.request = request; this.check = Objects.requireNonNull(check); }

        Result resolve() {
            preflight();
            for (Input input : request.inputs()) {
                check.check();
                if (input instanceof ObjectInput direct) selectDirect(all.get(direct.object().id()));
                else if (input instanceof ArchiveInput archive) scan(archives.get(archive.id()));
                else if (input instanceof ArchiveGroup group) rescan(group.archives().stream().map(a -> archives.get(a.id())).toList());
            }
            if (request.completeInputRescan()) rescan(List.copyOf(archives.values()));
            Analysis analysis = analyze(true);
            obligations.addAll(analysis.groups().obligations());
            Layout layout = layout(analysis);
            Map<SymbolId, SymbolBinding> bindings = bindSymbols(analysis, layout);
            verifyRoots(analysis);
            List<RelocationResult> relocated = new ArrayList<>(); List<PatchedSection> patched = new ArrayList<>();
            relocate(analysis, layout, bindings, relocated, patched);
            return new Result(request.target(), List.copyOf(selected.values()), analysis.groups().decisions(), List.copyOf(layout.placements().values()),
                    layout.regions(), List.copyOf(bindings.values()), relocated, patched, obligations, List.copyOf(analysis.groups().discarded()),
                    layout.extent(), obligations.isEmpty());
        }

        private void preflight() {
            long inputBytes = 0;
            for (Input input : request.inputs()) {
                check.check();
                if (input instanceof ObjectInput direct) {
                    inputBytes = add(inputBytes, direct.object().object.length, request.maximumBytes());
                    validateObject(direct.object());
                } else if (input instanceof ArchiveInput archive) {
                    inputBytes = add(inputBytes, archive.archive.length, request.maximumBytes());
                    validateArchive(archive);
                } else if (input instanceof ArchiveGroup group) {
                    require(inputIdentities.add(group.id()), "Duplicate explicit archive group identity");
                    for (ArchiveInput archive : group.archives()) {
                        inputBytes = add(inputBytes, archive.archive.length, request.maximumBytes());
                        validateArchive(archive);
                    }
                }
            }
            for (String root : request.requiredExternalNames()) {
                Set<ExternalKey> keys = keysByName.get(root);
                require(keys != null && !keys.isEmpty(), "Required native root is absent from frozen inputs: " + root);
                if (keys.size() != 1) throw abi("Required native root has ambiguous ABI/version/signature: " + root);
            }
        }

        private Validated validateObject(ObjectUnit unit) {
            check.check();
            require(inputIdentities.add(unit.id()) && !all.containsKey(unit.id()), "Duplicate native object/member identity: " + unit.id());
            require(unit.plan().target() == request.target(), "Native link object target differs: " + unit.id());
            if (unit.object.length > request.maximumBytes()) throw limit("Native input object exceeds static link bound");
            Written reconstructed = switch (request.target()) {
                case T_LX, T_LA, T_LR -> R8Elf64Object.write(unit.plan(), check);
                case T_WX, T_WA -> R8CoffObject.write(unit.plan(), check);
                case T_MX, T_MA -> R8MachO64Object.write(unit.plan(), check);
            };
            require(Arrays.equals(reconstructed.bytes(), unit.object), "Retained object bytes differ from exact actual typed object plan: " + unit.id());
            Map<String, Object> observed = R8ObjectWriter.read(request.target(), unit.object, request.maximumBytes(), check);
            require(Arrays.equals(Json.canonicalBytes(observed, request.maximumBytes()), Json.canonicalBytes(reconstructed.expectedObservation(), request.maximumBytes())),
                    "Independent native object structure differs from typed link input: " + unit.id());
            Map<String, Symbol> symbols = new LinkedHashMap<>();
            Map<String, Section> sections = new LinkedHashMap<>();
            Map<String, ExternalKey> keys = new LinkedHashMap<>();
            for (Section section : unit.plan().sections()) require(sections.putIfAbsent(section.id(), section) == null, "Duplicate native source section");
            for (Symbol symbol : unit.plan().symbols()) {
                check.check();
                require(symbols.putIfAbsent(symbol.id(), symbol) == null, "Duplicate native source symbol");
                if (symbol.binding().equals("LOCAL")) {
                    require(!symbol.definition().equals("UNDEFINED"), "Local native symbol cannot be unresolved: " + symbol.id());
                    continue;
                }
                Linkage linkage = unit.linkage().get(symbol.id());
                if (linkage == null) throw abi("Native external symbol lacks exact version/ABI/signature: " + symbol.id());
                ExternalKey key = new ExternalKey(symbol.name(), linkage.version(), linkage.abiSha256(), linkage.signatureSha256(), symbol.kind());
                keys.put(symbol.id(), key); keysByName.computeIfAbsent(key.nativeName(), ignored -> new LinkedHashSet<>()).add(key);
                if (linkage.weakGuarded() && !symbol.binding().equals("WEAK")) throw abi("Optional-weak guard applied to an actual non-weak symbol");
                if (linkage.dependencyId() != null) dependency(linkage);
            }
            require(symbols.keySet().containsAll(unit.linkage().keySet()), "Native linkage plan names a nonexistent original symbol");
            Set<String> eligible = Set.copyOf(R8NativeArchive.eligibleSymbols(request.target(), unit.object, check));
            Validated actual = new Validated(unit, Archive.sha256(unit.object), Collections.unmodifiableMap(symbols), Collections.unmodifiableMap(sections),
                    Collections.unmodifiableMap(keys), eligible);
            all.put(unit.id(), actual);
            validateGroupMembership(actual);
            return actual;
        }

        private void validateArchive(ArchiveInput archive) {
            require(inputIdentities.add(archive.id()), "Duplicate native archive input identity: " + archive.id());
            Map<String, Object> observed = R8NativeArchive.read(request.target(), archive.archive, request.maximumBytes(), check);
            List<Object> actualMembers = Json.array(observed.get("members"));
            require(actualMembers.size() == archive.members().size(), "Frozen typed archive member population differs from actual archive");
            List<MemberSource> members = new ArrayList<>(); Set<String> memberIds = new HashSet<>();
            boolean mach = request.target() == Target.T_MX || request.target() == Target.T_MA;
            for (int i = 0; i < actualMembers.size(); i++) {
                check.check();
                ArchiveMember member = archive.members().get(i); Map<String, Object> actual = Json.object(actualMembers.get(i));
                require(memberIds.add(member.id()) && member.name().equals(actual.get("name"))
                                && member.headerOffset() == number(actual.get("header_offset")) && "OBJECT".equals(actual.get("member_kind")),
                        "Archive member identity differs from exact independently parsed native member");
                long payload = number(actual.get("stored_payload_offset")), stored = number(actual.get("stored_payload_size"));
                long length = member.originalSize();
                require(length == member.object().object.length && stored >= length && payload <= archive.archive.length - stored,
                        "Frozen source object extent differs from actual archive member");
                if (mach) {
                    require(stored - length < 8 && (payload & 7) == 0 && (stored & 7) == 0,
                            "Mach archived original member does not have exact aligned extent");
                    for (long p = payload + length; p < payload + stored; p++) require(archive.archive[(int) p] == '\n', "Mach stored member padding differs from declared original object");
                } else require(stored == length, "Conventional archive source member extent differs");
                for (int p = 0; p < length; p++) {
                    if ((p & 0xffff) == 0) check.check();
                    require(archive.archive[(int) payload + p] == member.object().object[p], "Archive member bytes differ from exact retained original object");
                }
                Validated object = validateObject(member.object());
                require(object.eligibleNames().equals(new HashSet<>(texts(actual.get("eligible_symbols")))), "Archive typed object eligible names differ from actual member");
                members.add(new MemberSource(member, object, payload));
            }
            Map<String, List<Integer>> index = new LinkedHashMap<>();
            for (Object raw : Json.array(observed.get("primary_index"))) {
                Map<String, Object> entry = Json.object(raw); String name = Json.text(entry.get("symbol"));
                int member = Math.toIntExact(number(entry.get("member_ordinal")));
                require(member >= 0 && member < members.size() && members.get(member).member().headerOffset() == number(entry.get("member_header_offset")),
                        "Archive native index source coordinate differs");
                List<Integer> candidates = index.computeIfAbsent(name, ignored -> new ArrayList<>());
                if (!candidates.contains(member)) candidates.add(member);
            }
            archives.put(archive.id(), new ValidatedArchive(archive, Archive.sha256(archive.archive), List.copyOf(members), index));
        }

        private void selectDirect(Validated object) {
            require(selected.putIfAbsent(object.unit().id(), new SelectedObject(object.unit(), object.sha(), null, null, null,
                    null, null, (long) object.unit().object.length, "DIRECT_ORDERED_OBJECT")) == null, "Duplicate selected direct native object");
        }

        private boolean scan(ValidatedArchive archive) {
            boolean changed = false;
            for (;;) {
                check.check(); Analysis current = analyze(false);
                MemberSource choice = null; Need reason = null;
                boolean replacesCommon = false;
                for (int i = 0; i < archive.members().size() && choice == null; i++) {
                    MemberSource candidate = archive.members().get(i);
                    if (selected.containsKey(candidate.object().unit().id())) continue;
                    for (Need need : current.needs()) {
                        if (!need.required()) continue;
                        GlobalChoice existing = current.choices().get(need.key());
                        boolean resolved = existing != null && compatible(existing.winner(), need.dependencyId());
                        if (resolved && !existing.winner().common()) continue;
                        if (!archive.indexedMembers().getOrDefault(need.key().nativeName(), List.of()).contains(i)) continue;
                        if (candidate.object().symbols().values().stream().anyMatch(symbol -> defines(symbol) && need.key().equals(candidate.object().externalKeys().get(symbol.id()))
                                && (!resolved || new Candidate(candidate.object(), symbol, need.key()).strong())
                                && compatible(new Candidate(candidate.object(), symbol, need.key()), need.dependencyId(), archive.input().id(), archive.sha()))) {
                            choice = candidate; reason = need; replacesCommon = resolved; break;
                        }
                    }
                }
                if (choice == null) return changed;
                Validated actual = choice.object(); ArchiveMember member = choice.member();
                selected.put(actual.unit().id(), new SelectedObject(actual.unit(), actual.sha(), archive.input().id(), archive.sha(), member.id(),
                        member.headerOffset(), choice.payloadOffset(), member.originalSize(), (replacesCommon ? "TENTATIVE_COMMON_OVERRIDE:" : "UNRESOLVED:") + reason.key().nativeName()));
                changed = true;
            }
        }

        private void rescan(List<ValidatedArchive> group) {
            boolean changed;
            do {
                check.check(); changed = false;
                for (ValidatedArchive archive : group) changed |= scan(archive);
            } while (changed);
        }

        private Analysis analyze(boolean finish) {
            GroupAnalysis groups = chooseGroups(finish);
            Analysis actual = analyzeLive(groups, finish);
            GroupAnalysis overridden = applyIndependentOverrides(actual, finish);
            if (!overridden.discarded().equals(groups.discarded())) actual = analyzeLive(overridden, finish);
            return actual;
        }

        private Analysis analyzeLive(GroupAnalysis groups, boolean finish) {
            Map<ExternalKey, List<Candidate>> definitions = new LinkedHashMap<>(), declarations = new LinkedHashMap<>();
            Map<String, ExternalKey> nameContracts = new HashMap<>();
            for (SelectedObject source : selected.values()) {
                check.check(); Validated object = all.get(source.object().id());
                for (Symbol symbol : object.symbols().values()) {
                    ExternalKey key = object.externalKeys().get(symbol.id()); if (key == null) continue;
                    Candidate candidate = new Candidate(object, symbol, key);
                    if (candidate.section() != null && groups.discarded().contains(candidate.section())) continue;
                    ExternalKey prior = nameContracts.putIfAbsent(key.nativeName(), key);
                    if (prior != null && !prior.equals(key)) throw abi("Actual selected native name carries incompatible version/ABI/signature: " + key.nativeName());
                    if (defines(symbol)) definitions.computeIfAbsent(key, ignored -> new ArrayList<>()).add(candidate);
                    else declarations.computeIfAbsent(key, ignored -> new ArrayList<>()).add(candidate);
                }
            }
            Map<ExternalKey, GlobalChoice> choices = new LinkedHashMap<>();
            for (Map.Entry<ExternalKey, List<Candidate>> entry : definitions.entrySet()) choices.put(entry.getKey(), chooseGlobal(entry.getKey(), entry.getValue(), finish));
            Set<Need> needs = new LinkedHashSet<>();
            for (String root : request.requiredExternalNames()) needs.add(new Need(keysByName.get(root).iterator().next(), null, true));
            for (Map.Entry<ExternalKey, GlobalChoice> entry : choices.entrySet()) if (entry.getValue().winner().common())
                needs.add(new Need(entry.getKey(), null, true));
            for (Map.Entry<ExternalKey, List<Candidate>> entry : declarations.entrySet()) for (Candidate reference : entry.getValue()) {
                Linkage linkage = reference.linkage();
                if (reference.symbol().binding().equals("WEAK") && !linkage.required() && !linkage.weakGuarded() && reference.symbol().weakFallbackSymbolId() == null)
                    throw abi("Optional unresolved native weak declaration lacks actual guard: " + reference.id());
                boolean needed = !reference.symbol().binding().equals("WEAK") || linkage.required() || referencedFromLiveSection(reference, groups.discarded());
                boolean strong = needed && (!reference.symbol().binding().equals("WEAK") || linkage.required());
                if (reference.symbol().weakFallbackSymbolId() != null) {
                    require(windows() && Set.of("NOLIBRARY", "LIBRARY", "ALIAS").contains(reference.symbol().weakSearch()),
                            "Unadmitted native weak fallback/search contract");
                    strong = needed && reference.symbol().weakSearch().equals("LIBRARY");
                }
                if (needed) needs.add(new Need(entry.getKey(), linkage.dependencyId(), strong));
            }
            return new Analysis(groups, choices, declarations, needs);
        }

        private GroupAnalysis applyIndependentOverrides(Analysis analysis, boolean finish) {
            Set<SectionId> discarded = new LinkedHashSet<>(analysis.groups().discarded());
            Set<SectionId> rebuild = new LinkedHashSet<>(analysis.groups().rebuildSections());
            List<GroupDecision> decisions = new ArrayList<>(analysis.groups().decisions());
            List<Obligation> required = new ArrayList<>(analysis.groups().obligations());
            for (SelectedObject source : selected.values()) {
                Validated object = all.get(source.object().id());
                for (GroupCandidate group : groupCandidates(object)) {
                    check.check(); Set<SectionId> members = Set.copyOf(group.identities());
                    if (members.stream().allMatch(discarded::contains)) continue;
                    for (ExternalKey name : group.publicNames()) {
                        GlobalChoice selectedChoice = analysis.choices().get(name);
                        if (selectedChoice == null || selectedChoice.winner().section() != null && members.contains(selectedChoice.winner().section())) continue;
                        List<Candidate> own = new ArrayList<>(), candidates = new ArrayList<>();
                        for (SelectedObject otherSource : selected.values()) {
                            Validated other = all.get(otherSource.object().id());
                            for (Symbol symbol : other.symbols().values()) if (defines(symbol) && name.equals(other.externalKeys().get(symbol.id()))) {
                                Candidate candidate = new Candidate(other, symbol, name);
                                if (candidate.section() != null && discarded.contains(candidate.section())) continue;
                                candidates.add(candidate);
                                if (candidate.section() != null && members.contains(candidate.section())) own.add(candidate);
                            }
                        }
                        require(group.publicNames().size() == 1 && own.size() == 1 && own.get(0).symbol().binding().equals("WEAK"),
                                "Independent native symbol winner violates exact complete group co-selection: " + name.nativeName());
                        ApprovedSelection approval = findApproval(name.nativeName(), candidates);
                        if (finish) require(approval != null && approval.winner().equals(selectedChoice.winner().id()),
                                "Independent public weak group override lacks exact approved candidate/winner: " + name.nativeName());
                        discarded.addAll(members);
                        SectionId winner = selectedChoice.winner().section();
                        List<SectionId> kept = winner == null ? List.of() : List.of(winner);
                        decisions.add(new GroupDecision(name.nativeName(), "WEAK_OVERRIDE", kept, group.identities(),
                                approval == null ? null : approval.proofSha256(), mach()));
                        if (finish && mach()) required.add(new Obligation("NATIVE_GROUP_RESERIALIZATION_REQUIRED", object.unit().id(), group.id(),
                                "Independent approved public weak override retires all subordinate contributions before Darwin link",
                                Json.obj("winner", selectedChoice.winner().id().wire(), "retired", group.identities().stream().map(SectionId::wire).toList(),
                                        "proof_sha256", approval == null ? null : approval.proofSha256())));
                        break;
                    }
                }
            }
            if (mach() && !discarded.equals(analysis.groups().discarded())) identifyMetadataRebuilds(discarded, rebuild, required, finish);
            return new GroupAnalysis(Collections.unmodifiableSet(discarded), decisions, Collections.unmodifiableSet(rebuild), required);
        }

        private boolean referencedFromLiveSection(Candidate reference, Set<SectionId> discarded) {
            return reference.owner().unit().plan().relocations().stream().anyMatch(r -> r.targetId().equals(reference.symbol().id())
                    && !discarded.contains(new SectionId(reference.owner().unit().id(), r.sectionId())));
        }

        private GlobalChoice chooseGlobal(ExternalKey key, List<Candidate> candidates, boolean finish) {
            List<Candidate> strong = candidates.stream().filter(Candidate::strong).toList();
            List<Candidate> common = candidates.stream().filter(Candidate::common).toList();
            if (strong.size() > 1) throw link("Duplicate strong native definition: " + key.nativeName());
            Candidate winner = !strong.isEmpty() ? strong.get(0) : !common.isEmpty() ? common.get(0) : candidates.get(0);
            if (candidates.size() > 1 && candidates.stream().anyMatch(c -> c.symbol().binding().equals("WEAK"))) {
                ApprovedSelection approval = approved(key.nativeName(), candidates, finish);
                if (approval != null) {
                    Candidate chosen = candidates.stream().filter(c -> c.id().equals(approval.winner())).findFirst().orElseThrow();
                    require((strong.isEmpty() || chosen.equals(strong.get(0))) && (!strong.isEmpty() || common.isEmpty() || chosen.common()),
                            "Approved native winner contradicts strong/common/weak precedence: " + key.nativeName());
                    winner = chosen;
                }
            }
            return new GlobalChoice(winner, winner.common() ? common : List.of());
        }

        private ApprovedSelection approved(String name, List<Candidate> candidates, boolean finish) {
            Set<SymbolId> actual = new LinkedHashSet<>(); for (Candidate candidate : candidates) actual.add(candidate.id());
            List<ApprovedSelection> matches = request.approvedSelections().stream().filter(p -> p.externalName().equals(name)
                    && new HashSet<>(p.candidates()).equals(actual)).toList();
            if (matches.size() == 1) return matches.get(0);
            if (matches.size() > 1 || finish) throw link("Exact approved duplicate native symbol choice is unavailable or ambiguous: " + name);
            return null;
        }

        private DependencyLock dependency(Linkage linkage) {
            DependencyLock lock = request.dependencies().get(linkage.dependencyId());
            if (lock == null || !lock.abiSha256().equals(linkage.abiSha256())) throw abi("Native dependency lock identity/ABI differs: " + linkage.dependencyId());
            return lock;
        }
        private boolean compatible(Candidate candidate, String dependencyId) {
            SelectedObject actual = selected.get(candidate.owner().unit().id());
            return compatible(candidate, dependencyId, actual == null ? null : actual.archiveId(), actual == null ? null : actual.archiveSha256());
        }
        private boolean compatible(Candidate candidate, String dependencyId, String archiveId, String archiveSha) {
            if (dependencyId == null) return true;
            DependencyLock lock = request.dependencies().get(dependencyId);
            if (lock == null) return false;
            if (lock.kind().equals("AIC_MODULE") && lock.verifiedObjectProviders().contains(candidate.owner().unit().id())) return true;
            if (Objects.equals(archiveId, dependencyId) && Objects.equals(archiveSha, lock.sha256())) return true;
            if (candidate.owner().unit().id().equals(dependencyId) && candidate.owner().sha().equals(lock.sha256())) return true;
            return candidate.linkage() != null && dependencyId.equals(candidate.linkage().dependencyId()) && candidate.owner().sha().equals(lock.sha256());
        }

        private boolean windows() { return request.target() == Target.T_WX || request.target() == Target.T_WA; }
        private boolean mach() { return request.target() == Target.T_MX || request.target() == Target.T_MA; }

        private void validateGroupMembership(Validated object) {
            Map<String, Group> flags = new HashMap<>();
            for (Section section : object.sections().values()) {
                check.check(); Group group = section.group(); if (group == null) continue;
                if (windows()) {
                    require(Set.of("NODUPLICATES", "ANY", "SAME_SIZE", "EXACT_MATCH", "LARGEST", "ASSOCIATIVE").contains(group.selection()), "Unadmitted COFF COMDAT selection");
                    require(group.selection().equals("ASSOCIATIVE") == (group.parentSectionId() != null), "COFF associative selection/root mismatch");
                    Section root = root(object, section);
                    require(root.group() != null && !root.group().selection().equals("ASSOCIATIVE"), "COFF associative group has no actual root");
                } else if (mach()) {
                    require(Set.of("EXACT_MATCH", "EQUIVALENT", "COALESCED").contains(group.selection()) && group.parentSectionId() == null,
                            "Mach native association lacks exact admitted atom representation");
                    require(flags.putIfAbsent(group.id(), group) == null, "Mach atom group cannot claim opaque cross-section co-selection");
                } else {
                    require(Set.of("COMDAT", "GROUP").contains(group.selection()) && group.parentSectionId() == null, "Unadmitted ELF section group association");
                    Group prior = flags.putIfAbsent(group.id(), group);
                    require(prior == null || prior.selection().equals(group.selection()) && Objects.equals(prior.keySymbolId(), group.keySymbolId()),
                            "ELF section group members disagree on actual signature/selection");
                }
                Symbol key = object.symbols().get(group.keySymbolId());
                require(key != null && key.definition().equals("SECTION"), "Native group lacks exact defined signature symbol");
            }
        }

        private Section root(Validated object, Section section) {
            Set<String> seen = new HashSet<>(); Section current = section;
            while (current.group() != null && current.group().parentSectionId() != null) {
                require(seen.add(current.id()), "Native section association cycle");
                current = object.sections().get(current.group().parentSectionId());
                require(current != null && current.group() != null, "Native associated parent is absent");
            }
            return current;
        }

        private List<GroupCandidate> groupCandidates(Validated object) {
            Map<String, List<Section>> grouped = new LinkedHashMap<>(); Map<String, Section> roots = new LinkedHashMap<>();
            for (Section section : object.sections().values()) {
                if (section.group() == null || !windows() && section.group().selection().equals("GROUP")) continue;
                Section root = windows() ? root(object, section) : section;
                String key = windows() ? root.id() : root.group().id();
                grouped.computeIfAbsent(key, ignored -> new ArrayList<>()).add(section); roots.putIfAbsent(key, root);
            }
            List<GroupCandidate> candidates = new ArrayList<>();
            for (Map.Entry<String, List<Section>> group : grouped.entrySet()) {
                check.check(); Section root = roots.get(group.getKey());
                Symbol signature = object.symbols().get(root.group().keySymbolId());
                require(signature != null && signature.definition().equals("SECTION"), "Actual native duplicate group lacks its signature");
                ExternalKey key = object.externalKeys().get(signature.id());
                if (key == null) {
                    // A local signature does not collide with another object's public namespace.
                    continue;
                }
                List<Section> members = new ArrayList<>(group.getValue());
                if (mach() && root.name().matches("__aict[0-9a-f]{10}")) members.add(machTlvTemplate(object, root, signature));
                Set<String> memberIds = new HashSet<>(); for (Section member : members) memberIds.add(member.id());
                Set<ExternalKey> publicNames = new LinkedHashSet<>();
                for (Symbol symbol : object.symbols().values()) {
                    if (symbol.sectionId() != null && memberIds.contains(symbol.sectionId()) && object.externalKeys().containsKey(symbol.id()))
                        publicNames.add(object.externalKeys().get(symbol.id()));
                }
                String equivalence = null;
                for (Section member : members) {
                    Object asserted = member.attributes().get("group_equivalence_sha256");
                    if (asserted == null) continue;
                    String proof = Json.text(asserted); digest(proof);
                    require(equivalence == null || equivalence.equals(proof), "Actual native group equivalence proofs differ among members"); equivalence = proof;
                }
                candidates.add(new GroupCandidate(object, group.getKey(), root.group().selection(), new Candidate(object, signature, key),
                        List.copyOf(members), root, Set.copyOf(publicNames), equivalence));
            }
            return candidates;
        }

        /** A Darwin TLV descriptor owns its private initializer through its actual native pointer. */
        private Section machTlvTemplate(Validated object, Section root, Symbol key) {
            require(root.segment().equals("__DATA") && root.kind().equals("TLS_DATA") && root.logicalSize() == 24
                    && key.kind().equals("TLS") && key.binding().equals("WEAK") && key.offset() == 0 && key.size() == 24,
                    "Mach-O weak TLV root does not match the native descriptor");
            List<Relocation> fields = object.unit().plan().relocations().stream().filter(r -> r.sectionId().equals(root.id())).toList();
            require(fields.size() == 2, "Mach-O weak TLV descriptor lacks exact bootstrap/template fields");
            Relocation bootstrap = fields.stream().filter(r -> r.offset() == 0).findFirst().orElseThrow(() -> link("Missing Mach-O TLV bootstrap"));
            Relocation initializer = fields.stream().filter(r -> r.offset() == 16).findFirst().orElseThrow(() -> link("Missing Mach-O TLV initializer"));
            for (Relocation field : fields) require(field.width() == 64 && field.addend().signum() == 0
                    && field.pcAnchor().equals("ABSOLUTE"), "Mach-O weak TLV pointer field differs from native ABI");
            Symbol thunk = object.symbols().get(bootstrap.targetId()), data = object.symbols().get(initializer.targetId());
            require(thunk != null && thunk.name().equals("__tlv_bootstrap") && thunk.definition().equals("UNDEFINED")
                    && data != null && data.definition().equals("SECTION") && data.binding().equals("LOCAL")
                    && data.kind().equals("TLS") && data.offset() == 0 && "TLS_TEMPLATE".equals(data.attributes().get("native_metadata_role")),
                    "Mach-O weak TLV does not bind its exact private initializer");
            Section template = object.sections().get(data.sectionId());
            require(template != null && template.group() == null && template.segment().equals("__DATA")
                    && template.name().matches("__aicv[0-9a-f]{10}") && template.kind().equals("TLS_DATA")
                    && data.size() <= template.logicalSize(), "Mach-O weak TLV initializer is not a private native template");
            for (Symbol symbol : object.symbols().values()) if (template.id().equals(symbol.sectionId()))
                require(symbol.binding().equals("LOCAL"), "Mach-O weak TLV initializer has an independently visible symbol");
            for (Relocation field : object.unit().plan().relocations()) {
                Symbol target = object.symbols().get(field.targetId());
                boolean pointsToTemplate = template.id().equals(field.targetId()) || target != null && template.id().equals(target.sectionId());
                if (pointsToTemplate) require(field.sectionId().equals(root.id()) || field.sectionId().equals(template.id()),
                        "Mach-O weak TLV initializer is independently referenced");
            }
            return template;
        }

        private GroupAnalysis chooseGroups(boolean finish) {
            Map<ExternalKey, List<GroupCandidate>> alternatives = new LinkedHashMap<>();
            for (SelectedObject selection : selected.values()) for (GroupCandidate group : groupCandidates(all.get(selection.object().id())))
                alternatives.computeIfAbsent(group.key().key(), ignored -> new ArrayList<>()).add(group);
            Set<SectionId> discarded = new LinkedHashSet<>(), rebuild = new LinkedHashSet<>();
            List<GroupDecision> decisions = new ArrayList<>(); List<Obligation> required = new ArrayList<>();
            for (Map.Entry<ExternalKey, List<GroupCandidate>> entry : alternatives.entrySet()) {
                check.check(); List<GroupCandidate> candidates = entry.getValue();
                if (candidates.size() == 1) continue;
                GroupCandidate first = candidates.get(0);
                for (GroupCandidate group : candidates) {
                    require(group.selection().equals(first.selection()) && group.publicNames().equals(first.publicNames()),
                            "Native group alternatives have incompatible selection or incomplete public member sets: " + entry.getKey().nativeName());
                }
                if (first.selection().equals("NODUPLICATES")) throw link("Duplicate NODUPLICATES COMDAT: " + entry.getKey().nativeName());
                if (first.selection().equals("SAME_SIZE")) require(candidates.stream().allMatch(g -> g.root().logicalSize() == first.root().logicalSize()),
                        "SAME_SIZE COMDAT root extents differ");
                if (first.selection().equals("EXACT_MATCH")) {
                    String fingerprint = groupFingerprint(first);
                    for (GroupCandidate group : candidates) require(groupFingerprint(group).equals(fingerprint), "EXACT_MATCH native group normalized bytes or binding dependencies differ");
                }
                boolean coalescedEquivalent = false;
                if (first.selection().equals("COALESCED")) {
                    require(mach(), "Native coalesced atom is only admitted for Mach-O");
                    for (GroupCandidate group : candidates)
                        require(coalescedTargetsAreBound(group), "Mach-O coalesced atom has an unproven local dependency outside its atom");
                    String fingerprint = groupFingerprint(first);
                    for (GroupCandidate group : candidates)
                        require(groupFingerprint(group).equals(fingerprint), "Mach-O coalesced atom bytes, layout, or relocation bindings differ");
                    coalescedEquivalent = true;
                }
                boolean equivalent = coalescedEquivalent || first.equivalence() != null && candidates.stream().allMatch(c -> Objects.equals(c.equivalence(), first.equivalence()));
                List<Candidate> signatureCandidates = candidates.stream().map(GroupCandidate::key).toList();
                ApprovedSelection choice = findApproval(entry.getKey().nativeName(), signatureCandidates);
                if (finish && choice == null && !equivalent) throw link("Complete native duplicate group has no exact equivalence or approved choice: " + entry.getKey().nativeName());
                GroupCandidate winner = first;
                if (first.selection().equals("LARGEST")) winner = candidates.stream().max(Comparator.comparingLong(g -> g.root().logicalSize())).orElseThrow();
                if (choice != null) {
                    SymbolId chosen = choice.winner(); GroupCandidate approved = candidates.stream().filter(g -> g.key().id().equals(chosen)).findFirst().orElseThrow();
                    require(!first.selection().equals("LARGEST") || approved.root().logicalSize() == winner.root().logicalSize(),
                            "Approved native group choice contradicts actual LARGEST root extent");
                    winner = approved;
                }
                for (ExternalKey publicName : first.publicNames()) {
                    List<Candidate> publicCandidates = new ArrayList<>();
                    for (GroupCandidate group : candidates) {
                        Set<String> sections = new HashSet<>(); for (Section section : group.sections()) sections.add(section.id());
                        group.object().symbols().values().stream().filter(s -> s.sectionId() != null && sections.contains(s.sectionId())
                                && publicName.equals(group.object().externalKeys().get(s.id()))).forEach(s -> publicCandidates.add(new Candidate(group.object(), s, publicName)));
                    }
                    require(publicCandidates.size() == candidates.size(), "Native group alternatives have ambiguous actual public member identity");
                    ApprovedSelection publicChoice = findApproval(publicName.nativeName(), publicCandidates);
                    if (publicChoice != null) require(publicChoice.winner().objectId().equals(winner.object().unit().id()), "Independent public selection contradicts group co-selection");
                    if (finish && publicCandidates.stream().anyMatch(c -> c.symbol().binding().equals("WEAK")) && publicChoice == null && !equivalent)
                        throw link("Public weak group alternative lacks exact compatible selection: " + publicName.nativeName());
                }
                List<SectionId> losing = new ArrayList<>();
                for (GroupCandidate group : candidates) if (group != winner) losing.addAll(group.identities());
                for (SectionId section : losing) require(discarded.add(section), "Overlapping native group retirements");
                String proof = choice != null ? choice.proofSha256() : coalescedEquivalent ? groupFingerprint(first) : first.equivalence();
                decisions.add(new GroupDecision(entry.getKey().nativeName(), first.selection(), winner.identities(), losing, proof, mach()));
                if (finish && mach()) required.add(new Obligation("NATIVE_GROUP_RESERIALIZATION_REQUIRED", winner.object().unit().id(), winner.id(),
                        "Darwin selected/retired contributions require new exact staged object and metadata rebinding before native link",
                        Json.obj("signature", entry.getKey().wire(), "selected", winner.identities().stream().map(SectionId::wire).toList(),
                                "discarded", losing.stream().map(SectionId::wire).toList(), "proof_sha256", proof)));
            }
            if (mach() && !discarded.isEmpty()) identifyMetadataRebuilds(discarded, rebuild, required, finish);
            return new GroupAnalysis(Collections.unmodifiableSet(discarded), decisions, Collections.unmodifiableSet(rebuild), required);
        }

        private void identifyMetadataRebuilds(Set<SectionId> discarded, Set<SectionId> rebuild, List<Obligation> required, boolean finish) {
            for (SelectedObject source : selected.values()) {
                Validated object = all.get(source.object().id()); Set<String> retiredFunctions = new HashSet<>();
                for (Symbol symbol : object.symbols().values()) if (symbol.sectionId() != null
                        && discarded.contains(new SectionId(object.unit().id(), symbol.sectionId()))
                        && symbol.attributes().get("function_id") instanceof String function) retiredFunctions.add(function);
                for (Section section : object.sections().values()) {
                    SectionId id = new SectionId(object.unit().id(), section.id());
                    if (!Set.of("UNWIND", "EXCEPTION", "METADATA", "INIT_ARRAY", "FINI_ARRAY").contains(section.kind()) || discarded.contains(id)) continue;
                    List<Object> retiredRanges = new ArrayList<>(); Object ranges = section.attributes().get("ranges");
                    if (ranges != null) for (Object raw : Json.array(ranges)) {
                        Map<String, Object> range = Json.object(raw);
                        if (Json.array(range.get("source_ids")).stream().anyMatch(retiredFunctions::contains)) retiredRanges.add(raw);
                    }
                    boolean retiredRef = object.unit().plan().relocations().stream().anyMatch(r -> r.sectionId().equals(section.id()) && targetDiscarded(object, r.targetId(), discarded));
                    if ((!retiredRanges.isEmpty() || retiredRef) && rebuild.add(id) && finish) {
                        required.add(new Obligation("NATIVE_METADATA_RESERIALIZATION_REQUIRED", object.unit().id(), section.id(),
                                "Actual Darwin subordinate metadata refers to retired function/group; rebuild exact record/range and relocations before link",
                                Json.obj("section", id.wire(), "section_sha256", section.raw() == null ? null : Archive.sha256(section.raw()),
                                        "retired_ranges", retiredRanges, "retired_functions", retiredFunctions.stream().sorted().toList())));
                    }
                }
            }
        }

        private boolean targetDiscarded(Validated object, String targetId, Set<SectionId> discarded) {
            if (object.sections().containsKey(targetId)) return discarded.contains(new SectionId(object.unit().id(), targetId));
            Symbol symbol = object.symbols().get(targetId);
            return symbol != null && symbol.sectionId() != null && discarded.contains(new SectionId(object.unit().id(), symbol.sectionId()));
        }

        private ApprovedSelection findApproval(String name, List<Candidate> candidates) {
            Set<SymbolId> ids = new HashSet<>(); candidates.forEach(c -> ids.add(c.id()));
            List<ApprovedSelection> actual = request.approvedSelections().stream().filter(s -> s.externalName().equals(name) && new HashSet<>(s.candidates()).equals(ids)).toList();
            require(actual.size() <= 1, "Ambiguous approved native duplicate group choice: " + name);
            return actual.isEmpty() ? null : actual.get(0);
        }

        private String groupFingerprint(GroupCandidate group) {
            List<Map<String, Object>> rows = new ArrayList<>(); Validated object = group.object();
            List<Section> sections = new ArrayList<>(group.sections()); sections.sort(Comparator.comparing(Section::name).thenComparing(Section::kind).thenComparing(Section::id));
            for (Section section : sections) {
                List<Map<String, Object>> symbols = new ArrayList<>(), relocations = new ArrayList<>();
                for (Symbol symbol : object.symbols().values()) if (section.id().equals(symbol.sectionId())) {
                    ExternalKey key = object.externalKeys().get(symbol.id());
                    symbols.add(Json.obj("native_name", group.selection().equals("COALESCED") && symbol.binding().equals("LOCAL") ? null : symbol.name(), "binding", symbol.binding(), "visibility", symbol.visibility(), "kind", symbol.kind(),
                            "offset", Long.toString(symbol.offset()), "size", Long.toString(symbol.size()), "alignment", Long.toString(symbol.alignment()),
                            "external_key", key == null ? null : key.wire()));
                }
                for (Relocation relocation : object.unit().plan().relocations()) if (section.id().equals(relocation.sectionId())) {
                    Symbol symbol = object.symbols().get(relocation.targetId()); Object endpoint;
                    if (symbol == null) { Section target = object.sections().get(relocation.targetId()); endpoint = Json.obj("section", target.name(), "kind", target.kind()); }
                    else if (object.externalKeys().containsKey(symbol.id())) endpoint = object.externalKeys().get(symbol.id()).wire();
                    else endpoint = Json.obj("local_name", group.selection().equals("COALESCED") && symbol.sectionId() != null
                                    && group.sections().stream().anyMatch(s -> s.id().equals(symbol.sectionId())) ? null : symbol.name(), "kind", symbol.kind(), "definition", symbol.definition(),
                            "section", symbol.sectionId() == null ? null : object.sections().get(symbol.sectionId()).name(), "offset", Long.toUnsignedString(symbol.offset()));
                    relocations.add(Json.obj("offset", Long.toString(relocation.offset()), "kind", relocation.kind(), "form", relocation.form(),
                            "addend", relocation.addend().toString(), "width", relocation.width(), "mask", relocation.mask().toString(16),
                            "anchor", relocation.pcAnchor(), "bias", anchorBias(relocation).toString(), "target", endpoint));
                }
                symbols.sort(Comparator.comparing(row -> new String(Json.canonicalBytes(row, request.maximumBytes()), java.nio.charset.StandardCharsets.UTF_8)));
                relocations.sort(Comparator.comparing(row -> new String(Json.canonicalBytes(row, request.maximumBytes()), java.nio.charset.StandardCharsets.UTF_8)));
                rows.add(Json.obj("name", section.name(), "segment", section.segment(), "kind", section.kind(), "permissions", section.permissions().stream().sorted().toList(),
                        "size", Long.toString(section.logicalSize()), "alignment", Long.toString(section.alignment()), "sha256", section.zeroFill() ? null : Archive.sha256(section.raw()),
                        "symbols", symbols, "relocations", relocations));
            }
            return Archive.sha256(Json.canonicalBytes(rows, request.maximumBytes()));
        }

        private boolean coalescedTargetsAreBound(GroupCandidate group) {
            Set<String> members = new HashSet<>(); for (Section section : group.sections()) members.add(section.id());
            Validated object = group.object();
            for (Relocation relocation : object.unit().plan().relocations()) {
                if (!members.contains(relocation.sectionId()) || members.contains(relocation.targetId())) continue;
                Symbol target = object.symbols().get(relocation.targetId());
                if (target == null || !object.externalKeys().containsKey(target.id()) && !members.contains(target.sectionId())) return false;
            }
            return true;
        }

        private Layout layout(Analysis analysis) {
            Map<RegionKey, List<SectionId>> contributions = new LinkedHashMap<>(); Map<SectionId, Section> actual = new LinkedHashMap<>();
            for (SelectedObject source : selected.values()) {
                check.check(); Validated object = all.get(source.object().id());
                for (Section section : object.sections().values()) {
                    SectionId id = new SectionId(object.unit().id(), section.id());
                    if (analysis.groups().discarded().contains(id) || analysis.groups().rebuildSections().contains(id)) continue;
                    RegionKey key = new RegionKey(section.segment(), section.name(), section.kind(), section.permissions(), section.zeroFill());
                    contributions.computeIfAbsent(key, ignored -> new ArrayList<>()).add(id); actual.put(id, section);
                }
            }
            List<Map.Entry<RegionKey, List<SectionId>>> regions = new ArrayList<>(contributions.entrySet());
            // Group equivalent permissions/kinds while retaining first actual input appearance inside each native section.
            regions.sort(Comparator.comparingInt((Map.Entry<RegionKey, List<SectionId>> r) -> regionOrder(r.getKey().kind()))
                    .thenComparing(r -> Objects.toString(r.getKey().segment(), "")).thenComparing(r -> r.getKey().name())
                    .thenComparing(r -> String.join(",", r.getKey().permissions().stream().sorted().toList())));
            Map<SectionId, SectionPlacement> placements = new LinkedHashMap<>(); List<Region> output = new ArrayList<>();
            Map<ExternalKey, SymbolBinding> commons = new LinkedHashMap<>(); long cursor = request.baseAddress();
            long limit = request.baseAddress() + request.maximumBytes(); int index = 1;
            for (Map.Entry<RegionKey, List<SectionId>> item : regions) {
                check.check(); RegionKey key = item.getKey();
                require(!(key.permissions().contains("WRITE") && key.permissions().contains("EXECUTE")), "Native internal layout would create writable executable region");
                long alignment = 1;
                for (SectionId source : item.getValue()) alignment = Math.max(alignment, actual.get(source).alignment());
                long start = align(cursor, alignment, limit); cursor = start;
                for (SectionId source : item.getValue()) {
                    Section section = actual.get(source); cursor = align(cursor, section.alignment(), limit);
                    placements.put(source, new SectionPlacement(source, key.kind(), key.name(), index, cursor, cursor - start,
                            section.logicalSize(), section.alignment(), section.zeroFill(), Set.of("TLS_BSS", "TLS_DATA").contains(key.kind())));
                    cursor = add(cursor, section.logicalSize(), limit);
                }
                output.add(new Region(index++, key.segment(), key.name(), key.kind(), key.permissions(), start, cursor - start, alignment));
            }
            List<CommonAllocation> allocations = new ArrayList<>();
            for (Map.Entry<ExternalKey, GlobalChoice> item : analysis.choices().entrySet()) if (item.getValue().winner().common()) {
                long size = 0, alignment = 1;
                for (Candidate candidate : item.getValue().commonCandidates()) {
                    require(candidate.symbol().kind().equals("OBJECT") || candidate.symbol().kind().equals("NOTYPE"), "Invalid native tentative common type");
                    size = Math.max(size, candidate.symbol().size()); alignment = Math.max(alignment, candidate.symbol().alignment());
                }
                allocations.add(new CommonAllocation(item.getKey(), item.getValue(), size, alignment));
            }
            allocations.sort(Comparator.comparing(a -> a.key().nativeName()));
            if (!allocations.isEmpty()) {
                long alignment = allocations.stream().mapToLong(CommonAllocation::alignment).max().orElse(1);
                long start = align(cursor, alignment, limit); cursor = start;
                for (CommonAllocation allocation : allocations) {
                    cursor = align(cursor, allocation.alignment(), limit); Candidate winner = allocation.choice().winner();
                    commons.put(allocation.key(), new SymbolBinding(winner.id(), allocation.key(), "COMMON_ALLOCATED", winner.id(), null,
                            BigInteger.valueOf(cursor), index, BigInteger.valueOf(start), allocation.size(), allocation.alignment(), null));
                    cursor = add(cursor, allocation.size(), limit);
                }
                output.add(new Region(index, null, "COMMON", "BSS", Set.of("READ", "WRITE"), start, cursor - start, alignment));
            }
            return new Layout(Collections.unmodifiableMap(placements), List.copyOf(output), Collections.unmodifiableMap(commons), cursor - request.baseAddress());
        }

        private Map<SymbolId, SymbolBinding> bindSymbols(Analysis analysis, Layout layout) {
            Map<SymbolId, SymbolBinding> bindings = new LinkedHashMap<>();
            for (SelectedObject source : selected.values()) {
                Validated object = all.get(source.object().id());
                for (Symbol symbol : object.symbols().values()) {
                    check.check(); bind(object, symbol, analysis, layout, bindings, new HashSet<>());
                }
            }
            return bindings;
        }

        private SymbolBinding bind(Validated object, Symbol symbol, Analysis analysis, Layout layout,
                                   Map<SymbolId, SymbolBinding> bindings, Set<SymbolId> visiting) {
            SymbolId id = new SymbolId(object.unit().id(), symbol.id()); SymbolBinding previous = bindings.get(id);
            if (previous != null) return previous;
            require(visiting.add(id), "Actual native weak fallback cycle: " + id);
            ExternalKey key = object.externalKeys().get(symbol.id());
            Candidate reference = new Candidate(object, symbol, key);
            SymbolBinding result;
            if (symbol.binding().equals("LOCAL")) {
                result = definition(reference, analysis, layout);
            } else {
                GlobalChoice choice = analysis.choices().get(key);
                Linkage linkage = reference.linkage();
                if (choice != null && (defines(symbol) || compatible(choice.winner(), linkage.dependencyId()))) {
                    SymbolBinding destination = choice.winner().common() ? layout.commonSymbols().get(key) : definition(choice.winner(), analysis, layout);
                    require(destination != null, "Native selected definition has no actual layout binding");
                    String state = reference.section() != null && analysis.groups().discarded().contains(reference.section())
                            ? "RETIRED_PUBLIC_REBOUND" : destination.state();
                    result = asReference(id, key, state, destination);
                } else if (defines(symbol)) {
                    result = definition(reference, analysis, layout);
                } else if (symbol.weakFallbackSymbolId() != null) {
                    Symbol fallback = object.symbols().get(symbol.weakFallbackSymbolId());
                    require(fallback != null && !fallback.id().equals(symbol.id()), "Actual native weak fallback symbol is absent");
                    SymbolBinding target = bind(object, fallback, analysis, layout, bindings, visiting);
                    // Weak external aliases and their search mode remain native linker obligations, even when the fallback has an internal address.
                    result = new SymbolBinding(id, key, "NATIVE_WEAK_FALLBACK", target.definition(), target.section(), null,
                            target.regionIndex(), target.sectionBase(), target.size(), target.alignment(), target.dependencyId());
                    obligations.add(new Obligation("NATIVE_WEAK_FALLBACK", object.unit().id(), symbol.id(),
                            "Actual COFF weak external search/fallback contract requires native selection",
                            Json.obj("reference", id.wire(), "fallback", new SymbolId(object.unit().id(), fallback.id()).wire(), "search", symbol.weakSearch(), "binding", target.wire())));
                } else if (linkage.dependencyId() != null) {
                    DependencyLock lock = dependency(linkage);
                    result = new SymbolBinding(id, key, "NATIVE_DEPENDENCY_REQUIRED", null, null, null, null, null, 0, symbol.alignment(), lock.id());
                    obligations.add(new Obligation("NATIVE_DEPENDENCY_REQUIRED", object.unit().id(), symbol.id(),
                            "Exact authorized native provider still requires adapter resolution and observed import binding",
                            Json.obj("reference", id.wire(), "key", key.wire(), "dependency_id", lock.id(), "dependency_version", lock.version(),
                                    "dependency_sha256", lock.sha256(), "dependency_abi_sha256", lock.abiSha256(), "dependency_kind", lock.kind(), "verified_object_providers", lock.verifiedObjectProviders(),
                                    "required", linkage.required(), "weak_guarded", linkage.weakGuarded())));
                } else if (symbol.binding().equals("WEAK") && !linkage.required() && linkage.weakGuarded()) {
                    result = new SymbolBinding(id, key, "WEAK_GUARDED_ABSENT", null, null, null, null, null, 0, symbol.alignment(), null);
                    obligations.add(new Obligation("WEAK_GUARDED_ABSENT", object.unit().id(), symbol.id(),
                            "Optional native weak declaration has actual guard and no selected definition; native adapter must preserve absence semantics", Json.obj("key", key.wire())));
                } else {
                    Set<ExternalKey> known = keysByName.getOrDefault(key.nativeName(), Set.of());
                    if (known.stream().anyMatch(other -> !other.equals(key))) throw abi("Unresolved native declaration has incompatible known candidate: " + key.nativeName());
                    throw link("Unresolved strong native declaration without exact locked provider: " + key.nativeName());
                }
            }
            visiting.remove(id); bindings.put(id, result); return result;
        }

        private SymbolBinding definition(Candidate candidate, Analysis analysis, Layout layout) {
            Symbol symbol = candidate.symbol(); SymbolId id = candidate.id(); ExternalKey key = candidate.key();
            if (symbol.definition().equals("ABSOLUTE")) return new SymbolBinding(id, key, "ABSOLUTE", id, null, symbol.absoluteValue(), null, null,
                    symbol.size(), symbol.alignment(), null);
            if (symbol.definition().equals("COMMON")) {
                SymbolBinding binding = layout.commonSymbols().get(key); require(binding != null, "Actual common definition lacks allocation"); return binding;
            }
            require(symbol.definition().equals("SECTION"), "Native definition has no actual section/absolute/common state");
            SectionId section = candidate.section(); SectionPlacement placement = layout.placements().get(section);
            if (analysis.groups().discarded().contains(section)) return new SymbolBinding(id, key, "DISCARDED", null, section, null, null, null, symbol.size(), symbol.alignment(), null);
            if (analysis.groups().rebuildSections().contains(section)) return new SymbolBinding(id, key, "NATIVE_METADATA_REBUILD_REQUIRED", id, section, null, null, null, symbol.size(), symbol.alignment(), null);
            require(placement != null && symbol.offset() <= placement.logicalSize() && symbol.size() <= placement.logicalSize() - symbol.offset(),
                    "Native selected symbol is outside exact placed source section");
            BigInteger sectionBase = BigInteger.valueOf(placement.address() - placement.regionOffset());
            BigInteger address = placement.tlsTemplate() || symbol.kind().equals("TLS") ? null : BigInteger.valueOf(placement.address()).add(BigInteger.valueOf(symbol.offset()));
            return new SymbolBinding(id, key, address == null ? "TLS_TEMPLATE_COORDINATE" : "RESOLVED_INTERNAL", id, section,
                    address, placement.regionIndex(), sectionBase, symbol.size(), symbol.alignment(), null);
        }

        private SymbolBinding asReference(SymbolId reference, ExternalKey key, String state, SymbolBinding destination) {
            return new SymbolBinding(reference, key, state, destination.definition(), destination.section(), destination.address(), destination.regionIndex(),
                    destination.sectionBase(), destination.size(), destination.alignment(), destination.dependencyId());
        }

        private void verifyRoots(Analysis analysis) {
            for (String name : request.requiredExternalNames()) {
                ExternalKey key = keysByName.get(name).iterator().next(); GlobalChoice winner = analysis.choices().get(key);
                require(winner != null && defines(winner.winner().symbol()), "Required entry/export native definition remains unresolved: " + name);
            }
        }

        private Resolved resolveTarget(Validated object, Relocation relocation, Analysis analysis, Layout layout, Map<SymbolId, SymbolBinding> bindings) {
            SymbolId reference = new SymbolId(object.unit().id(), relocation.targetId());
            SymbolBinding binding = bindings.get(reference);
            if (binding == null) {
                SectionId id = new SectionId(object.unit().id(), relocation.targetId()); Section section = object.sections().get(id.sectionId());
                require(section != null, "Native relocation target does not identify actual source symbol or section");
                SectionPlacement placed = layout.placements().get(id);
                if (analysis.groups().discarded().contains(id)) throw link("Retained native section reference points to discarded private section: " + id);
                if (placed == null) return new Resolved(new SymbolBinding(reference, null, "NATIVE_METADATA_REBUILD_REQUIRED", null, id,
                        null, null, null, section.logicalSize(), section.alignment(), null), true);
                BigInteger address = placed.tlsTemplate() ? null : BigInteger.valueOf(placed.address());
                binding = new SymbolBinding(reference, null, placed.tlsTemplate() ? "TLS_TEMPLATE_COORDINATE" : "SECTION_BASE", null, id,
                        address, placed.regionIndex(), BigInteger.valueOf(placed.address() - placed.regionOffset()), section.logicalSize(), section.alignment(), null);
            }
            if (binding.state().equals("DISCARDED")) throw link("Retained native relocation references discarded private definition: " + reference);
            return new Resolved(binding, binding.address() == null);
        }

        private void relocate(Analysis analysis, Layout layout, Map<SymbolId, SymbolBinding> bindings,
                              List<RelocationResult> results, List<PatchedSection> patched) {
            for (SelectedObject source : selected.values()) {
                check.check(); Validated object = all.get(source.object().id());
                Map<String, byte[]> bytes = new LinkedHashMap<>(); Map<String, byte[]> original = new LinkedHashMap<>();
                Map<String, List<Relocation>> pairs = new LinkedHashMap<>();
                for (Section section : object.sections().values()) {
                    SectionId id = new SectionId(object.unit().id(), section.id());
                    if (layout.placements().containsKey(id) && !section.zeroFill()) { byte[] raw = section.raw(); original.put(section.id(), raw); bytes.put(section.id(), raw.clone()); }
                }
                for (Relocation relocation : object.unit().plan().relocations()) if (relocation.pairGroup() != null)
                    pairs.computeIfAbsent(relocation.pairGroup(), ignored -> new ArrayList<>()).add(relocation);
                Map<String, RelocationResult> actual = new LinkedHashMap<>(); Map<String, Map<Long, Integer>> occupied = new HashMap<>();
                Set<String> processed = new HashSet<>();
                for (Relocation relocation : object.unit().plan().relocations()) {
                    check.check(); if (actual.containsKey(relocation.id())) continue;
                    List<Relocation> group = relocation.pairGroup() == null ? List.of(relocation) : pairs.get(relocation.pairGroup());
                    if (relocation.pairGroup() != null) require(processed.add(relocation.pairGroup()), "Native relocation pair evaluated more than once");
                    if (group.size() > 1) group.sort(Comparator.comparingInt(Relocation::pairOrder));
                    List<Relocation> live = new ArrayList<>();
                    for (Relocation r : group) {
                        SectionId sourceId = new SectionId(object.unit().id(), r.sectionId());
                        if (analysis.groups().discarded().contains(sourceId)) actual.put(r.id(), result(object, r, "DISCARDED_SOURCE", null, null));
                        else live.add(r);
                    }
                    if (live.isEmpty()) continue;
                    require(live.size() == group.size(), "Native retained relocation pair is split across discarded and live sources");
                    Map<String, Resolved> targets = new LinkedHashMap<>(); String adapterReason = null;
                    for (Relocation r : live) {
                        SectionId sourceId = new SectionId(object.unit().id(), r.sectionId());
                        if (analysis.groups().rebuildSections().contains(sourceId)) { adapterReason = "NATIVE_METADATA_REBUILD_REQUIRED"; continue; }
                        require(layout.placements().containsKey(sourceId) && bytes.containsKey(r.sectionId()), "Native retained relocation cannot read materialized placed source");
                        Resolved target = resolveTarget(object, r, analysis, layout, bindings); targets.put(r.id(), target);
                        String mandatory = adapterKind(r, target);
                        if (mandatory != null) adapterReason = mandatory;
                    }
                    if (adapterReason != null) {
                        obligations.add(new Obligation(adapterReason, object.unit().id(), relocation.pairGroup() == null ? relocation.id() : relocation.pairGroup(),
                                "Actual relocation/group needs native adapter placement or binding; no partial static patch applied",
                                Json.obj("intents", live.stream().map(Relocation::intent).toList(), "targets", targets.values().stream().map(t -> t.binding().wire()).toList())));
                        for (Relocation r : live) actual.put(r.id(), result(object, r, "NATIVE_ADAPTER_REQUIRED", targets.get(r.id()), null));
                        continue;
                    }
                    Map<String, Computation> computed = new LinkedHashMap<>(); boolean difference = live.stream().anyMatch(r -> r.kind().endsWith("SUBTRACTOR"));
                    if (difference) {
                        requireReloc(live.size() == 2, "Mach subtractor requires exactly one unsigned pair");
                        Relocation minus = live.get(0), plus = live.get(1);
                        requireReloc(minus.kind().endsWith("SUBTRACTOR") && plus.kind().equals(minus.kind().replace("SUBTRACTOR", "UNSIGNED"))
                                        && minus.sectionId().equals(plus.sectionId()) && minus.offset() == plus.offset()
                                        && minus.width() == plus.width() && minus.mask().equals(plus.mask()), "Mach internal difference pair geometry differs");
                        BigInteger value = targets.get(plus.id()).binding().address().add(plus.addend()).subtract(targets.get(minus.id()).binding().address().add(minus.addend()));
                        requireReloc(fitsSigned(value, plus.width()), "Mach internal difference pair exceeds signed relocated width");
                        Computation actualValue = new Computation(value, value);
                        computed.put(minus.id(), actualValue); computed.put(plus.id(), actualValue);
                        apply(plus, actualValue, bytes.get(plus.sectionId()), occupied.computeIfAbsent(plus.sectionId(), ignored -> new HashMap<>()));
                    } else {
                        for (Relocation r : live) {
                            Computation value = compute(object, r, targets, live, layout);
                            computed.put(r.id(), value);
                        }
                        // All member computations succeeded before the first field is patched.
                        for (Relocation r : live) apply(r, computed.get(r.id()), bytes.get(r.sectionId()), occupied.computeIfAbsent(r.sectionId(), ignored -> new HashMap<>()));
                    }
                    for (Relocation r : live) actual.put(r.id(), result(object, r, "APPLIED_INTERNAL_LAYOUT", targets.get(r.id()), computed.get(r.id())));
                }
                for (Relocation r : object.unit().plan().relocations()) {
                    RelocationResult value = actual.get(r.id()); require(value != null, "Actual native relocation result population differs"); results.add(value);
                }
                for (Map.Entry<String, byte[]> item : bytes.entrySet()) {
                    SectionId id = new SectionId(object.unit().id(), item.getKey());
                    patched.add(new PatchedSection(id, item.getValue(), Archive.sha256(original.get(item.getKey())), Archive.sha256(item.getValue())));
                }
            }
        }

        private String adapterKind(Relocation relocation, Resolved target) {
            String kind = relocation.kind();
            if (kind.contains("TLS") || kind.contains("TLV") || kind.contains("DTP") || kind.contains("TPOFF")
                    || target.binding().state().equals("TLS_TEMPLATE_COORDINATE")) return "NATIVE_TLS_RELOCATION";
            if (kind.contains("GOT") || kind.contains("PLT")) return "NATIVE_GOT_PLT_RELOCATION";
            if (target.adapter()) return "NATIVE_SYMBOL_BINDING_REQUIRED";
            return null;
        }

        private RelocationResult result(Validated object, Relocation relocation, String state, Resolved resolved, Computation computed) {
            return new RelocationResult(object.unit().id(), relocation.id(), relocation.kind(), new SectionId(object.unit().id(), relocation.sectionId()),
                    relocation.offset(), state, resolved == null ? null : resolved.binding().definition() == null ? resolved.binding().reference() : resolved.binding().definition(), computed == null ? null : computed.logical(),
                    computed == null ? null : computed.encoded(), relocation.pairGroup());
        }

        private Computation compute(Validated object, Relocation r, Map<String, Resolved> targets, List<Relocation> group, Layout layout) {
            SymbolBinding target = targets.get(r.id()).binding(); BigInteger s = target.address(), a = r.addend();
            SectionPlacement placement = layout.placements().get(new SectionId(object.unit().id(), r.sectionId()));
            BigInteger p = BigInteger.valueOf(placement.address()).add(BigInteger.valueOf(r.offset()));
            String kind = r.kind(), geometry = Json.text(Json.object(r.row().get("geometry")).get("field_kind"));
            BigInteger x = s.add(a), encoded;
            if (kind.equals("IMAGE_REL_AMD64_SECTION") || kind.equals("IMAGE_REL_ARM64_SECTION")) {
                requireReloc(target.regionIndex() != null && a.signum() == 0, "COFF section-index relocation lacks exact target region or has addend");
                x = BigInteger.valueOf(target.regionIndex()); encoded = x;
            } else if (kind.equals("IMAGE_REL_AMD64_SECREL") || kind.equals("IMAGE_REL_ARM64_SECREL")) {
                requireReloc(target.sectionBase() != null, "COFF section-relative relocation lacks actual target region base");
                x = x.subtract(target.sectionBase()); encoded = x;
            } else if (kind.endsWith("ADDR32NB")) {
                x = x.subtract(BigInteger.valueOf(request.baseAddress())); encoded = x;
            } else if (geometry.equals("A64_WORD")) {
                if (kind.equals("R_AARCH64_ADR_PREL_PG_HI21") || kind.equals("IMAGE_REL_ARM64_PAGEBASE_REL21") || kind.equals("ARM64_RELOC_PAGE21")) {
                    x = page(x).subtract(page(p)); encoded = quotient(x, 4096);
                } else if (kind.contains("LO12") || kind.contains("PAGEOFF") || kind.contains("PAGEOFFSET")) {
                    x = x.and(BigInteger.valueOf(4095)); encoded = quotient(x, a64Scale(r.form()));
                } else {
                    x = x.subtract(p); boolean scaled = kind.contains("BRANCH") || kind.contains("BR19") || kind.contains("BR14")
                            || kind.contains("JUMP26") || kind.contains("CALL26") || kind.contains("LD_PREL_LO19");
                    encoded = scaled ? quotient(x, 4) : x;
                }
            } else if (geometry.equals("RV_CALL_PAIR")) {
                x = x.subtract(p); requireReloc(x.mod(BigInteger.valueOf(4)).signum() == 0, "RV internal call target is not selected 4-byte aligned");
                BigInteger hi = high(x), lo = x.subtract(hi.shiftLeft(12));
                requireReloc(fitsSigned(hi, 20) && fitsSigned(lo, 12), "RV internal CALL high/low fields cannot represent target delta");
                encoded = hi.and(mask(20)).shiftLeft(12).or(lo.and(mask(12)));
            } else if (geometry.equals("RV_B_WORD") || geometry.equals("RV_J_WORD")) {
                x = x.subtract(p); requireReloc(x.mod(BigInteger.valueOf(4)).signum() == 0, "RV internal branch target is not selected 4-byte aligned"); encoded = x;
            } else if (geometry.equals("RV_U_WORD")) {
                if (kind.equals("R_RISCV_PCREL_HI20")) x = x.subtract(p);
                x = high(x); encoded = x;
            } else if (geometry.equals("RV_I_WORD") || geometry.equals("RV_S_WORD")) {
                if (kind.contains("PCREL_LO12")) {
                    Relocation hi = null;
                    for (Relocation candidate : group) if (candidate.kind().equals("R_RISCV_PCREL_HI20")) {
                        requireReloc(hi == null, "RV low relocation has ambiguous selected high anchor"); hi = candidate;
                    }
                    requireReloc(hi != null && a.signum() == 0, "RV low relocation lacks exact selected high anchor");
                    SectionPlacement highSection = layout.placements().get(new SectionId(object.unit().id(), hi.sectionId()));
                    BigInteger highP = BigInteger.valueOf(highSection.address()).add(BigInteger.valueOf(hi.offset()));
                    requireReloc(s.equals(highP), "RV low relocation target is not its actual high source anchor");
                    x = targets.get(hi.id()).binding().address().add(hi.addend()).subtract(highP);
                }
                BigInteger hi = high(x); requireReloc(fitsSigned(hi, 20), "RV internal low relocation has unrepresentable exact high field");
                x = x.subtract(hi.shiftLeft(12)); encoded = x;
            } else if (geometry.equals("WHOLE_LE_FIELD") || geometry.equals("MACH_DATA_FIELD_WIDTH_BY_R_LENGTH") || geometry.equals("MACH_A64_DATA_FIELD")) {
                if (kind.equals("IMAGE_REL_ARM64_REL32")) x = x.subtract(p.add(BigInteger.valueOf(4)));
                else if (Set.of("FIELD_SITE", "NEXT_INSTRUCTION", "INSTRUCTION_START").contains(r.pcAnchor())) x = x.subtract(p.add(anchorBias(r)));
                else requireReloc(r.pcAnchor().equals("ABSOLUTE"), "Unadmitted whole-field internal PC anchor: " + r.pcAnchor());
                encoded = x;
            } else throw reloc("Unadmitted internal static relocation geometry: " + geometry + "/" + kind);
            checkLogical(r, x);
            if (!Set.of("RV_B_WORD", "RV_J_WORD", "RV_CALL_PAIR").contains(geometry)) {
                boolean signed = "SIGNED".equals(r.intent().get("signedness")) && !kind.contains("LO12") && !kind.contains("PAGEOFFSET") && !kind.contains("PAGEOFF");
                requireReloc(signed ? fitsSigned(encoded, r.width()) : fitsUnsigned(encoded, r.width()), "Internal native relocation value exceeds exact encoded field: " + r.id());
            }
            return new Computation(x, encoded);
        }

        private void apply(Relocation relocation, Computation computed, byte[] bytes, Map<Long, Integer> occupied) {
            int span = relocation.patchSpan(); long offset = relocation.offset();
            requireReloc(offset >= 0 && offset <= bytes.length - span && relocation.width() > 0, "Actual internal patch exceeds retained materialized bytes");
            BigInteger destination = ZERO, bits = ZERO;
            for (Object raw : Json.array(relocation.intent().get("bitfield"))) {
                Map<String, Object> record = Json.object(raw);
                int bit = Math.addExact(Math.multiplyExact(Math.toIntExact(number(record.get("byte_offset"))), 8), Math.toIntExact(number(record.get("bit_offset"))));
                int width = Math.toIntExact(number(record.get("width"))), value = Math.toIntExact(number(record.get("value_lsb")));
                requireReloc(bit >= 0 && width > 0 && bit <= span * 8 - width && value >= 0 && value <= 128 - width,
                        "Internal patch bitfield exceeds exact adopted source/value span");
                BigInteger part = mask(width).shiftLeft(bit);
                requireReloc(destination.and(part).signum() == 0, "Overlapping internal relocation bit slices");
                destination = destination.or(part); bits = bits.or(computed.encoded().shiftRight(value).and(mask(width)).shiftLeft(bit));
            }
            requireReloc(destination.equals(relocation.mask()) && destination.bitCount() == relocation.width(), "Internal relocation patch mask differs from exact original intent");
            for (int i = 0; i < span; i++) {
                int byteMask = destination.shiftRight(i * 8).intValue() & 255;
                int at = (int) offset + i, previous = bytes[at] & 255;
                requireReloc((previous & byteMask) == 0 && (occupied.getOrDefault(offset + i, 0) & byteMask) == 0,
                        "Internal native patch field is nonzero before relocation or overlaps another patch");
                occupied.merge(offset + i, byteMask, (a, b) -> a | b);
                bytes[at] = (byte) ((previous & ~byteMask) | (bits.shiftRight(i * 8).intValue() & byteMask));
            }
        }
    }

    static Result resolve(Request request, Checkpoint check) { return new Engine(Objects.requireNonNull(request), check).resolve(); }

    private static int regionOrder(String kind) {
        return switch (kind) {
            case "CODE" -> 0; case "RODATA" -> 1; case "DATA" -> 2; case "BSS" -> 3; case "TLS_DATA" -> 4; case "TLS_BSS" -> 5;
            case "INIT_ARRAY" -> 6; case "FINI_ARRAY" -> 7; case "UNWIND" -> 8; case "EXCEPTION" -> 9; default -> 10;
        };
    }
    private static boolean defines(Symbol symbol) { return !symbol.definition().equals("UNDEFINED"); }
    private static BigInteger anchorBias(Relocation relocation) { return new BigInteger(Json.text(Json.object(relocation.intent().get("pc_anchor")).get("bias"))); }
    private static BigInteger page(BigInteger x) { return x.shiftRight(12).shiftLeft(12); }
    private static BigInteger high(BigInteger x) { return x.add(BigInteger.valueOf(2048)).shiftRight(12); }
    private static int a64Scale(String form) {
        if (form.equals("add.imm")) return 1;
        requireReloc(form.endsWith(".unsignedoff"), "Internal AArch64 low12 relocation lacks exact selected access scale");
        return switch (form.split("\\.")[1]) {
            case "1" -> 1; case "2" -> 2; case "4", "s" -> 4; case "8", "d" -> 8; case "q" -> 16;
            default -> throw reloc("Unknown selected AArch64 access scale: " + form);
        };
    }
    private static void checkLogical(Relocation relocation, BigInteger value) {
        Map<String, Object> range = Json.object(relocation.intent().get("range"));
        BigInteger min = new BigInteger(Json.text(range.get("min"))), max = new BigInteger(Json.text(range.get("max")));
        requireReloc(value.compareTo(min) >= 0 && value.compareTo(max) <= 0, "Actual internal relocation exceeds declared exact logical range: " + relocation.id());
    }
    private static BigInteger quotient(BigInteger value, int divisor) {
        BigInteger[] qr = value.divideAndRemainder(BigInteger.valueOf(divisor));
        requireReloc(qr[1].signum() == 0, "Actual internal relocation cannot be scaled exactly"); return qr[0];
    }
    private static BigInteger mask(int width) { return ONE.shiftLeft(width).subtract(ONE); }
    private static boolean fitsUnsigned(BigInteger value, int bits) { return value.signum() >= 0 && value.bitLength() <= bits; }
    private static boolean fitsSigned(BigInteger value, int bits) { BigInteger half = ONE.shiftLeft(bits - 1); return value.compareTo(half.negate()) >= 0 && value.compareTo(half) < 0; }
    private static long add(long start, long extent, long limit) {
        if (start < 0 || extent < 0 || start > limit || extent > limit - start) throw limit("Internal native link range exceeds reserved extent"); return start + extent;
    }
    private static long align(long value, long alignment, long limit) {
        require(alignment > 0 && (alignment & (alignment - 1)) == 0, "Native layout alignment is not a nonzero power of two");
        return add(value, (-value) & (alignment - 1), limit);
    }
    private static long number(Object value) { return new BigInteger(Objects.requireNonNull(value).toString()).longValueExact(); }
    private static String decimal(Long value) { return value == null ? null : Long.toString(value); }
    private static List<String> texts(Object raw) { return Json.array(raw).stream().map(Json::text).toList(); }
    private static void identity(String value) { require(value != null && !value.isBlank() && !value.contains("\u0000"), "Native link identity is absent or invalid"); }
    private static void digest(String value) { require(value != null && value.matches("[0-9a-f]{64}"), "Native link proof/profile digest is not exact SHA-256"); }
    private static void require(boolean condition, String detail) { if (!condition) throw link(detail); }
    private static void requireReloc(boolean condition, String detail) { if (!condition) throw reloc(detail); }
    private static AicException link(String detail) { return new AicException("E_LINK", detail); }
    private static AicException abi(String detail) { return new AicException("E_ABI", detail); }
    private static AicException reloc(String detail) { return new AicException("E_RELOCATION", detail); }
    private static AicException limit(String detail) { return new AicException("E_LIMIT", detail); }
}
