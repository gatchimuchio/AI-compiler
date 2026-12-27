package aic;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/** Actual D04 byte provenance. Logical anchors describe identity, never edit authority. */
final class R8SourceMap {
    private static final String SCHEMA = "DP04_FinalSourceMap.schema.json";
    private R8SourceMap() {}

    /** D17 supplies these only from an actual retained edit lineage. */
    record GeneratedOccurrence(List<Object> canonicalPath, R8EvidenceStore.ContentRef lineage, String reason) {
        GeneratedOccurrence {
            canonicalPath = List.copyOf(canonicalPath);
            if (lineage == null || !lineage.present() || reason == null || reason.isEmpty())
                throw invalid("Generated source occurrence lacks retained lineage");
        }
    }

    static Map<String,Object> build(R8EvidenceStore.ContentRef rawRef, byte[] rawBytes,
            R8SymbolJson.Node rawRoot, R8EvidenceStore.ContentRef canonicalRef,
            Map<String,Object> formatProfile, Map<String,Object> semanticProfile,
            R8SymbolJson.Node semanticProjection, List<R8SymbolCodec.Occurrence> occurrences,
            Json.CanonicalDocument emitted, long maximumMapBytes, Runnable checkpoint) {
        return buildInternal(rawRef, rawBytes, rawRoot, canonicalRef, formatProfile, semanticProfile,
                semanticProjection, occurrences, List.of(), emitted, maximumMapBytes, checkpoint, false);
    }

    /** An edit can omit deleted original paths; every new canonical path still needs provenance. */
    static Map<String,Object> buildEdited(R8EvidenceStore.ContentRef rawRef, byte[] rawBytes,
            R8SymbolJson.Node rawRoot, R8EvidenceStore.ContentRef canonicalRef,
            Map<String,Object> formatProfile, Map<String,Object> semanticProfile,
            R8SymbolJson.Node semanticProjection, List<R8SymbolCodec.Occurrence> retained,
            List<GeneratedOccurrence> generated, Json.CanonicalDocument emitted, long maximumMapBytes,
            Runnable checkpoint) {
        return buildInternal(rawRef, rawBytes, rawRoot, canonicalRef, formatProfile, semanticProfile,
                semanticProjection, retained, generated, emitted, maximumMapBytes, checkpoint, true);
    }

    static R8EvidenceStore.ContentRef persist(R8EvidenceStore store, String artifactId, Map<String,Object> map) {
        return store.putJsonRoot(artifactId, SCHEMA, map);
    }

    private record WirePath(List<Object> steps) {
        WirePath {
            steps = List.copyOf(steps);
            for (Object step : steps) {
                if (step instanceof String name && name.matches("[A-Za-z_][A-Za-z0-9_.-]{0,127}")) continue;
                if (step instanceof Integer n && n >= 0) continue;
                throw invalid("Invalid descriptor wire path step");
            }
        }
        WirePath append(Object step) {
            List<Object> result = new ArrayList<>(steps);
            result.add(step);
            return new WirePath(result);
        }
        WirePath parent() {
            return steps.isEmpty() ? null : new WirePath(steps.subList(0, steps.size()-1));
        }
        List<Object> wire() {
            List<Object> result = new ArrayList<>(steps.size());
            for (Object step : steps) result.add(step instanceof String str
                    ? Json.obj("kind","FIELD","name",str)
                    : Json.obj("kind","INDEX","index",step.toString()));
            return List.copyOf(result);
        }
    }

    private record Syntax(WirePath path, R8SymbolJson.Node node, R8SymbolJson.Span key) {}
    private record Interval(WirePath path, R8SymbolJson.Span value, R8SymbolJson.Span key) {
        Map<String,Object> wire() {
            return Json.obj("path",path.wire(),"value_span",value.wire(),"key_span",
                    key == null ? na("No object member key for this token") : known(key.wire()));
        }
    }
    private record Mapping(Interval sorting, boolean generated, byte[] orderPath, Map<String,Object> wire) {
        Mapping(Interval sorting, boolean generated, Map<String,Object> wire) {
            this(sorting,generated,Json.canonicalBytes(sorting.path().wire(),16_777_216L),wire);
        }
    }

    private static Map<String,Object> buildInternal(
            R8EvidenceStore.ContentRef rawRef, byte[] rawBytes, R8SymbolJson.Node rawRoot,
            R8EvidenceStore.ContentRef canonicalRef, Map<String,Object> formatProfile,
            Map<String,Object> semanticProfile, R8SymbolJson.Node semanticProjection,
            List<R8SymbolCodec.Occurrence> occurrences, List<GeneratedOccurrence> generated,
            Json.CanonicalDocument emitted, long maximumMapBytes, Runnable checkpoint, boolean edit) {
        Objects.requireNonNull(checkpoint).run();
        byte[] canonicalBytes = emitted.bytes();
        checkRef(rawRef,rawBytes);
        checkRef(canonicalRef,canonicalBytes);
        if (canonicalBytes.length == 0 || canonicalBytes[canonicalBytes.length-1] != '\n')
            throw invalid("Canonical writer output lacks terminal LF");

        Map<WirePath,Syntax> raw = syntax(rawRoot,checkpoint);
        Map<WirePath,Syntax> canonical = syntax(semanticProjection,checkpoint);
        Map<WirePath,Interval> spans = new HashMap<>();
        for (Json.CanonicalToken token : emitted.tokens()) {
            checkpoint.run();
            WirePath path = new WirePath(token.path());
            Integer begin = token.keyStartByte();
            Integer end = token.keyEndByte();
            if ((begin == null) != (end == null)) throw invalid("Incomplete canonical key interval");
            R8SymbolJson.Span key = begin == null ? null : new R8SymbolJson.Span(begin,end);
            Interval interval = new Interval(path,new R8SymbolJson.Span(token.startByte(),token.endByte()),key);
            checkInterval(interval,canonicalBytes);
            if (spans.putIfAbsent(path,interval) != null) throw invalid("Duplicate canonical writer path");
        }
        if (!spans.keySet().equals(canonical.keySet())) throw invalid("Canonical writer and descriptor path populations differ");
        Interval root = spans.get(new WirePath(List.of()));
        if (root.value().startByte()!=0 || root.value().endByte()!=canonicalBytes.length-1)
            throw invalid("Canonical root interval differs from complete document");

        SemanticIndex semantics = new SemanticIndex(canonical,checkpoint);
        List<Mapping> mappings = new ArrayList<>();
        Set<WirePath> seenRaw = new HashSet<>(), seenCanonical = new HashSet<>();
        List<Object> rows = new ArrayList<>();
        Map<String,Object> output = Json.obj("schema","AIC.SourceMap/1",
                "format_profile",formatProfile,"semantic_profile",semanticProfile,
                "raw_ref",rawRef.wire(),"canonical_ref",canonicalRef.wire(),
                "writer_policy","ALL_C0_LOWER_HEX","mappings",rows);
        long measured = Json.canonicalBytes(output,maximumMapBytes).length;
        for (R8SymbolCodec.Occurrence occurrence : occurrences) {
            checkpoint.run();
            WirePath source = new WirePath(occurrence.rawPath());
            WirePath target = new WirePath(occurrence.canonicalPath());
            Syntax actual = raw.get(source);
            Interval targetSpan = spans.get(target);
            if (actual == null || targetSpan == null || !seenRaw.add(source) || !seenCanonical.add(target))
                throw invalid("Occurrence does not identify unique actual source and canonical values");
            if (!actual.node().span().equals(occurrence.rawValue()) || !Objects.equals(actual.key(),occurrence.rawKey()))
                throw invalid("Descriptor occurrence and actual raw token intervals differ");
            Interval sourceSpan = new Interval(source,actual.node().span(),actual.key());
            checkInterval(sourceSpan,rawBytes);
            Map<String,Object> wire = row(Json.obj("kind","SOURCE","value",sourceSpan.wire()),
                    targetSpan,semantics);
            measured = account(measured,wire,mappings.size(),maximumMapBytes);
            mappings.add(new Mapping(sourceSpan,false,wire));
        }
        for (GeneratedOccurrence occurrence : generated) {
            checkpoint.run();
            if (!edit) throw invalid("Generated occurrence in structural conversion");
            WirePath target = new WirePath(occurrence.canonicalPath());
            Interval targetSpan = spans.get(target);
            if (targetSpan == null || !seenCanonical.add(target)) throw invalid("Invalid generated canonical path");
            Map<String,Object> wire = row(Json.obj("kind","GENERATED","lineage_ref",occurrence.lineage().wire(),
                    "reason",occurrence.reason()),targetSpan,semantics);
            measured = account(measured,wire,mappings.size(),maximumMapBytes);
            mappings.add(new Mapping(targetSpan,true,wire));
        }
        if ((!edit && !seenRaw.equals(raw.keySet())) || !seenCanonical.equals(canonical.keySet()))
            throw invalid("Incomplete source/canonical occurrence population");
        mappings.sort(Comparator.comparing(Mapping::generated)
                .thenComparingInt(m -> m.sorting().value().startByte())
                .thenComparing(Comparator.comparingInt((Mapping m) -> m.sorting().value().endByte()).reversed())
                .thenComparing((a,b) -> Arrays.compareUnsigned(a.orderPath(),b.orderPath())));
        for (Mapping mapping : mappings) { checkpoint.run(); rows.add(mapping.wire()); }
        R8Schema.ofAsset(SCHEMA).validateRoot(output);
        checkpoint.run();
        return output;
    }

    private static long account(long before, Map<String,Object> row, int count, long cap) {
        long addition = Json.canonicalBytes(row,cap).length - 1L + (count == 0 ? 0 : 1);
        if (addition > cap - before) throw new AicException("E_LIMIT","Source map exceeds admitted byte allowance");
        return before + addition;
    }

    private static Map<String,Object> row(Map<String,Object> source, Interval target, SemanticIndex semantics) {
        Entity entity = semantics.nearest.get(target.path());
        Map<String,Object> nearest = entity == null ? na("Outside a declared entity")
                : entity.ambiguous ? unknown("Declared entity identity or scope is ambiguous") : known(entity.wire());
        Map<String,Object> logical = semantics.selector(target.path(),entity);
        return Json.obj("raw_origin",source,"canonical",target.wire(),"logical_selector",logical,"nearest_entity",nearest);
    }

    private static void checkRef(R8EvidenceStore.ContentRef ref, byte[] exact) {
        if (ref == null || !ref.present() || ref.sizeBytes()!=exact.length || !ref.sha256().equals(Archive.sha256(exact)))
            throw invalid("Source map content reference differs from actual bytes");
    }

    private static void checkInterval(Interval interval, byte[] exact) {
        checkSpan(interval.value(),exact);
        boolean field = !interval.path().steps().isEmpty()
                && interval.path().steps().get(interval.path().steps().size()-1) instanceof String;
        if (field != (interval.key()!=null)) throw invalid("Object key presence differs from actual wire path");
        if (interval.key()!=null) {
            checkSpan(interval.key(),exact);
            if (interval.key().endByte()>interval.value().startByte()
                    || exact[interval.key().startByte()]!='"' || exact[interval.key().endByte()-1]!='"')
                throw invalid("Object key interval does not precede its value");
        }
    }

    private static void checkSpan(R8SymbolJson.Span span, byte[] exact) {
        int start = span.startByte(), end = span.endByte();
        if (start<0 || start>=end || end>exact.length || continuation(exact,start) || continuation(exact,end))
            throw invalid("Token interval is empty, outside content or splits UTF-8");
    }
    private static boolean continuation(byte[] exact,int offset) {
        return offset<exact.length && (exact[offset]&0xc0)==0x80;
    }

    private static Map<WirePath,Syntax> syntax(R8SymbolJson.Node root,Runnable checkpoint) {
        Map<WirePath,Syntax> result = new LinkedHashMap<>();
        ArrayDeque<Syntax> pending = new ArrayDeque<>();
        pending.add(new Syntax(new WirePath(List.of()),Objects.requireNonNull(root),null));
        while (!pending.isEmpty()) {
            checkpoint.run();
            Syntax current = pending.removeFirst();
            if (result.putIfAbsent(current.path(),current)!=null) throw invalid("Duplicate syntax path");
            if (current.node() instanceof R8SymbolJson.Obj obj) {
                for (R8SymbolJson.Member member : obj.members())
                    pending.add(new Syntax(current.path().append(member.name()),member.value(),member.keySpan()));
            } else if (current.node() instanceof R8SymbolJson.Arr array) {
                for (int i=0;i<array.values().size();i++)
                    pending.add(new Syntax(current.path().append(i),array.values().get(i),null));
            }
        }
        return result;
    }

    private static Map<String,Object> known(Object value) { return Json.obj("state","KNOWN","value",value); }
    private static Map<String,Object> na(String reason) { return Json.obj("state","NOT_APPLICABLE","reason",reason); }
    private static Map<String,Object> unknown(String reason) { return Json.obj("state","UNKNOWN","reason",reason); }
    private static AicException invalid(String reason) { return new AicException("E_SCHEMA",reason); }
    private static final class Entity {
        final WirePath path;
        final R8SymbolJson.Node node;
        final Entity parent;
        final String kind,id,module,function,block;
        final List<String> namespaces;
        boolean ambiguous;

        Entity(WirePath path,R8SymbolJson.Node node,String kind,Entity parent) {
            this.path=path; this.node=node; this.kind=kind; this.parent=parent;
            id=textField(node,"id");
            module=kind.equals("MODULE")?id:parent.module;
            function=parent==null?null:parent.kind.equals("FUNCTION")?parent.id:parent.function;
            block=parent==null?null:parent.kind.equals("BLOCK")?parent.id:parent.block;
            List<String> keys=new ArrayList<>();
            if (id!=null && module!=null) {
                String mod=module+"\u0000";
                String fn=mod+function+"\u0000";
                switch(kind) {
                    case "MODULE","TYPE","CONSTANT","GLOBAL","IMPORT","FUNCTION","EXPORT","DEPENDENCY" ->
                        keys.add(mod+kind+"\u0000"+id);
                    case "PARAMETER" -> keys.add(fn+"VALUE\u0000"+id);
                    case "PHI" -> {keys.add(fn+"NODE\u0000"+id);keys.add(fn+"VALUE\u0000"+id);}
                    case "INSTRUCTION" -> {
                        keys.add(fn+"NODE\u0000"+id);
                        if ("SOME".equals(textField(field(node,"result_type"),"kind"))) keys.add(fn+"VALUE\u0000"+id);
                    }
                    case "TERMINATOR" -> keys.add(fn+"NODE\u0000"+id);
                    case "BLOCK","EDGE" -> keys.add(fn+kind+"\u0000"+id);
                    default -> throw invalid("Unregistered source-map entity kind");
                }
            }
            namespaces=List.copyOf(keys);
        }
        Map<String,Object> wire() {
            return Json.obj("module_id",module,"function_id",function==null?na("Module scope"):known(function),
                    "block_id",block==null?na("Outside block scope"):known(block),"kind",kind,"id",id);
        }
    }

    private static final class SemanticIndex {
        final Map<WirePath,Syntax> syntax;
        final Map<WirePath,Entity> nearest=new HashMap<>();
        final Map<String,Entity> types=new HashMap<>();
        final Map<String,Entity> globals=new HashMap<>();
        final Map<String,Entity> edges=new HashMap<>();
        final Map<WirePath,Entity> literalTypes=new HashMap<>();
        final Map<String,List<Slot>> operandSlots=new HashMap<>();
        final Runnable checkpoint;

        SemanticIndex(Map<WirePath,Syntax> syntax,Runnable checkpoint) {
            this.syntax=syntax; this.checkpoint=checkpoint;
            Map<String,Integer> counts=new HashMap<>();
            List<Entity> entities=new ArrayList<>();
            for (Syntax current:syntax.values()) {
                checkpoint.run();
                Entity containing=nearest.get(current.path().parent());
                String kind=entityKind(current.path(),containing);
                if (kind!=null) {
                    Entity entity=new Entity(current.path(),current.node(),kind,containing);
                    entities.add(entity);
                    containing=entity;
                    for (String key:entity.namespaces) counts.merge(key,1,Integer::sum);
                }
                if (containing!=null) nearest.put(current.path(),containing);
            }
            for (Entity entity:entities) {
                checkpoint.run();
                entity.ambiguous=entity.id==null || entity.module==null || entity.namespaces.isEmpty()
                        || entity.namespaces.stream().anyMatch(k->counts.get(k)!=1)
                        || entity.parent!=null && entity.parent.ambiguous;
                if (!entity.ambiguous) switch(entity.kind) {
                    case "TYPE" -> types.put(entity.id,entity);
                    case "GLOBAL" -> globals.put(entity.id,entity);
                    case "EDGE" -> edges.put(entity.function+"\u0000"+entity.id,entity);
                    default -> {}
                };
            }
            for (Map<String,Object> op:R8Product.current().linesAsset("DP04_OpcodeSlots.jsonl")) {
                checkpoint.run();
                List<Slot> slots=new ArrayList<>();
                for (Object item:Json.array(op.get("operand_slots"))) {
                    Map<String,Object> slot=Json.object(item);
                    slots.add(new Slot(Json.text(slot.get("role")),
                            Json.text(Json.object(slot.get("cardinality")).get("kind"))));
                }
                operandSlots.put(Json.text(op.get("op_id")),List.copyOf(slots));
            }
            for (Entity entity:entities) {
                if (!entity.ambiguous && entity.kind.equals("CONSTANT")) {
                    R8SymbolJson.Node value=field(entity.node,"value");
                    if ("LITERAL".equals(textField(value,"kind"))) {
                        String type=textField(entity.node,"type");
                        bindLiteral(entity.path.append("value").append("literal"),types.get(type));
                    }
                }
            }
        }

        private record Slot(String role,String cardinality) {}
        private record Literal(WirePath path,Entity type) {}

        private static String entityKind(WirePath path,Entity containing) {
            List<Object> steps=path.steps();
            if (steps.equals(List.of("module"))) return "MODULE";
            if (containing==null) return null;
            List<Object> rel=steps.subList(containing.path.steps().size(),steps.size());
            if (containing.kind.equals("BLOCK") && rel.equals(List.of("terminator"))) return "TERMINATOR";
            if (rel.size()!=2 || !(rel.get(1) instanceof Integer) || !(rel.get(0) instanceof String list)) return null;
            return switch(containing.kind) {
                case "MODULE" -> switch(list) {
                    case "types" -> "TYPE"; case "constants" -> "CONSTANT"; case "globals" -> "GLOBAL";
                    case "imports" -> "IMPORT"; case "functions" -> "FUNCTION"; case "exports" -> "EXPORT";
                    case "dependencies" -> "DEPENDENCY"; default -> null;
                };
                case "FUNCTION" -> switch(list){case "params" -> "PARAMETER";case "blocks" -> "BLOCK";default->null;};
                case "BLOCK" -> switch(list){case "phis" -> "PHI";case "instructions" -> "INSTRUCTION";default->null;};
                case "TERMINATOR" -> list.equals("edges")?"EDGE":null;
                default -> null;
            };
        }

        private R8SymbolJson.Node node(WirePath path) {
            Syntax value=syntax.get(path);
            return value==null?null:value.node();
        }

        /** Bind only literal population supported by the actual unique TypeDecl and declared shape. */
        private void bindLiteral(WirePath root,Entity type) {
            if (type==null) return;
            ArrayDeque<Literal> pending=new ArrayDeque<>();
            pending.add(new Literal(root,type));
            while (!pending.isEmpty()) {
                checkpoint.run();
                Literal lit=pending.removeFirst();
                R8SymbolJson.Node value=node(lit.path());
                if (value==null) continue;
                String kind=textField(value,"kind"),declared=textField(lit.type().node,"kind");
                R8SymbolJson.Node definition=field(lit.type().node,"definition");
                if (kind==null || declared==null || !kind.equalsIgnoreCase(declared)) continue;
                literalTypes.put(lit.path(),lit.type());
                WirePath values=lit.path().append("value");
                if (kind.equals("RECORD") || kind.equals("TUPLE")) {
                    R8SymbolJson.Node declarations=field(definition,kind.equals("RECORD")?"fields":"elements");
                    if (!(declarations instanceof R8SymbolJson.Arr decls) ||
                            !(node(values) instanceof R8SymbolJson.Arr actual) || decls.values().size()!=actual.values().size()) continue;
                    for (int i=0;i<actual.values().size();i++)
                        addLiteral(pending,values.append(i),textField(decls.values().get(i),"type"));
                } else if (kind.equals("ARRAY") || kind.equals("VECTOR")) {
                    if (node(values) instanceof R8SymbolJson.Arr actual)
                        for(int i=0;i<actual.values().size();i++) addLiteral(pending,values.append(i),textField(definition,kind.equals("VECTOR")?"lane_type":"element_type"));
                } else if (kind.equals("UNION")) {
                    R8SymbolJson.Node member=uniqueField(field(definition,"members"),"id",textField(node(values),"member"));
                    addLiteral(pending,values.append("payload"),textField(member,"type"));
                } else if (kind.equals("VARIANT")) {
                    R8SymbolJson.Node alt=uniqueField(field(definition,"alternatives"),"tag_value",textField(node(values),"tag"));
                    addLiteral(pending,values.append("payload").append("value"),textField(field(alt,"payload_type"),"value"));
                }
            }
        }
        private void addLiteral(ArrayDeque<Literal> pending,WirePath path,String id) {
            Entity type=types.get(id);
            if (type!=null) pending.add(new Literal(path,type));
        }

        Map<String,Object> selector(WirePath target, Entity entity) {
            if (entity==null) return na("No declared entity contains this wire value");
            if (entity.ambiguous) return unknown("Entity identity or namespace is not unique");
            List<Object> parts=target.steps();
            WirePath at=entity.path;
            List<Object> logical=new ArrayList<>();
            int index=at.steps().size();
            while (index<parts.size()) {
                checkpoint.run();
                Object step=parts.get(index);
                if (step instanceof String name) {
                    if (name.equals("operands") && textField(node(at),"op")!=null && index+1<parts.size()) {
                        int consumed=operand(at,parts,index,logical);
                        if (consumed==0) return na("Operand container or absent optional has no logical value");
                        for(int j=0;j<consumed;j++) at=at.append(parts.get(index+j));
                        index+=consumed;
                    } else {
                        logical.add(Json.obj("kind","FIELD","name",name));
                        at=at.append(name);
                        index++;
                    }
                } else {
                    Map<String,Object> selected=selectArray(entity,at,(Integer)step);
                    if (selected==null) return na("No unique stable logical selector for this array element");
                    logical.add(selected);
                    at=at.append(step);
                    index++;
                }
            }
            return known(Json.obj("entity",entity.wire(),"field_path",List.copyOf(logical)));
        }

        /** D17 OPERAND starts at the actual opcode node, not at a numeric wire slot. */
        private int operand(WirePath opcode,List<Object> path,int index,List<Object> logical) {
            if (!(path.get(index+1) instanceof Integer slotIndex)) return 0;
            List<Slot> slots=operandSlots.get(textField(node(opcode),"op"));
            if (slots==null || slotIndex>=slots.size()) return 0;
            Slot slot=slots.get(slotIndex);
            int occurrence=0,consumed=2;
            switch(slot.cardinality()) {
                case "ONE" -> {}
                case "LIST" -> {
                    if (index+2>=path.size() || !(path.get(index+2) instanceof Integer item)) return 0;
                    R8SymbolJson.Node list=node(opcode.append("operands").append(slotIndex));
                    if (!(list instanceof R8SymbolJson.Arr array) || item>=array.values().size()) return 0;
                    occurrence=item; consumed=3;
                }
                case "OPTION" -> {
                    if (index+2>=path.size() || !path.get(index+2).equals("value")
                            || !"SOME".equals(textField(node(opcode.append("operands").append(slotIndex)),"kind"))) return 0;
                    consumed=3;
                }
                default -> { return 0; }
            }
            logical.add(Json.obj("kind","OPERAND","role",slot.role(),"occurrence",Integer.toString(occurrence)));
            return consumed;
        }
        private Map<String,Object> selectArray(Entity entity,WirePath path,int index) {
            R8SymbolJson.Node list=node(path);
            if (!(list instanceof R8SymbolJson.Arr array) || index>=array.values().size()) return null;
            R8SymbolJson.Node item=array.values().get(index);
            List<Object> rel=path.steps().subList(entity.path.steps().size(),path.steps().size());
            if (entity.kind.equals("PHI") && rel.equals(List.of("incomings"))) {
                String edgeId=textField(item,"edge_id");
                Entity edge=edges.get(entity.function+"\u0000"+edgeId);
                if (edge==null || !entity.block.equals(textField(edge.node,"target"))
                        || uniqueField(list,"edge_id",edgeId)!=item) return null;
                return Json.obj("kind","INCOMING_EDGE","edge_id",edgeId);
            }
            if (entity.kind.equals("TYPE") && rel.equals(List.of("definition","elements"))
                    && "tuple".equals(textField(entity.node,"kind"))) {
                String id=textField(item,"position_id");
                return uniqueField(list,"position_id",id)==item?Json.obj("kind","POSITION","position_id",id):null;
            }
            if (entity.kind.equals("TYPE") && rel.size()==2 && rel.get(0).equals("definition")
                    && Set.of("fields","members","alternatives").contains(rel.get(1))) {
                return entityStep(list,item,"id");
            }
            if (rel.equals(List.of("signature","params")) && entity.kind.equals("FUNCTION")
                    || rel.equals(List.of("signature","signature","params")) && entity.kind.equals("IMPORT")) {
                return entityStep(list,item,"id");
            }
            if (entity.kind.equals("DEPENDENCY") && rel.equals(List.of("identity","expected_symbols"))) {
                String id=signatureId(item);
                if (id==null) return null;
                int matches=0;
                for(R8SymbolJson.Node candidate:array.values()) if(id.equals(signatureId(candidate))) matches++;
                return matches==1?Json.obj("kind","ENTITY","id",id):null;
            }

            if (entity.kind.equals("DEPENDENCY") && rel.size()==6
                    && rel.subList(0,2).equals(List.of("identity","expected_symbols"))
                    && rel.get(2) instanceof Integer && rel.subList(3,6).equals(List.of("signature_or_type","signature","params"))) {
                return entityStep(list,item,"id");
            }
            if (entity.kind.equals("CONSTANT") && rel.equals(List.of("value","expr","nodes")))
                return entityStep(list,item,"id");
            if (entity.kind.equals("FUNCTION") && rel.size()==2 && rel.get(0).equals("attributes")
                    && Set.of("handler_scopes","cleanup_policies").contains(rel.get(1)))
                return entityStep(list,item,"id");
            if (entity.kind.equals("MODULE") && rel.size()==2 && rel.get(0).equals("metadata")) {
                if (Set.of("initializers","finalizers","annotations").contains(rel.get(1)))
                    return entityStep(list,item,"id");
                if (rel.get(1).equals("global_bindings") && globals.containsKey(textField(item,"global_id")))
                    return entityStep(list,item,"global_id");
            }
            Entity declared=literalTypes.get(path.parent());
            if (declared!=null && path.steps().get(path.steps().size()-1).equals("value")) {
                String kind=textField(declared.node,"kind");
                boolean tuple="tuple".equals(kind);
                if (!tuple && !"record".equals(kind)) return null;
                R8SymbolJson.Node members=field(field(declared.node,"definition"),tuple?"elements":"fields");
                if (!(members instanceof R8SymbolJson.Arr declarations) || declarations.values().size()!=array.values().size())
                    return null;
                R8SymbolJson.Node declaration=declarations.values().get(index);
                String key=tuple?"position_id":"id";
                String id=textField(declaration,key);
                if (uniqueField(members,key,id)!=declaration) return null;
                return Json.obj("kind",tuple?"POSITION":"ENTITY",key,id);
            }
            return null;
        }
        private static String signatureId(R8SymbolJson.Node expected) {
            return textField(field(field(expected,"signature_or_type"),"signature"),"id");
        }
        private static Map<String,Object> entityStep(R8SymbolJson.Node array,R8SymbolJson.Node item,String field) {
            String id=textField(item,field);
            return uniqueField(array,field,id)==item?Json.obj("kind","ENTITY","id",id):null;
        }
    }

    private static R8SymbolJson.Node field(R8SymbolJson.Node node,String name) {
        if (!(node instanceof R8SymbolJson.Obj obj)) return null;
        R8SymbolJson.Member member=obj.member(name);
        return member==null?null:member.value();
    }
    private static String textField(R8SymbolJson.Node node,String name) {
        R8SymbolJson.Node value=field(node,name);
        return value instanceof R8SymbolJson.Str str?str.value():null;
    }
    private static R8SymbolJson.Node uniqueField(R8SymbolJson.Node node,String name,String value) {
        if (value==null || !(node instanceof R8SymbolJson.Arr array)) return null;
        R8SymbolJson.Node matched=null;
        for (R8SymbolJson.Node item:array.values()) {
            if (value.equals(textField(item,name))) {
                if (matched!=null) return null;
                matched=item;
            }
        }
        return matched;
    }
}
