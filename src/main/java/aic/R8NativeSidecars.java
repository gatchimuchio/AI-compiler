package aic;

import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/** Exact native protected memory metadata ABI; never a user address or a semantic step. */
final class R8NativeSidecars {
    private static final String LAYOUT="DP08_FinalNativeSidecarLayout.jsonl";
    private static final String ENCODINGS="DP08_FinalNativeSidecarEncodings.jsonl";
    private static final String CONTRACT="DP08_FinalNativeSidecarContract.jsonl";
    static final int MEMORY_CONTEXT_OFFSET=72, LEDGER_CONTEXT_OFFSET=64;
    private static final BigInteger ZERO=BigInteger.ZERO, ONE=BigInteger.ONE, MAX=ONE.shiftLeft(64).subtract(ONE);
    record Field(String name,int offset,String encoding){}
    record Geometry(String id,int stride,int alignment,Integer tableOrdinal,List<Field> fields){Geometry{fields=List.copyOf(fields);}}
    record RecordImage(Geometry geometry,Map<String,BigInteger> values){
        RecordImage{values=Collections.unmodifiableMap(new LinkedHashMap<>(values));}
        BigInteger word(String field){
            BigInteger value=values.get(field);if(value==null)throw defect("Unknown protected metadata field "+field);return value;
        }
    }
    record Gate(long remaining,int denialSlot,int reason,boolean closed){}
    record Directory(RecordImage root,List<RecordImage> tables){Directory{tables=List.copyOf(tables);}}
    record ObservedRecord(byte[] bytes,BigInteger charge){ObservedRecord{bytes=bytes.clone();Objects.requireNonNull(charge);} @Override public byte[] bytes(){return bytes.clone();}}
    record LedgerBinding(String pointer,String countField,String countKind,int code,String record,int stride){}
    /** Trusted native loader/monitor must prove actual current process-local mapping, live generation
     * and protection. A pointer-sized field or an emitted binary alone supplies no such authority. */
    interface Authority {
        void identity(RecordImage image,Field field,BigInteger id);
        void reference(RecordImage image,Field field,String domain,BigInteger id);
        void pointer(RecordImage image,Field field,BigInteger address);
        void protectedExtent(BigInteger address,BigInteger extent,int alignment,BigInteger charge);
        void processIdentity(BigInteger runtime,BigInteger generation,BigInteger processScope);
        void commonLedger(BigInteger runtime,BigInteger ledger,BigInteger generation,BigInteger authority);
        ObservedRecord ledgerDescriptor(RecordImage ledger,BigInteger address,String pointerField);
    }
    private static final class Registry {
        final Map<String,Geometry> geometries;
        final List<Geometry> tables;
        final Map<String,Map<String,Object>> enums;
        final Map<String,Object> domains,rights,conditions,flags,sliceStrides;
        final List<LedgerBinding> ledgerBindings;
        Registry(){
            R8Product product=R8Product.current();
            Map<String,Geometry> rows=new LinkedHashMap<>();
            Map<Integer,Geometry> indexed=new java.util.TreeMap<>();
            for(Map<String,Object> row:product.linesAsset(LAYOUT)){
                String id=Json.text(row.get("id"));int words=integer(row.get("record_words")),stride=integer(row.get("stride_bytes")),align=integer(row.get("alignment_bytes"));
                if(stride!=Math.multiplyExact(words,8)||align!=8)throw defect("Frozen protected metadata geometry differs: "+id);
                List<Field> fields=new ArrayList<>();int ordinal=0;
                for(Object raw:Json.array(row.get("fields"))){
                    Map<String,Object> field=Json.object(raw);String name=Json.text(field.get("name")),encoding=Json.text(field.get("encoding"));
                    int offset=integer(field.get("offset_bytes"));
                    if(integer(field.get("width_bytes"))!=8||ordinal!=integer(field.get("word_index"))||offset!=ordinal*8||fields.stream().anyMatch(f->f.name().equals(name)))
                        throw defect("Frozen protected word geometry differs: "+id+"/"+name);
                    fields.add(new Field(name,offset,encoding));ordinal++;
                }
                if(ordinal!=words)throw defect("Frozen metadata record is incomplete");
                Integer index=row.containsKey("table_ordinal")?integer(row.get("table_ordinal")):null;
                Geometry geometry=new Geometry(id,stride,align,index,fields);
                if(rows.putIfAbsent(id,geometry)!=null||index!=null&&indexed.putIfAbsent(index,geometry)!=null)throw defect("Duplicate protected metadata identity");
            }
            if(rows.size()!=37||indexed.size()!=19)throw defect("Protected metadata population differs");
            Map<String,Object> stepCorrection=Json.object(product.objectAsset("DP12_NativeOccurrenceRecordSupplement.json").get("correction"));
            if(integer(stepCorrection.get("existing_geometry_record_count"))!=37||integer(stepCorrection.get("existing_memory_directory_table_count"))!=19||integer(stepCorrection.get("existing_ledger_prefix_bytes"))!=152)throw defect("Occurrence supplement changed adopted native geometry");
            Map<String,Object> occurrence=Json.object(stepCorrection.get("record"));String occurrenceId=Json.text(occurrence.get("id"));
            if(!"StepOccurrenceRecord".equals(occurrenceId)||integer(occurrence.get("record_words"))!=12||integer(occurrence.get("stride_bytes"))!=96||integer(occurrence.get("alignment_bytes"))!=8)throw defect("Supplemental positive occurrence geometry differs");
            List<Field> occurrenceFields=new ArrayList<>();int stepOrdinal=0;for(Object raw:Json.array(occurrence.get("fields"))){Map<String,Object> f=Json.object(raw);String name=Json.text(f.get("name"));int offset=integer(f.get("offset_bytes"));
                if(integer(f.get("word_index"))!=stepOrdinal||integer(f.get("width_bytes"))!=8||offset!=stepOrdinal*8||occurrenceFields.stream().anyMatch(v->v.name().equals(name)))throw defect("Invalid supplemental occurrence field");
                occurrenceFields.add(new Field(name,offset,Json.text(f.get("encoding"))));stepOrdinal++;}
            if(stepOrdinal!=12||rows.putIfAbsent(occurrenceId,new Geometry(occurrenceId,96,8,null,occurrenceFields))!=null)throw defect("Supplemental occurrence field population differs");
            List<Geometry> ordered=new ArrayList<>();for(int i=0;i<19;i++){Geometry geometry=indexed.get(i);if(geometry==null)throw defect("Missing table ordinal");ordered.add(geometry);}
            geometries=Collections.unmodifiableMap(rows);tables=List.copyOf(ordered);
            List<Map<String,Object>> encodingRows=product.linesAsset(ENCODINGS);
            if(encodingRows.size()!=1)throw defect("Protected encoding registry population differs");
            Map<String,Object> encoding=encodingRows.get(0);
            if(!Archive.sha256(product.asset(LAYOUT)).equals(encoding.get("source_layout_sha256")))throw defect("Protected encoding registry layout digest differs");
            Map<String,Map<String,Object>> e=new LinkedHashMap<>();Json.object(encoding.get("enum_codes")).forEach((name,value)->e.put(name,Json.object(value)));
            if(!e.get("ENUM_EVENT_OBSERVATION").equals(stepCorrection.get("existing_event_observation_codes")))throw defect("Supplemental occurrence changed event observation code population");
            Map<String,Object> correction=Json.object(product.objectAsset("DP08_NativeLedgerDescriptorSupplement.json").get("correction"));
            if(integer(correction.get("existing_memory_directory_table_count"))!=19||integer(correction.get("existing_geometry_record_count"))!=37||integer(correction.get("existing_table_descriptor_stride"))!=80)
                throw defect("Ledger descriptor supplement changed original geometry");
            Map<String,Object> codes=new LinkedHashMap<>(e.get("ENUM_TABLE"));
            Json.object(correction.get("ledger_only_enum_codes")).forEach((code,name)->{if(codes.putIfAbsent(code,name)!=null)throw defect("Ledger-only table code collides with existing memory table");});
            if(codes.size()!=22||!"BudgetCounterRecord".equals(codes.get("20"))||!"FrameDepthRecord".equals(codes.get("21"))||!"DenialCellRecord".equals(codes.get("22")))
                throw defect("Ledger-only table code population differs");
            e.put("ENUM_TABLE",Collections.unmodifiableMap(codes));
            List<LedgerBinding> bindings=new ArrayList<>();
            for(Object raw:Json.array(correction.get("ledger_binding"))){
                Map<String,Object> row=Json.object(raw);String record=Json.text(row.get("record"));int code=integer(row.get("table_code")),stride=integer(row.get("stride_bytes"));
                if(!record.equals(codes.get(Integer.toString(code)))||rows.get(record)==null||rows.get(record).stride()!=stride)throw defect("Ledger descriptor shape or code differs");
                String countKind=Json.text(row.get("count_kind"));if(!Set.of("USED_COUNT","CAPACITY_COUNT").contains(countKind))throw defect("Ledger descriptor count source differs");
                bindings.add(new LedgerBinding(Json.text(row.get("pointer_field")),Json.text(row.get("count_field")),countKind,code,record,stride));
            }
            if(bindings.size()!=3||!bindings.stream().map(LedgerBinding::pointer).toList().equals(List.of("counter_table","depth_table","denial_cells")))throw defect("Ledger descriptor pointer population differs");
            ledgerBindings=List.copyOf(bindings);
            enums=Collections.unmodifiableMap(e);domains=Json.object(encoding.get("reference_domains"));rights=Json.object(encoding.get("rights_mask"));
            conditions=Json.object(encoding.get("condition_mask"));flags=Json.object(encoding.get("type_flags"));
            Map<String,Object> bootstrap=contract(product,"SIDECAR-BOOTSTRAP-DIRECTORY");
            if(integer(bootstrap.get("directory_bytes"))!=1600||integer(bootstrap.get("memory_prefix_bytes"))!=80||
                    !Json.array(bootstrap.get("table_order")).equals(tables.stream().map(Geometry::id).toList()))
                throw defect("Protected directory geometry differs");
            sliceStrides=Json.object(contract(product,"SIDECAR-SLICES-IDENTITY-TYPE").get("slice_element_strides"));
            Map<String,Object> pathAssociation=Json.object(product.objectAsset("DP08_NativeReferencePathSupplement.json").get("association"));
            if(!"ReferencePayload".equals(pathAssociation.get("record"))||!"reference_identity".equals(pathAssociation.get("field"))||!"ID".equals(pathAssociation.get("existing_encoding"))||!"SliceDescriptor".equals(pathAssociation.get("association_domain"))||!"PATH_STEP".equals(pathAssociation.get("element_kind"))||integer(pathAssociation.get("element_stride_bytes"))!=rows.get("PathStepRecord").stride()||integer(sliceStrides.get("PATH_STEP"))!=rows.get("PathStepRecord").stride())
                throw defect("Reference path association differs from protected existing geometry");
            for(Geometry geometry:rows.values())for(Field f:geometry.fields())verifyEncoding(f.encoding());
        }
        private void verifyEncoding(String name){
            String base=base(name);
            if(enums.containsKey(base)||domains.containsKey(base)||Set.of("U64","ID","PTR","BOOL_WORD","LOCK32","FIXED_MAGIC","RIGHTS_MASK","TYPE_FLAGS","CONDITION_MASK","PACKED_STEP_GATE").contains(base))return;
            throw defect("Unknown frozen protected encoding "+name);
        }
        private static Map<String,Object> contract(R8Product product,String id){
            return product.linesAsset(CONTRACT).stream().filter(row->id.equals(row.get("id"))).findFirst().orElseThrow(()->defect("Missing sidecar contract "+id));
        }
    }
    private static final class Holder{static final Registry REGISTRY=new Registry();}
    private R8NativeSidecars(){}
    private static AicException defect(String message){return new AicException("E_PROFILE_UNKNOWN",message);}
    private static AicException invalid(String message){return new AicException("E_MEMORY",message);}
    private static int integer(Object value){
        if(!(value instanceof Number number))throw defect("Protected design integer required");
        try{return new java.math.BigDecimal(number.toString()).intValueExact();}
        catch(ArithmeticException invalid){throw defect("Protected design integer out of range");}
    }
    private static String base(String name){return name.endsWith("_OPTION")?name.substring(0,name.length()-7):name;}
    private static BigInteger u64(BigInteger value){if(value==null||value.signum()<0||value.compareTo(MAX)>0)throw invalid("Protected word outside u64");return value;}
    private static BigInteger number(long value){return BigInteger.valueOf(value);}
    private static BigInteger fromBits(long word){return new BigInteger(Long.toUnsignedString(word));}
    static Geometry geometry(String id){Geometry row=Holder.REGISTRY.geometries.get(id);if(row==null)throw defect("Unknown protected record "+id);return row;}
    static int stride(String kind){return geometry(kind).stride();}
    static int fieldOffset(String kind,String field){return geometry(kind).fields().stream().filter(f->f.name().equals(field)).findFirst().orElseThrow(()->defect("Unknown protected field "+field)).offset();}
    static List<Geometry> geometries(){return List.copyOf(Holder.REGISTRY.geometries.values());}
    static long enumCode(String encoding,String selected){
        Map<String,Object> codes=Holder.REGISTRY.enums.get(base(encoding));if(codes==null)throw defect("Unknown protected enum "+encoding);
        return Long.parseLong(codes.entrySet().stream().filter(e->Objects.equals(e.getValue(),selected)).findFirst().orElseThrow(()->invalid("Unregistered enum value "+selected)).getKey());
    }
    static String enumValue(String encoding,BigInteger word){
        Map<String,Object> codes=Holder.REGISTRY.enums.get(base(encoding));if(codes==null)throw defect("Unknown protected enum "+encoding);
        Object value=codes.get(word.toString());if(value==null)throw invalid("Unknown protected enum code "+encoding);return Json.text(value);
    }
    static int sliceStride(String elementKind){
        Object value=Holder.REGISTRY.sliceStrides.get(elementKind);if(value==null)throw defect("Unknown protected slice element kind");return integer(value);
    }
    static BigInteger extent(BigInteger count,int stride){
        return u64(u64(count).multiply(number(stride)));
    }
    private static BigInteger magic(String id){
        String text=switch(id){case "MemoryDirectoryPrefix"->"AICMEM1\0";case "LedgerDirectoryPrefix"->"AICLED1\0";default->throw defect("Unknown protected root magic");};
        return fromBits(ByteBuffer.wrap(text.getBytes(StandardCharsets.US_ASCII)).order(ByteOrder.LITTLE_ENDIAN).getLong());
    }
    static Gate gate(BigInteger bits,long admittedLimit){
        long word=u64(bits).longValue();long remaining=R8ManagedMeter.remainingSteps(word);
        int slot=R8ManagedMeter.denialSlot(word)+1,reason=R8ManagedMeter.denialReasonCode(word);boolean closed=R8ManagedMeter.isClosed(word);
        if(admittedLimit<0||admittedLimit>0xffffffffL||remaining>admittedLimit||
                !closed&&(slot!=0||reason!=0)||closed&&(slot==0||reason==0))throw invalid("Invalid protected step gate");
        if(closed)enumValue("ENUM_GATE_REASON",number(reason));
        return new Gate(remaining,slot,reason,closed);
    }
    static BigInteger packGate(Gate gate,long admittedLimit){
        if(gate.denialSlot()<0||gate.denialSlot()>0xffffff||gate.reason()<0||gate.reason()>0x7f)throw invalid("Step gate field out of range");
        BigInteger result=fromBits(gate.remaining()|((long)gate.denialSlot()<<32)|((long)gate.reason()<<56)|(gate.closed()?Long.MIN_VALUE:0));
        if(!gate(result,admittedLimit).equals(gate))throw invalid("Step gate is not exactly representable");return result;
    }
    static RecordImage decode(String kind,byte[] bytes,int offset){
        Geometry shape=geometry(kind);if(offset<0||offset>bytes.length-shape.stride())throw invalid("Protected metadata byte extent differs");
        ByteBuffer buffer=ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);Map<String,BigInteger> fields=new LinkedHashMap<>();
        for(Field field:shape.fields())fields.put(field.name(),fromBits(buffer.getLong(offset+field.offset())));
        RecordImage image=new RecordImage(shape,fields);validateWords(image,null,false);return image;
    }
    static byte[] encode(RecordImage image,Authority authority){
        verify(image,authority);
        ByteBuffer out=ByteBuffer.allocate(image.geometry().stride()).order(ByteOrder.LITTLE_ENDIAN);
        for(Field field:image.geometry().fields())out.putLong(field.offset(),image.word(field.name()).longValue());return out.array();
    }
    static void verify(RecordImage image,Authority authority){
        validateWords(image,Objects.requireNonNull(authority),true);
        verifyLocalInvariants(image);
    }
    private static void validateWords(RecordImage image,Authority authority,boolean prove){
        if(image.geometry()!=geometry(image.geometry().id())||!image.values().keySet().equals(Set.copyOf(image.geometry().fields().stream().map(Field::name).toList())))throw invalid("Protected record field population differs");
        Registry registry=Holder.REGISTRY;
        for(Field field:image.geometry().fields()){
            BigInteger word=u64(image.word(field.name()));String encoding=field.encoding(),kind=base(encoding);
            if(encoding.endsWith("_OPTION")&&word.signum()==0)continue;
            if(registry.enums.containsKey(kind)){enumValue(kind,word);continue;}
            if(registry.domains.containsKey(kind)){
                if(word.signum()==0)throw invalid("Missing mandatory protected reference "+field.name());
                if(prove)authority.reference(image,field,Json.text(registry.domains.get(kind)),word);continue;
            }
            switch(kind){
                case "ID"->{if(word.signum()==0)throw invalid("Missing protected identity "+field.name());if(prove)authority.identity(image,field,word);}
                case "PTR"->{if(word.signum()==0)throw invalid("Missing protected pointer "+field.name());if(prove)authority.pointer(image,field,word);}
                case "BOOL_WORD"->{if(word.compareTo(ONE)>0)throw invalid("Invalid Boolean metadata word");}
                case "LOCK32"->{if(word.bitLength()>32)throw invalid("Protected lock upper bits must be zero");}
                case "FIXED_MAGIC"->{if(!word.equals(magic(image.geometry().id())))throw invalid("Wrong protected directory magic");}
                case "RIGHTS_MASK"->{if(registry.rights.values().stream().noneMatch(v->word.equals(number(integer(v)))))throw invalid("Unknown rights mask");}
                case "TYPE_FLAGS"->mask(word,registry.flags);
                case "CONDITION_MASK"->mask(word,registry.conditions);
                case "PACKED_STEP_GATE"->gate(word,image.word("semantic_step_limit").longValueExact());
                case "U64"->{}
                default->throw defect("Unknown protected word kind "+kind);
            }
        }
    }
    private static void mask(BigInteger word,Map<String,Object> values){
        BigInteger known=ZERO;for(Object value:values.values())known=known.or(number(integer(value)));
        if(word.andNot(known).signum()!=0)throw invalid("Unknown protected mask bits");
    }
    private static void exact(RecordImage image,String field,long expected){
        if(!image.word(field).equals(number(expected)))throw invalid(image.geometry().id()+" field differs: "+field);
    }
    private static void ordered(RecordImage image,String lower,String upper){
        if(image.word(lower).compareTo(image.word(upper))>0)throw invalid("Inverted protected "+image.geometry().id()+" extent");
    }
    private static void power(RecordImage image,String field){
        BigInteger value=image.word(field);if(value.signum()==0||value.bitCount()!=1)throw invalid("Non-power-of-two protected alignment");
    }
    private static void verifyLocalInvariants(RecordImage image){
        switch(image.geometry().id()){
            case "AllocationHeader"->{
                power(image,"alignment_bytes");
                String state=enumValue("ENUM_ALLOC_STATE",image.word("state"));
                if(state.equals("LIVE")&&image.word("size_bytes").signum()!=0&&image.word("physical_base").signum()==0)
                    throw invalid("Live nonempty allocation lacks actual physical base");
                if(image.word("physical_base").signum()!=0&&image.word("physical_base").mod(image.word("alignment_bytes")).signum()!=0)
                    throw invalid("Protected allocation base is misaligned");
            }
            case "ReferencePayload"->{ordered(image,"lower_bound","offset");ordered(image,"offset","upper_bound");}
            case "TypeLayoutRecord"->{
                String kind=enumValue("TYPE_KIND_CODE",image.word("kind"));
                if(!kind.equals("void")){power(image,"alignment_bytes");ordered(image,"size_bytes","stride_bytes");}
            }
            case "TypedCellRecord"->{
                ordered(image,"lower","upper");
                boolean tag=image.word("tag_present").equals(ONE);
                if(tag&&image.word("tag_type").signum()==0||!tag&&(image.word("tag_type").signum()!=0||image.word("tag_lo").signum()!=0||image.word("tag_hi").signum()!=0))
                    throw invalid("Typed-cell active tag state differs from stored type and bits");
            }
            case "LeaseRecord","FreeIntervalRecord","RaceIntervalRecord","AtomicLocationRecord"->ordered(image,"lower","upper");
            case "LogicalViewRecord"->ordered(image,"index","count");
            case "InitMapRecord"->{
                String evidence=enumValue("ENUM_INIT_EVIDENCE",image.word("evidence"));
                if(evidence.equals("PARTIAL")&&image.word("known_bits").signum()==0)throw invalid("Partial initialization state lacks knownness bitmap");
            }
            case "RawProofRecord"->exact(image,"width_bits",64);
            case "BudgetCounterRecord"->{
                BigInteger limit=image.word("limit"),used=image.word("used"),reserved=image.word("reserved"),unknown=image.word("unknown_hold");
                long code=image.word("metric_code").longValueExact();
                R8ManagedMeter.Metric metric=java.util.Arrays.stream(R8ManagedMeter.Metric.values()).filter(m->m.code==code).findFirst().orElseThrow(()->invalid("Unknown accounting metric"));
                if(limit.compareTo(number(metric.maximum))>0||!image.word("counting_kind").equals(number(metric.cumulative?2:1)))throw invalid("Protected metric upper limit or counting kind differs");
                if(used.compareTo(limit)>0||reserved.compareTo(limit.subtract(used))>0||unknown.compareTo(limit.subtract(used).subtract(reserved))>0)
                    throw invalid("Protected resource counter exceeds adopted bound");
            }
            case "FrameDepthRecord"->{
                BigInteger limit=image.word("limit"),used=image.word("current_depth"),reserved=image.word("reserved_depth"),unknown=image.word("unknown_hold");
                if(limit.compareTo(number(1024))>0||used.add(reserved).add(unknown).compareTo(limit)>0)throw invalid("Protected worker depth exceeds adopted limit");
            }
            case "StepOccurrenceRecord"->{
                String state=enumValue("ENUM_EVENT_OBSERVATION",image.word("evidence_state"));
                BigInteger amount=image.word("intended_amount"),ordinal=image.word("observed_admission_ordinal"),observation=image.word("observation_id");
                if(image.word("slot_id").signum()==0||image.word("charge_id").signum()==0||image.word("worker_id").signum()==0||image.word("worker_generation").signum()==0)
                    throw invalid("Protected step occurrence lacks its pre-reserved worker and charge identity");
                if(state.equals("NOT_STARTED")){
                    if(amount.signum()!=0||ordinal.signum()!=0)throw invalid("Unstarted step carries admission evidence");
                    if(observation.signum()!=0&&(image.word("owner_actor").signum()==0||image.word("actor_generation").signum()==0||image.word("semantic_site").signum()==0||image.word("semantic_sequence").signum()==0))throw invalid("Observed unstarted step lacks actual denial identity");
                }else{
                    if(!amount.equals(ONE)||image.word("owner_actor").signum()==0||image.word("actor_generation").signum()==0||image.word("semantic_site").signum()==0||image.word("semantic_sequence").signum()==0)
                        throw invalid("Step occurrence lacks exact prepared semantic identity");
                    if(state.equals("PREPARED")){
                        if(ordinal.signum()!=0||observation.signum()!=0)throw invalid("Prepared step falsely carries observed admission");
                    }else if(state.equals("STARTED")){
                        if(ordinal.signum()==0||observation.signum()!=0)throw invalid("Started step has inconsistent admission or terminal evidence");
                    }else if(ordinal.signum()==0||observation.signum()==0)throw invalid("Terminal step lacks observed admission and outcome evidence");
                    if(ordinal.compareTo(number(100_000_000))>0)throw invalid("Step ordinal exceeds the adopted limit");
                }
            }
            case "DynamicArrayPayload"->ordered(image,"length","capacity");
            default->{/* Additional cross-table semantics require the actual native state/authority. */}
        }
    }
    private static void backing(RecordImage image,int stride,Authority authority){
        BigInteger used=image.word("used_count"),capacity=image.word("capacity_count"),base=image.word("base"),actual=image.word("backing_extent"),charge=image.word("charge_id");
        if(used.compareTo(capacity)>0||!extent(capacity,stride).equals(actual))throw invalid("Protected backing capacity or extent differs");
        if(capacity.signum()==0){
            if(base.signum()!=0||charge.signum()!=0)throw invalid("Empty protected backing contains a physical address or charge");
        }else{
            int align=stride==1?1:8;
            if(base.signum()==0||base.mod(number(align)).signum()!=0||charge.signum()==0)throw invalid("Unproved protected backing address or charge");
            authority.protectedExtent(base,actual,align,charge);
        }
    }
    static Directory verifyMemoryDirectory(byte[] directory,BigInteger address,Authority authority){
        if(directory.length!=1600||address.signum()==0||address.mod(number(8)).signum()!=0)throw invalid("Actual protected directory extent or alignment differs");
        RecordImage root=decode("MemoryDirectoryPrefix",directory,0);verify(root,authority);
        exact(root,"version",1);exact(root,"header_bytes",80);exact(root,"table_count",19);
        authority.processIdentity(root.word("runtime_instance"),root.word("domain_generation"),root.word("process_scope"));
        authority.protectedExtent(address,number(directory.length),8,root.word("directory_charge"));
        List<RecordImage> tables=new ArrayList<>();
        for(Geometry kind:Holder.REGISTRY.tables){
            RecordImage table=decode("TableDescriptor",directory,80+kind.tableOrdinal()*80);verify(table,authority);
            exact(table,"table_kind",kind.tableOrdinal()+1);exact(table,"record_stride",kind.stride());exact(table,"flags",0);
            backing(table,kind.stride(),authority);tables.add(table);
        }
        return new Directory(root,tables);
    }
    static void verifySlice(RecordImage slice,Authority authority){
        if(slice.geometry()!=geometry("SliceDescriptor"))throw invalid("Exact SliceDescriptor required");
        verify(slice,authority);
        int stride=sliceStride(enumValue("ENUM_SLICE_KIND",slice.word("element_kind")));
        exact(slice,"element_stride",stride);backing(slice,stride,authority);
    }
    static void verifyIdentity(RecordImage identity,Authority authority){
        if(identity.geometry()!=geometry("IdentityRecord"))throw invalid("Exact IdentityRecord required");
        verify(identity,authority);
        String namespace=enumValue("ENUM_ID_NAMESPACE",identity.word("namespace_kind"));
        if(Set.of("FIELD","POSITION","MEMBER","VARIANT_ALTERNATIVE","SIGNATURE_PARAMETER").contains(namespace)&&identity.word("nominal_parent_scope_index").signum()==0)
            throw invalid("Nested identity lacks actual nominal declaring parent");
        if(identity.word("byte_count").signum()==0)throw invalid("Missing protected identity bytes");
    }
    static void verifyPathStep(RecordImage step,int tagWidth,Authority authority){
        if(step.geometry()!=geometry("PathStepRecord"))throw invalid("Exact PathStepRecord required");
        verify(step,authority);
        String kind=enumValue("ENUM_PATH_KIND",step.word("step_kind"));
        BigInteger low=step.word("value_lo"),high=step.word("value_hi"),type=step.word("tag_type_index");
        if(kind.equals("VARIANT_TAG")){
            if(type.signum()==0||!Set.of(8,16,32,64,128).contains(tagWidth)||high.shiftLeft(64).or(low).bitLength()>tagWidth)throw invalid("Variant tag bits or exact type differ");
        }else{
            if(high.signum()!=0||type.signum()!=0||!kind.equals("INDEX")&&low.signum()==0)throw invalid("Protected path non-tag extra fields or missing identity");
            if(!kind.equals("INDEX"))authority.reference(step,new Field("value_lo",8,"REF_ID"),"IdentityRecord",low);
        }
    }
    static void verifyBudgetCounter(RecordImage counter,Authority authority){
        if(counter.geometry()!=geometry("BudgetCounterRecord"))throw invalid("Exact BudgetCounterRecord required");
        verify(counter,authority);
    }
    static Gate verifyLedger(RecordImage ledger,BigInteger address,R8ManagedMeter.Limits limits,Authority authority){
        if(ledger.geometry()!=geometry("LedgerDirectoryPrefix")||address.signum()==0||address.mod(number(8)).signum()!=0)throw invalid("Exact protected ledger prefix and aligned address required");
        verify(ledger,authority);exact(ledger,"version",1);exact(ledger,"header_bytes",152);exact(ledger,"semantic_step_limit",limits.steps());
        authority.commonLedger(ledger.word("runtime_instance"),ledger.word("run_ledger_identity"),ledger.word("ledger_generation"),ledger.word("authority_id"));
        if(ledger.word("charge_id").signum()==0||ledger.word("next_identity").signum()==0)throw invalid("Protected ledger lacks bootstrap charge or identity");
        authority.protectedExtent(address,number(152),8,ledger.word("charge_id"));
        Gate gate=gate(ledger.word("step_gate"),limits.steps());
        if(gate.closed()&&number(gate.denialSlot()).compareTo(ledger.word("denial_capacity"))>0)throw invalid("Closed step gate denial slot outside admitted capacity");
        for(LedgerBinding binding:Holder.REGISTRY.ledgerBindings){
            BigInteger descriptorAddress=ledger.word(binding.pointer());
            if(descriptorAddress.mod(number(8)).signum()!=0)throw invalid("Misaligned protected ledger descriptor");
            ObservedRecord observed=Objects.requireNonNull(authority.ledgerDescriptor(ledger,descriptorAddress,binding.pointer()));
            if(observed.bytes().length!=80||observed.charge().signum()==0)throw invalid("Actual protected ledger table descriptor unavailable");
            authority.protectedExtent(descriptorAddress,number(80),8,observed.charge());
            RecordImage descriptor=decode("TableDescriptor",observed.bytes(),0);verify(descriptor,authority);
            exact(descriptor,"table_kind",binding.code());exact(descriptor,"record_stride",binding.stride());exact(descriptor,"flags",0);
            String count=binding.countKind().equals("USED_COUNT")?"used_count":"capacity_count";
            if(!descriptor.word(count).equals(ledger.word(binding.countField())))throw invalid("Protected ledger descriptor count differs from actual root");
            backing(descriptor,binding.stride(),authority);
        }
        return gate;
    }
}
