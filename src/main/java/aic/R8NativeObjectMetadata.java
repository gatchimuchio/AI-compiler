package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8FrameMetadata.Function;
import aic.R8ObjectModel.Group;
import aic.R8ObjectModel.Symbol;
import aic.R8Product.Target;
import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/** D14 native unwind and owned language metadata from actual placed frame occurrences. */
final class R8NativeObjectMetadata {
    private static final String MEDIA="application/octet-stream";
    private final R8EvidenceStore store;
    private final R8Lowering.Result lowering;
    private final R8DirectEncoder.Result encoded;
    private final R8Budget.Profile budget;
    private final Map<String,Object> abiProfile;
    private final Map<String,ContentRef> frameReservations;
    private final String prefix;
    private final R8SymbolJson.Checkpoint checkpoint;
    private final Target target;
    private final Map<String,Buffer> buffers=new LinkedHashMap<>();
    private final Map<String,PendingSymbol> generatedSymbols=new LinkedHashMap<>();
    private final List<PendingRelocation> pendingRelocations=new ArrayList<>();
    private final Map<String,List<Extent>> functionMetadata=new LinkedHashMap<>();
    private final Map<String,ContentRef> frameRecords=new LinkedHashMap<>();
    private final Map<String,ContentRef> frameParentRecords=new LinkedHashMap<>();
    private final Map<String,byte[]> codeSections=new LinkedHashMap<>();
    private long ordinal;

    private static final class Buffer {
        final String id,name,segment,kind;final long alignment,maximum;final Group group;
        final ByteArrayOutputStream bytes=new ByteArrayOutputStream();final List<R8DirectEncoder.Range> ranges=new ArrayList<>();final List<String> order=new ArrayList<>();
        ContentRef payload;
        Buffer(String id,String name,String segment,String kind,long alignment,long maximum,Group group){this.id=id;this.name=name;this.segment=segment;this.kind=kind;this.alignment=alignment;this.maximum=maximum;this.group=group;}
        long append(byte[] data,long align,String source){
            long aligned=Math.addExact(bytes.size(),align-1)&-align;int pad=Math.toIntExact(aligned-bytes.size());
            require(data.length>0&&aligned<=maximum-data.length,"Actual native metadata contribution exceeds reserved payload");
            if(pad>0){ranges.add(new R8DirectEncoder.Range("PADDING",bytes.size(),pad,List.of()));bytes.writeBytes(new byte[pad]);}
            bytes.writeBytes(data);ranges.add(new R8DirectEncoder.Range("OTHER_DATA",aligned,data.length,List.of(source)));order.add(source);return aligned;
        }
        long remaining(long align){long start=Math.addExact(bytes.size(),align-1)&-align;return Math.max(0,maximum-start);}
    }
    private record Extent(Buffer section,long offset,long size){ }
    private record PendingSymbol(Symbol symbol,String functionId){ }
    private record PendingRelocation(String id,String functionId,Buffer section,long offset,String target,String kind,BigInteger addend,String anchor,String pair,boolean signed){ }

    private R8NativeObjectMetadata(R8EvidenceStore store,R8Lowering.Result lowering,R8DirectEncoder.Result encoded,R8Budget.Profile budget,
                                   Map<String,Object> abiProfile,String prefix,R8SymbolJson.Checkpoint checkpoint){
        this.store=Objects.requireNonNull(store);this.lowering=Objects.requireNonNull(lowering);this.encoded=Objects.requireNonNull(encoded);this.budget=Objects.requireNonNull(budget);
        this.abiProfile=Map.copyOf(abiProfile);this.frameReservations=lowering.frameDemands();this.prefix=Objects.requireNonNull(prefix);this.checkpoint=Objects.requireNonNull(checkpoint);target=lowering.legal().graph().target();
    }

    static R8ObjectWriter.Metadata build(R8EvidenceStore store,R8Lowering.Result lowering,R8DirectEncoder.Result encoded,R8Budget.Profile budget,
                                         List<R8ObjectWriter.SymbolInput> actualSymbols,Map<String,R8FrameMetadata.LanguagePlan> language,
                                         Map<String,Object> abiProfile,String prefix,R8SymbolJson.Checkpoint checkpoint){
        return new R8NativeObjectMetadata(store,lowering,encoded,budget,abiProfile,prefix,checkpoint).build(actualSymbols,language);
    }
    private static AicException invalid(String detail){return new AicException("E_OBJECT",detail);}
    private static void require(boolean b,String detail){if(!b)throw invalid(detail);}
    private String id(String part){return prefix+"-"+part+"-"+ordinal++;}
    private static String stable(String subject){return Archive.sha256(subject.getBytes(StandardCharsets.UTF_8));}
    private ContentRef evidence(String part,Object value){checkpoint.check();return store.putBytes(id(part),"application/json",Json.canonicalBytes(value,budget.cap("per_file_bytes"),Math.toIntExact(budget.cap("parse_depth")),checkpoint::check));}
    private String payloadId(Buffer b){return prefix+"-payload-"+b.id;}
    private boolean windows(){return target==Target.T_WX||target==Target.T_WA;}
    private boolean macho(){return target==Target.T_MX||target==Target.T_MA;}

    private Group codeGroup(Function function){
        for(var section:encoded.sections())if(section.plan().id().equals(function.sectionId()))return R8ObjectWriter.group(store.readJson(section.plan().planRef()).get("group_binding"));
        throw invalid("Actual function source section plan is absent");
    }
    private Buffer buffer(Function function,String role){
        Group original=codeGroup(function),group=original;String name,segment=null,kind;long alignment;
        if(windows()){
            name=role.equals("pdata")?".pdata":".xdata";kind="UNWIND";alignment=4;
            if(original!=null){group=new Group(original.id(),"ASSOCIATIVE",original.keySymbolId(),function.sectionId());name+="$AIC"+stable(function.sectionId()).substring(0,12);}
        }else if(macho()){
            segment="__TEXT";name=role.equals("language")?"__gcc_except_tab":"__eh_frame";kind=role.equals("language")?"EXCEPTION":"UNWIND";alignment=8;group=null;
        }else{
            name=role.equals("language")?".gcc_except_table":".eh_frame";kind=role.equals("language")?"EXCEPTION":"UNWIND";alignment=8;
            if(group!=null)name+=".aic."+stable(group.id()).substring(0,12);
        }
        String key=target.id+"/"+role+"/"+(group==null?"none":group.id()+"/"+Objects.toString(group.parentSectionId(),""));
        Buffer existing=buffers.get(key);if(existing!=null)return existing;
        String sectionId="meta-"+stable(key);long maximum=store.payloadCapacity(prefix+"-payload-"+sectionId,MEDIA);
        if(windows()&&group!=null){
            String keyId="meta-group-key-"+stable(key),keyName="aic_meta_key_"+stable(key);
            Symbol keySymbol=new Symbol(keyId,keyName,"LOCAL","DEFAULT","NOTYPE","SECTION",sectionId,0,0,1,null,null,Json.obj("native_metadata_role","associative-group-key","frame_plan_id",function.plan().id()));
            require(generatedSymbols.putIfAbsent(keyId,new PendingSymbol(keySymbol,function.id()))==null,"Duplicate metadata group key symbol");group=new Group(group.id(),group.selection(),keyId,group.parentSectionId());
        }
        Buffer result=new Buffer(sectionId,name,segment,kind,alignment,maximum,group);buffers.put(key,result);return result;
    }
    private Extent append(Function function,Buffer section,byte[] bytes,long alignment){
        checkpoint.check();long offset=section.append(bytes,alignment,function.id());Extent extent=new Extent(section,offset,bytes.length);functionMetadata.computeIfAbsent(function.id(),unused->new ArrayList<>()).add(extent);return extent;
    }
    private String symbol(Function fn,String role,String section,long offset,long size,long alignment,String kind){
        String id="meta-symbol-"+stable(target.id+"/"+fn.id()+"/"+role+"/"+section+"/"+offset);String name="aic_meta_"+id.substring("meta-symbol-".length());
        Symbol actual=new Symbol(id,name,"LOCAL","DEFAULT",kind,"SECTION",section,offset,size,alignment,null,null,Json.obj("native_metadata_role",role,"frame_plan_id",fn.plan().id()));
        PendingSymbol old=generatedSymbols.putIfAbsent(id,new PendingSymbol(actual,fn.id()));require(old==null||old.symbol().equals(actual),"Generated metadata symbol has conflicting actual source");return id;
    }
    private void fix(Function function,Buffer section,long offset,String targetSymbol,String kind,BigInteger addend,String anchor,String pair,boolean signed){
        require(offset>=0&&offset<=section.bytes.size()-4,"Actual native metadata pointer field outside produced section");
        pendingRelocations.add(new PendingRelocation(id("metadata-reloc"),function.id(),section,offset,targetSymbol,kind,addend,anchor,pair,signed));
    }
    private String functionOffset(Function function,long relative){
        require(relative>=0&&relative<=function.size(),"Native unwind relocates outside actual function extent");
        if(relative==0)return function.symbolId();
        long actual=Math.addExact(function.offset(),relative);boolean boundary=relative==function.size()||lowering.machine().placement().instructionSites().values().stream().anyMatch(site->site.sectionId().equals(function.sectionId())&&site.offset()==actual);
        require(boundary,"Native frame fragment does not start at actual instruction boundary");
        return symbol(function,"function-offset-"+relative,function.sectionId(),actual,0,1,"NOTYPE");
    }
    private void dwarf(Function function){
        Buffer frameBuffer=buffer(function,"frame"),languageBuffer=function.handler()==null?null:buffer(function,"language");
        R8DwarfFrame.Encoded actual=R8DwarfFrame.encode(function,checkpoint,frameBuffer.remaining(8),languageBuffer==null?0:languageBuffer.remaining(8));Extent frame=append(function,frameBuffer,actual.frame(),8);String languageId=null;
        if(actual.language()!=null){require(languageBuffer!=null,"Actual language data has no admitted metadata buffer");Extent lsda=append(function,languageBuffer,actual.language(),8);languageId=symbol(function,"language",lsda.section().id,lsda.offset(),lsda.size(),8,"OBJECT");}
        for(R8DwarfFrame.Field field:actual.fields()){
            String targetSymbol=switch(field.role()){
                case "FUNCTION"->function.symbolId();case "PERSONALITY"->{require(function.handler()!=null,"CFI personality lacks actual typed handler");yield function.handler().symbolId();}
                case "LANGUAGE"->{require(languageId!=null,"CFI LSDA pointer lacks actual typed metadata table");yield languageId;}
                case "FIELD_ANCHOR"->symbol(function,"cfi-field-anchor",frame.section().id,Math.addExact(frame.offset(),field.offset()),0,1,"NOTYPE");
                default->throw invalid("Unknown CFI relocation source role");
            };
            String pair=field.pairGroup()==null?null:"meta-pair-"+stable(function.id()+"/"+field.pairGroup());
            fix(function,frame.section(),Math.addExact(frame.offset(),field.offset()),targetSymbol,field.kind(),field.addend(),field.pcAnchor(),pair,true);
        }
    }
    private void windows(Function function){
        Buffer xdataBuffer=buffer(function,"xdata"),pdataBuffer=buffer(function,"pdata");
        List<R8FrameMetadata.WindowsFragment> fragments=R8WindowsUnwind.windows(function,checkpoint,xdataBuffer.remaining(4),pdataBuffer.remaining(4));require(!fragments.isEmpty(),"Actual Windows function produced no unwind record");
        List<String> xdataSymbols=new ArrayList<>();List<Extent> xdata=new ArrayList<>(),pdata=new ArrayList<>();long previous=0;
        for(int i=0;i<fragments.size();i++){
            var fragment=fragments.get(i);require(fragment.offset()==previous&&fragment.size()<=function.size()-previous,"Native Windows fragment range has a gap, overlap or exterior extent");previous+=fragment.size();
            Extent x=append(function,xdataBuffer,fragment.xdata(),4),p=append(function,pdataBuffer,fragment.pdata(),4);xdata.add(x);pdata.add(p);
            xdataSymbols.add(symbol(function,"windows-xdata-"+i,x.section().id,x.offset(),x.size(),4,"OBJECT"));
        }
        require(previous==function.size(),"Native Windows unwind fragments do not cover actual function code");
        String kind=target==Target.T_WX?"IMAGE_REL_AMD64_ADDR32NB":"IMAGE_REL_ARM64_ADDR32NB";
        for(int i=0;i<fragments.size();i++){
            var fragment=fragments.get(i);windowsFields(function,fragment.xdataFields(),xdata.get(i),xdataSymbols,kind);windowsFields(function,fragment.pdataFields(),pdata.get(i),xdataSymbols,kind);
        }
    }
    private void windowsFields(Function function,List<R8FrameMetadata.WindowsField> fields,Extent extent,List<String> xdataSymbols,String kind){
        for(var field:fields){
            require(field.offset()<=extent.size()-4,"Native Windows metadata relocation outside exact record");String targetSymbol=switch(field.role()){
                case "FUNCTION_OFFSET"->functionOffset(function,field.functionOffset());
                case "XDATA_FRAGMENT"->{require(field.fragmentIndex()<xdataSymbols.size(),"Native unwind chain xdata target missing");yield xdataSymbols.get(field.fragmentIndex());}
                case "HANDLER"->{require(function.handler()!=null,"Actual Windows unwind handler target not admitted");yield function.handler().symbolId();}
                default->throw invalid("Native Windows relocation field has unknown target role");
            };fix(function,extent.section(),Math.addExact(extent.offset(),field.offset()),targetSymbol,kind,BigInteger.ZERO,"ABSOLUTE",null,false);
        }
    }
    private Map<String,Object> intent(PendingRelocation pending){
        BigInteger min=pending.signed()?BigInteger.ONE.shiftLeft(31).negate():BigInteger.ZERO,max=pending.signed()?BigInteger.ONE.shiftLeft(31).subtract(BigInteger.ONE):BigInteger.ONE.shiftLeft(32).subtract(BigInteger.ONE);
        return Json.obj("id",pending.id(),"kind",pending.kind(),"target_symbol_id",pending.target(),"section_id",pending.section().id,"offset",Long.toString(pending.offset()),"bitfield",List.of(Json.obj("byte_offset","0","bit_offset","0","width","32","value_lsb","0")),"width","32","signedness",pending.signed()?"SIGNED":"UNSIGNED","addend",pending.addend().toString(),"pc_anchor",Json.obj("kind",pending.anchor(),"anchor_id",R8EvidenceStore.na("Exact typed metadata field anchor"),"bias","0"),"range",Json.obj("min",min.toString(),"max",max.toString()),"alignment","1","pair_group",pending.pair()==null?R8EvidenceStore.na("No metadata relocation pair"):R8EvidenceStore.known(pending.pair()),"relaxation_allowed",false);
    }

    private ContentRef retainFrameRecord(Function function,ContentRef metadataProof){
        ContentRef reservation=frameReservations.get(function.id());require(reservation!=null,"Actual frame reservation evidence absent");store.verifyPresent(reservation);
        Map<String,Object> reserve=store.readJson(reservation);require(function.id().equals(reserve.get("function_id"))&&function.plan().id().equals(reserve.get("frame_plan_id"))&&"NATIVE_FRAME_RESOURCE_PLAN".equals(reserve.get("kind"))&&"ADMITTED_PLAN".equals(reserve.get("state"))&&"NOT_RUN".equals(reserve.get("native_runtime_reservation"))&&R8Budget.unsigned(reserve.get("planned_stack_bytes"))==function.plan().nativeBytes()&&R8Budget.unsigned(reserve.get("admitted_stack_bound_bytes"))>=function.plan().nativeBytes(),"Actual frame resource plan does not bind the compiled frame");
        ContentRef reservationSource=ContentRef.read(reserve.get("resource_ledger_ref"));store.verifyPresent(reservationSource);
        Map<String,R8AbiFramePlan.EncodedEvent> expected=new LinkedHashMap<>();Map<String,ContentRef> shared=new LinkedHashMap<>();
        List<R8AbiFramePlan.EncodedEvent> prologue=encodedEvents(function,function.prologue(),expected,shared);
        List<R8AbiFramePlan.EncodedEpilogue> exits=new ArrayList<>();for(var exit:function.epilogues())exits.add(new R8AbiFramePlan.EncodedEpilogue(exit.label(),encodedEvents(function,exit.events(),expected,shared)));
        R8AbiFramePlan.EncoderAuthority authority=new R8AbiFramePlan.EncoderAuthority(){
            @Override public void requireInstruction(R8AbiFramePlan.Plan plan,R8AbiFramePlan.Event event,R8AbiFramePlan.EncodedEvent actual){require(plan==function.plan()&&actual.equals(expected.get(event.id())),"D09 frame record observed instruction does not match actual placed frame event");}
            @Override public void requireFunction(R8AbiFramePlan.Plan plan,long size,List<R8AbiFramePlan.EncodedEvent> p,List<R8AbiFramePlan.EncodedEpilogue> e,List<ContentRef> unwind){require(plan==function.plan()&&size==function.size()&&p.equals(prologue)&&e.equals(exits)&&unwind.equals(List.of(metadataProof)),"D09 frame record function or actual generated unwind evidence differs");}
        };
        Map<String,Object> body=R8AbiFramePlan.bindEncoded(function.plan(),function.size(),prologue,exits,reservation,List.of(metadataProof),authority,store);
        LinkedHashSet<ContentRef> parents=new LinkedHashSet<>(shared.values());parents.add(reservation);parents.add(metadataProof);parents.add(reservationSource);
        for(String artifactId:List.of(function.plan().request().logicalCleanupPlanRef(),function.plan().request().continuationRef()))parents.add(actualArtifact(artifactId));
        if(function.plan().probe().helperRef()!=null)parents.add(actualArtifact(function.plan().probe().helperRef()));
        R8AbiEvidence.verifyEvidenceParents("FrameRecord",body,List.copyOf(parents));ContentRef record=store.putJson(id("frame-record"),R8AbiEvidence.SCHEMA,"FrameRecord",body);
        frameParentRecords.put(function.id(),evidence("frame-record-parents",Json.obj("frame_record_ref",record.wire(),"actual_parent_refs",parents.stream().map(ContentRef::wire).toList())));return record;
    }
    private ContentRef actualArtifact(String id){for(ContentRef ref:store.references())if(ref.present()&&id.equals(ref.artifactId())){store.verifyPresent(ref);return ref;}throw invalid("Native frame evidence lacks actual artifact "+id);}
    private List<R8AbiFramePlan.EncodedEvent> encodedEvents(Function function,List<R8FrameMetadata.PlacedEvent> events,Map<String,R8AbiFramePlan.EncodedEvent> expected,Map<String,ContentRef> shared){
        List<R8AbiFramePlan.EncodedEvent> result=new ArrayList<>();var section=encoded.sections().stream().filter(s->s.plan().id().equals(function.sectionId())).findFirst().orElseThrow(()->invalid("Actual frame code section absent"));
        byte[] actual=codeSections.computeIfAbsent(function.sectionId(),unused->store.readVerified(section.payload()));
        for(var event:events){
            checkpoint.check();long start=Math.addExact(function.offset(),event.offset()),end=Math.addExact(start,event.length());require(end<=actual.length,"Actual encoded frame event slice outside section");
            List<String> ids=event.instructions().stream().map(i->i.id()).toList();String key=start+"/"+end+"/"+ids;
            ContentRef proof=shared.get(key);if(proof==null){byte[] slice=Arrays.copyOfRange(actual,Math.toIntExact(start),Math.toIntExact(end));proof=evidence("frame-instructions",Json.obj("machine_bytes_ref",encoded.manifestRef().wire(),"section_payload_ref",section.payload().wire(),"actual_instruction_ids",ids,"section_offset",Long.toString(start),"length",Long.toString(event.length()),"slice_sha256",Archive.sha256(slice)));shared.put(key,proof);}
            var ref=new R8AbiFramePlan.EncodedEvent(event.event().id(),ids.get(ids.size()-1),event.end(),proof);require(expected.putIfAbsent(event.event().id(),ref)==null,"Duplicate actual encoded frame event");result.add(ref);
        }return List.copyOf(result);
    }

    private R8ObjectWriter.Metadata build(List<R8ObjectWriter.SymbolInput> actualSymbols,Map<String,R8FrameMetadata.LanguagePlan> language){
        checkpoint.check();store.checkpointGuarded();require(frameReservations.keySet().equals(lowering.frames().keySet()),"Actual frame reservation population differs from planned native functions");
        List<Function> functions=R8FrameMetadata.bind(store,lowering,actualSymbols,language,budget,checkpoint);
        for(Function function:functions){checkpoint.check();if(windows())windows(function);else dwarf(function);}
        List<R8ObjectWriter.Material> sections=new ArrayList<>();
        for(Buffer buffer:buffers.values()){
            checkpoint.check();byte[] bytes=buffer.bytes.toByteArray();store.requirePayloadCapacity(payloadId(buffer),MEDIA,bytes.length);buffer.payload=store.putBytes(payloadId(buffer),MEDIA,bytes);
            ContentRef permission=evidence("metadata-permissions",R8ObjectWriter.permissions(Set.of("READ")));
            ContentRef sourceMap=evidence("metadata-source-map",Json.obj("section_id",buffer.id,"machine_byte_sections_ref",encoded.manifestRef().wire(),"ranges",buffer.ranges.stream().map(R8DirectEncoder.Range::wire).toList()));
            ContentRef plan=evidence("metadata-section-plan",R8ObjectWriter.sectionPlan(buffer.id,buffer.name,buffer.segment,buffer.kind,buffer.alignment,bytes.length,permission,buffer.payload,buffer.group,Map.of(),buffer.order,macho()?"MACH_OBJECT_ADDRESS":"SECTION_RELATIVE"));
            sections.add(new R8ObjectWriter.Material(plan,permission,buffer.payload,bytes.length,buffer.ranges,sourceMap));
        }
        Map<String,ContentRef> producerProofs=new LinkedHashMap<>();
        for(Function function:functions){
            checkpoint.check();List<Extent> extents=functionMetadata.get(function.id());require(extents!=null&&!extents.isEmpty(),"Actual frame metadata extent absent");
            ContentRef proof=evidence("native-frame-metadata",Json.obj("frame_plan_id",function.plan().id(),"function_id",function.id(),"actual_function_symbol_id",function.symbolId(),"machine_byte_sections_ref",encoded.manifestRef().wire(),"frame_evidence_ref",lowering.machine().frameEvidence().wire(),"actual_code_section_id",function.sectionId(),"actual_code_offset",Long.toString(function.offset()),"actual_code_size",Long.toString(function.size()),"unwind_kind",function.plan().unwind().name(),"metadata_extents",extents.stream().map(e->Json.obj("section_id",e.section().id,"payload_ref",e.section().payload.wire(),"offset",Long.toString(e.offset()),"size",Long.toString(e.size()))).toList(),"actual_relocations",pendingRelocations.stream().filter(r->r.functionId().equals(function.id())).map(this::intent).toList(),"language_plan_ref",function.handler()==null?ContentRef.notCreated("Ordinary native frame").wire():function.handler().proof().wire()));
            producerProofs.put(function.id(),proof);frameRecords.put(function.id(),retainFrameRecord(function,proof));
        }
        List<R8ObjectWriter.SymbolInput> symbols=new ArrayList<>();ContentRef none=ContentRef.notCreated("Defined native metadata symbol has no external dependency");
        for(PendingSymbol pending:generatedSymbols.values()){
            ContentRef source=producerProofs.get(pending.functionId());Symbol symbol=pending.symbol();ContentRef plan=evidence("metadata-symbol-plan",R8ObjectWriter.symbolPlan(symbol,source,abiProfile,none,none,true));
            symbols.add(new R8ObjectWriter.SymbolInput(symbol,plan,source,abiProfile,none,none,true));
        }
        List<R8ObjectWriter.MetadataRelocation> relocations=new ArrayList<>();for(PendingRelocation pending:pendingRelocations)relocations.add(new R8ObjectWriter.MetadataRelocation(intent(pending),"D14_NATIVE_FRAME_METADATA",producerProofs.get(pending.functionId())));
        ContentRef proof=evidence("native-metadata-population",Json.obj("machine_byte_sections_ref",encoded.manifestRef().wire(),"actual_frame_source_ref",lowering.machine().frameEvidence().wire(),"frame_producer_refs",producerProofs.values().stream().map(ContentRef::wire).toList(),"frame_records",frameRecords.values().stream().map(ContentRef::wire).toList(),"frame_parent_records",frameParentRecords.values().stream().map(ContentRef::wire).toList(),"metadata_section_plan_refs",sections.stream().map(s->s.planRef().wire()).toList(),"metadata_symbol_plan_refs",symbols.stream().map(s->s.planRef().wire()).toList(),"metadata_relocation_intents",relocations.stream().map(R8ObjectWriter.MetadataRelocation::intent).toList()));
        return new R8ObjectWriter.Metadata(sections,symbols,relocations,frameRecords,frameParentRecords,proof);
    }
}
