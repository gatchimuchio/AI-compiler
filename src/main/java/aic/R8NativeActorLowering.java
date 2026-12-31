package aic;

import aic.R8MachineIR.*;
import aic.R8NativeGuardLowering.NativeContext;
import aic.R8NativeGuardLowering.StepSlot;
import aic.R8NativeSelector.Admission;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.*;
import static aic.R8NativeGuardLowering.*;

/** Actual current worker/actor binding and retained semantic occurrence append for native MIR. */
final class R8NativeActorLowering {
    static final String ASSET="DP12_NativeActorOutcomeBindingsSupplement.json";
    static final String WORKER_CONTEXT="WorkerContext",WORKER="NativeWorkerBinding",ACTOR="NativeActorBinding",BINDING="NativeOccurrenceBinding",OUTCOMES="NativeOutcomeDirectory",OUTCOME="NativeOutcomeObservation";
    private static final String STEP="StepOccurrenceRecord",DENIAL="DenialCellRecord",LEDGER="LedgerDirectoryPrefix";
    private static final long RUNNING=3,PREPARED=1,STARTED=2,KNOWN=3,UNKNOWN=4,NOT_STARTED=5;
    private static final class Geometry {
        final Map<String,Integer> strides=new LinkedHashMap<>();final Map<String,Map<String,Long>> offsets=new LinkedHashMap<>();final Map<String,Long> outcomes=new LinkedHashMap<>();
        Geometry(){Map<String,Object> root=R8Product.current().objectAsset(ASSET),correction=Json.object(root.get("correction"));if(number(correction.get("existing_context_prefix_bytes"))!=112||number(correction.get("actors_context_offset"))!=80||number(correction.get("outcomes_context_offset"))!=96||number(correction.get("existing_occurrence_prefix_bytes"))!=96||number(correction.get("existing_ledger_prefix_bytes"))!=152||number(correction.get("existing_geometry_record_count"))!=37||number(correction.get("existing_memory_directory_table_count"))!=19)throw defect("Actor occurrence supplement changes adopted layout");
            for(Object raw:Json.array(correction.get("records"))){Map<String,Object> row=Json.object(raw);String id=Json.text(row.get("id"));int stride=number(row.get("stride_bytes"));if(number(row.get("alignment_bytes"))!=8||stride%8!=0||strides.putIfAbsent(id,stride)!=null)throw defect("Invalid protected actor geometry");Map<String,Long> fields=new LinkedHashMap<>();long expected=0;
                for(Object value:Json.array(row.get("fields"))){Map<String,Object> f=Json.object(value);long off=number(f.get("offset_bytes"));int width=number(f.get("width_bytes"));String name=Json.text(f.get("name"));if(off!=expected||(width!=8&&!(id.equals(BINDING)&&off==0&&width==96))||fields.putIfAbsent(name,off)!=null)throw defect("Invalid actor/outcome field offsets");expected+=width;}
                if(expected!=stride)throw defect("Incomplete actor/outcome geometry");offsets.put(id,Map.copyOf(fields));
            }
            if(!strides.equals(Map.of(WORKER_CONTEXT,160,WORKER,128,ACTOR,112,BINDING,128,OUTCOMES,120,OUTCOME,152)))throw defect("Actor/outcome record population differs");Map<String,Object> enumRows=Json.object(correction.get("outcome_codes"));enumRows.forEach((k,v)->outcomes.put(k,(long)number(v)));if(!outcomes.equals(Map.of("COMPLETED",1L,"PHI_STAGED",2L,"TRAPPED",3L,"UNKNOWN",4L,"BLOCKED",5L,"NOT_STARTED",6L)))throw defect("Unknown native outcome encoding");
        }
    }
    private static final class Holder {static final Geometry GEOMETRY=new Geometry();}
    static int stride(String kind){Integer value=Holder.GEOMETRY.strides.get(kind);if(value==null)throw defect("Missing actor/outcome geometry "+kind);return value;}
    static long offset(String kind,String name){Long value=Holder.GEOMETRY.offsets.getOrDefault(kind,Map.of()).get(name);if(value==null)throw defect("Missing actor/outcome field "+kind+"/"+name);return value;}
    private static int number(Object value){return Integer.parseInt(value.toString());}
    private static long magic(String value){return ByteBuffer.wrap(value.getBytes(StandardCharsets.US_ASCII)).order(ByteOrder.LITTLE_ENDIAN).getLong();}
    private static AicException defect(String text){return new AicException("E_LOWERING",text);}
    private static Reg get(R8WordBuilder b,Reg row,String kind,String name){return loadWord(b,row,offset(kind,name));}
    private static void set(R8WordBuilder b,Reg row,String kind,String name,Reg value){b.storeWord(row,offset(kind,name),value);}
    private static void expected(R8WordBuilder b,Reg row,String kind,String name,long value,Label bad){constant(b,get(b,row,kind,name),value,bad);}
    static final class Catalog {
        record SiteEntry(R8ModuleResolver.ModuleKey module,R8LegalIR.Result legal,R8LegalIR.Operation operation,long numericId){}
        private final R8ModuleResolver.ResolvedGraph resolved;private final List<R8LegalIR.Result> legalizations;private final List<SiteEntry> entries;private final Map<R8LegalIR.Operation,SiteEntry> sites=new IdentityHashMap<>();private final Map<String,Long> diagnostics=new LinkedHashMap<>();
        Catalog(R8LegalIR.Result legal){this(null,List.of(legal));}
        Catalog(R8ModuleResolver.ResolvedGraph resolved,List<R8LegalIR.Result> legalizations){
            this.resolved=resolved;List<R8LegalIR.Result> ordered=new ArrayList<>();Map<R8TypedCore.Graph,R8LegalIR.Result> byGraph=new IdentityHashMap<>();for(var legal:legalizations)if(byGraph.putIfAbsent(legal.graph(),legal)!=null)throw defect("Repeated actual semantic catalog module legalization");Map<R8TypedCore.Graph,R8ModuleResolver.ModuleKey> modules=new IdentityHashMap<>();
            if(resolved==null){if(legalizations.size()!=1)throw defect("Standalone semantic-site catalog requires one actual module");ordered.add(legalizations.get(0));}
            else{for(var module:resolved.resolution().modules()){var legal=byGraph.get(module.graph());if(legal==null||modules.putIfAbsent(module.graph(),module.key())!=null)throw defect("Actual semantic catalog resolved module population differs");ordered.add(legal);}if(ordered.size()!=legalizations.size())throw defect("Unresolved module legalization in actual semantic catalog");}
            this.legalizations=List.copyOf(ordered);List<SiteEntry> population=new ArrayList<>();long index=1;for(var legal:ordered){Set<String> operationIds=new HashSet<>();for(R8LegalIR.Operation op:legal.operations()){if(op.charges().isEmpty()){if(op.node()!=null&&R8ServiceRegistry.selected(op.node())!=null&&!R8ServiceRegistry.managedVector(op.node()))throw defect("Actual service operation has no original semantic site");continue;}if(!legal.graph().moduleId().equals(op.source().module())||!operationIds.add(op.id()))throw defect("Duplicate or unrelated actual module semantic site");SiteEntry entry=new SiteEntry(modules.get(legal.graph()),legal,op,index++);if(sites.putIfAbsent(op,entry)!=null)throw defect("Repeated actual semantic operation object");population.add(entry);}}entries=List.copyOf(population);
            Set<String> codes=new TreeSet<>();Map<String,Object> schema=R8Product.current().objectAsset("AIC_1_0.strict.candidate.schema.json");for(Object code:Json.array(Json.object(Json.object(schema.get("$defs")).get("TrapKind")).get("enum")))codes.add(Json.text(code));
            for(String file:List.of("DP02_FinalDiagnosticMatrix.jsonl","DP03_FinalDiagnosticMatrix.jsonl","DP17_FinalDiagnosticMatrix.jsonl","DP22_FinalDiagnosticBindings.jsonl"))for(Map<String,Object> row:R8Product.current().linesAsset(file))for(String key:List.of("code","diagnostic_code"))if(row.get(key) instanceof String code)codes.add(code);
            // The DP20 actual gate reasons are bound to existing resource and permission diagnostics.
            codes.addAll(List.of("E_LIMIT","E_PERMISSION","E_ENFORCEMENT_UNAVAILABLE"));long n=1;for(String code:codes)diagnostics.put(code,n++);
        }
        R8ModuleResolver.ResolvedGraph resolved(){return resolved;}List<R8LegalIR.Result> legalizations(){return legalizations;}List<SiteEntry> entries(){return entries;}
        SiteEntry entry(R8LegalIR.Operation op){SiteEntry actual=sites.get(op);if(actual==null)throw defect("Actual admitted operation absent from immutable semantic site catalog");return actual;}
        long site(R8LegalIR.Operation op){return entry(op).numericId();}
        List<SiteEntry> serviceEntries(){return entries.stream().filter(s->s.operation().node()!=null&&R8ServiceRegistry.selected(s.operation().node())!=null&&!R8ServiceRegistry.managedVector(s.operation().node())).toList();}
        long diagnostic(String code){if(code==null)return 0;Long n=diagnostics.get(code);if(n==null)throw defect("Native occurrence diagnostic outside adopted catalog: "+code);return n;}
        Map<String,Object> wire(){List<Map<String,Object>> rows=new ArrayList<>();for(SiteEntry site:entries){var op=site.operation();Map<String,Object> row=new LinkedHashMap<>(Json.obj("numeric_id",Long.toString(site.numericId()),"operation_id",op.id(),"source",op.source().wire(),"charges",op.charges().stream().map(R8LegalIR.Charge::wire).toList()));if(resolved!=null){row.put("module_key",site.module().wire());row.put("actual_legal_ir_ref",site.legal().ref().wire());}rows.add(row);}Map<String,Object> result=new LinkedHashMap<>(Json.obj("kind","NativeSemanticSiteCatalog","sites",rows,"diagnostics",diagnostics.entrySet().stream().map(e->Json.obj("numeric_id",Long.toString(e.getValue()),"code",e.getKey())).toList()));if(resolved!=null){result.put("resolved_graph_ref",resolved.graphRef().wire());List<Map<String,Object>> modules=new ArrayList<>();for(int i=0;i<legalizations.size();i++)modules.add(Json.obj("module_key",resolved.resolution().modules().get(i).key().wire(),"actual_legal_ir_ref",legalizations.get(i).ref().wire(),"actual_charge_map_ref",legalizations.get(i).chargeMap().wire()));result.put("actual_modules",modules);}return result;}
    }
    private record Table(Reg base,Reg count,Reg extent,Reg charge,int stride){ }
    private record Current(Reg ledger,Reg workerRoot,Reg worker,Reg actor,Reg workerId,Reg workerGen,Reg actorId,Reg actorGen,Reg denialOrdinal,Reg denialCell,Reg depthOrdinal,Table occurrences,Reg outcomes){ }
    private record Ring(Reg header,Table table,Reg next,Reg retained,Reg receipt){ }
    private record Reservation(Reg id,Reg sequence,Reg row){ }
    private final Catalog catalog;
    R8NativeActorLowering(Catalog catalog){this.catalog=Objects.requireNonNull(catalog);}
    Catalog catalog(){return catalog;}
    record ActorScope(Reg actor,Reg generation,Reg scope,Reg worker,Reg workerGeneration){}
    ActorScope scope(R8WordBuilder b,NativeContext context,Label invalid){Current c=current(b,context,invalid);Reg scope=get(b,c.actor(),ACTOR,"actor_scope");nonzero(b,scope,invalid);return new ActorScope(c.actorId(),c.actorGen(),scope,c.workerId(),c.workerGen());}
    /** Existing adopted current actor and depth rows for the guarded private-frame boundary.
     * This attachment only observes the independently admitted actor/worker identities. */
    record PrivateFrameRows(Reg ledger,Reg actorRow,Reg actor,Reg actorGeneration,Reg activeScope,Reg worker,Reg workerGeneration,Reg depthRow,Reg occurrenceCapacity){}
    static PrivateFrameRows privateFrameRows(R8WordBuilder b,NativeContext context,Label invalid){
        Current c=current(b,context,invalid);String kind="FrameDepthRecord";
        R8NativeGuardLowering.Table table=descriptor(b,field(b,c.ledger(),LEDGER,"depth_table"),kind,21,invalid);
        equal(b,table.capacity(),field(b,c.ledger(),LEDGER,"depth_capacity"),invalid);Reg row=rowWithinCapacity(b,table,c.depthOrdinal(),invalid);
        equal(b,field(b,row,kind,"worker_id"),c.workerId(),invalid);equal(b,field(b,row,kind,"worker_generation"),c.workerGen(),invalid);
        equal(b,row,frameDepth(b,c.ledger(),c.workerId(),c.workerGen(),invalid),invalid);
        Reg current=field(b,row,kind,"current_depth"),reserved=field(b,row,kind,"reserved_depth"),held=field(b,row,kind,"unknown_hold");
        atMost(b,checkedAdd(b,checkedAdd(b,current,reserved,invalid),held,invalid),field(b,row,kind,"limit"),invalid);
        atMost(b,checkedAdd(b,current,reserved,invalid),c.occurrences().count(),invalid);
        return new PrivateFrameRows(c.ledger(),c.actor(),c.actorId(),c.actorGen(),get(b,c.actor(),ACTOR,"actor_scope"),c.workerId(),c.workerGen(),row,c.occurrences().count());
    }
    static Reg privateFrameOccurrence(R8WordBuilder b,NativeContext context,Reg depth,Label invalid){
        Current c=current(b,context,invalid);nonzero(b,depth,invalid);atMost(b,depth,c.occurrences().count(),invalid);return slotAtDepth(b,c,depth,invalid);
    }
    /** The actual admitted current worker, dispatch actor and active native semantic frame. The OS token is an opaque registered identity, never a raw user-supplied pthread value. */
    record IdentityCurrent(Reg runtimeInstance,Reg runLedgerIdentity,Reg ledgerGeneration,Reg authority,Reg processScope,
                           Reg workerId,Reg workerGeneration,Reg workerScope,Reg workerLifetime,Reg nativeThreadIdentity,Reg workerAdmission,
                           Reg actorId,Reg actorGeneration,Reg actorScope,Reg actorLifecycle,Reg frameDepth,Reg frameSlot,Reg occurrenceSequence,Reg admissionOrdinal){}
    static IdentityCurrent currentIdentity(R8WordBuilder b,NativeContext context,Label invalid){
        Current c=current(b,context,invalid);Reg depth=actualDepth(b,c,invalid),slot=slotAtDepth(b,c,depth,invalid);
        expectedField(b,slot,STEP,"evidence_state",STARTED,invalid);return identityCurrent(b,context,c,depth,slot,invalid);
    }
    /** Cleanup of a known original source trap keeps the already settled observation and never restarts it. */
    static IdentityCurrent cleanupIdentity(R8WordBuilder b,NativeContext context,Label invalid){
        Current c=current(b,context,invalid);Reg depth=actualDepth(b,c,invalid),slot=slotAtDepth(b,c,depth,invalid);
        Reg state=field(b,slot,STEP,"evidence_state");Label started=b.label("cleanup-original-source-started"),done=b.label("cleanup-original-source-observed");
        b.branchZero(not(b,eq(b,state,b.literal(STARTED))),started);
        constant(b,state,KNOWN,invalid);nonzero(b,field(b,slot,STEP,"observation_id"),invalid);
        Reg gate=ledgerLock(b,c.ledger());Label bad=b.label("cleanup-original-observation-invalid");acquire(b,gate);expectedField(b,slot,STEP,"evidence_state",KNOWN,bad);
        prior(b,c,ring(b,c,bad),slot,bad);release(b,gate);b.jump(done);b.mark(bad);release(b,gate);b.jump(invalid);b.mark(started);b.mark(done);
        return identityCurrent(b,context,c,depth,slot,invalid);
    }
    private static IdentityCurrent identityCurrent(R8WordBuilder b,NativeContext context,Current c,Reg depth,Reg slot,Label invalid){
        Reg seq=field(b,slot,STEP,"semantic_sequence"),ordinal=field(b,slot,STEP,"observed_admission_ordinal");nonzero(b,seq,invalid);nonzero(b,ordinal,invalid);
        return new IdentityCurrent(loadWord(b,context.context(),48),field(b,c.ledger(),LEDGER,"run_ledger_identity"),field(b,c.ledger(),LEDGER,"ledger_generation"),field(b,c.ledger(),LEDGER,"authority_id"),get(b,c.workerRoot(),WORKER_CONTEXT,"process_scope"),
                c.workerId(),c.workerGen(),get(b,c.worker(),WORKER,"worker_scope"),get(b,c.worker(),WORKER,"lifetime_id"),get(b,c.worker(),WORKER,"native_thread_identity"),get(b,c.worker(),WORKER,"admission_evidence_id"),
                c.actorId(),c.actorGen(),get(b,c.actor(),ACTOR,"actor_scope"),get(b,c.actor(),ACTOR,"lifecycle_evidence_id"),depth,field(b,slot,STEP,"slot_id"),seq,ordinal);
    }

    /** Scope retirement runs during closure, including trap paths whose original occurrence is already observed. */
    record ClosingIdentity(Reg runtimeInstance,Reg runLedger,Reg ledgerGeneration,Reg authority,Reg worker,Reg workerGeneration,Reg workerScope,Reg workerLifetime,Reg nativeIdentity,
                           Reg actor,Reg actorGeneration,Reg actorScope,Reg frameDepth,Reg frameSlot,Reg occurrenceOrdinal){}
    static ClosingIdentity closingIdentity(R8WordBuilder b,NativeContext context,boolean frame,Label invalid){
        Current c=current(b,context,invalid);Reg depth=b.literal(0),slotId=b.literal(0),ordinal=b.literal(0);
        if(frame){depth=actualDepth(b,c,invalid);Reg slot=slotAtDepth(b,c,depth,invalid);String k="StepOccurrenceRecord";Reg state=field(b,slot,k,"evidence_state");
            require(b,binary(b,"OR",eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_EVENT_OBSERVATION","STARTED"))),eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_EVENT_OBSERVATION","KNOWN")))),invalid);
            equal(b,field(b,slot,k,"owner_actor"),c.actorId(),invalid);equal(b,field(b,slot,k,"actor_generation"),c.actorGen(),invalid);slotId=field(b,slot,k,"slot_id");ordinal=field(b,slot,k,"observed_admission_ordinal");nonzero(b,ordinal,invalid);}
        return new ClosingIdentity(loadWord(b,context.context(),48),field(b,c.ledger(),LEDGER,"run_ledger_identity"),field(b,c.ledger(),LEDGER,"ledger_generation"),field(b,c.ledger(),LEDGER,"authority_id"),c.workerId(),c.workerGen(),get(b,c.worker(),WORKER,"worker_scope"),get(b,c.worker(),WORKER,"lifetime_id"),get(b,c.worker(),WORKER,"native_thread_identity"),c.actorId(),c.actorGen(),get(b,c.actor(),ACTOR,"actor_scope"),depth,slotId,ordinal);
    }
    record NativeActorIdentity(Reg actor,Reg generation,Reg scope,Reg ownerWorker,Reg ownerWorkerGeneration,Reg lifecycleEvidence){}
    /** Current worker's actual native-thread actor is resolved independently from the current logical task/actor. */
    static NativeActorIdentity nativeActorIdentity(R8WordBuilder b,NativeContext context,Reg actorId,Reg actorGeneration,Label invalid){
        Current c=current(b,context,invalid);Reg root=c.workerRoot();Table actors=table(b,get(b,root,WORKER_CONTEXT,"actor_base"),get(b,root,WORKER_CONTEXT,"actor_capacity"),get(b,root,WORKER_CONTEXT,"actor_extent"),get(b,root,WORKER_CONTEXT,"actor_charge_id"),stride(ACTOR),invalid);
        nonzero(b,actorId,invalid);nonzero(b,actorGeneration,invalid);Reg index=b.fresh("native-actor-index"),found=b.fresh("native-actor-registry-row");b.literal(index,0);b.literal(found,0);Label scan=b.label("native-actor-registry-scan"),next=b.label("native-actor-registry-next"),done=b.label("native-actor-registry-found");
        b.mark(scan);b.branchZero(ult(b,index,actors.count()),done);Reg actor=item(b,actors,index,invalid);b.branchZero(eq(b,get(b,actor,ACTOR,"actor_id"),actorId),next);b.branchZero(eq(b,get(b,actor,ACTOR,"actor_generation"),actorGeneration),next);constant(b,found,0,invalid);
        equal(b,get(b,actor,ACTOR,"owner_worker_id"),c.workerId(),invalid);equal(b,get(b,actor,ACTOR,"owner_worker_generation"),c.workerGen(),invalid);equal(b,get(b,actor,ACTOR,"actor_scope"),get(b,c.worker(),WORKER,"worker_scope"),invalid);expected(b,actor,ACTOR,"lifecycle_state",RUNNING,invalid);expected(b,actor,ACTOR,"reserved_zero",0,invalid);nonzero(b,get(b,actor,ACTOR,"lifecycle_evidence_id"),invalid);b.move(found,actor);
        b.mark(next);b.move(index,add(b,index,b.literal(1)));b.jump(scan);b.mark(done);nonzero(b,found,invalid);return new NativeActorIdentity(get(b,found,ACTOR,"actor_id"),get(b,found,ACTOR,"actor_generation"),get(b,found,ACTOR,"actor_scope"),get(b,found,ACTOR,"owner_worker_id"),get(b,found,ACTOR,"owner_worker_generation"),get(b,found,ACTOR,"lifecycle_evidence_id"));
    }
    /** Independently observe the admitted root-only worker and actor population before root lifecycle actions.
     * A populated additional binding requires its separate physical retirement proof. */
    static void verifyRootOnlyQuiescence(R8WordBuilder b,NativeContext context,Label unknown){
        Current current=current(b,context,unknown);var frame=privateFrameRows(b,context,unknown);
        for(String name:List.of("current_depth","reserved_depth","unknown_hold"))constant(b,field(b,frame.depthRow(),"FrameDepthRecord",name),0,unknown);
        Reg root=current.workerRoot();
        Table actors=table(b,get(b,root,WORKER_CONTEXT,"actor_base"),get(b,root,WORKER_CONTEXT,"actor_capacity"),
                get(b,root,WORKER_CONTEXT,"actor_extent"),get(b,root,WORKER_CONTEXT,"actor_charge_id"),stride(ACTOR),unknown);
        Table workers=table(b,get(b,root,WORKER_CONTEXT,"worker_base"),get(b,root,WORKER_CONTEXT,"worker_capacity"),
                get(b,root,WORKER_CONTEXT,"worker_extent"),get(b,root,WORKER_CONTEXT,"worker_charge_id"),stride(WORKER),unknown);
        onlyBinding(b,actors,ACTOR,"actor_id",current.actor(),current.actorId(),unknown);
        onlyBinding(b,workers,WORKER,"worker_id",current.worker(),current.workerId(),unknown);
    }
    private static void onlyBinding(R8WordBuilder b,Table table,String kind,String identity,Reg expected,Reg id,Label unknown){
        Reg index=b.literal(0),found=b.literal(0);
        Label loop=b.label("lifecycle-physical-binding-scan"),selected=b.label("lifecycle-current-binding"),
                next=b.label("lifecycle-binding-next"),done=b.label("lifecycle-binding-population-observed");
        b.mark(loop);b.branchZero(ult(b,index,table.count()),done);Reg row=item(b,table,index,unknown);
        b.branchZero(not(b,eq(b,row,expected)),selected);
        for(long offset=0;offset<table.stride();offset+=8)constant(b,loadWord(b,row,offset),0,unknown);
        b.jump(next);b.mark(selected);equal(b,get(b,row,kind,identity),id,unknown);expected(b,row,kind,"lifecycle_state",RUNNING,unknown);
        constant(b,found,0,unknown);b.literal(found,1);b.mark(next);b.move(index,checkedAdd(b,index,b.literal(1),unknown));b.jump(loop);
        b.mark(done);constant(b,found,1,unknown);
    }

    private static Table table(R8WordBuilder b,Reg base,Reg count,Reg extent,Reg charge,int stride,Label bad){
        nonzero(b,count,bad);pointer(b,base,8,bad);nonzero(b,charge,bad);equal(b,checkedMultiply(b,count,stride,bad),extent,bad);checkedAdd(b,base,extent,bad);return new Table(base,count,extent,charge,stride);
    }
    private static Reg item(R8WordBuilder b,Table table,Reg index,Label bad){require(b,ult(b,index,table.count()),bad);Reg off=checkedMultiply(b,index,table.stride(),bad);atMost(b,b.literal(table.stride()),checkedSubtract(b,table.extent(),off,bad),bad);Reg row=checkedAdd(b,table.base(),off,bad);b.pointer(row,"HEAP");return row;}
    private static void root(R8WordBuilder b,Reg base,String kind,long magic,NativeContext context,Reg ledger,Label bad){
        pointer(b,base,8,bad);expected(b,base,kind,"magic",magic,bad);expected(b,base,kind,"version",1,bad);expected(b,base,kind,"header_bytes",stride(kind),bad);equal(b,get(b,base,kind,"runtime_instance"),loadWord(b,context.context(),48),bad);equal(b,get(b,base,kind,"run_ledger_identity"),field(b,ledger,LEDGER,"run_ledger_identity"),bad);equal(b,get(b,base,kind,"ledger_generation"),field(b,ledger,LEDGER,"ledger_generation"),bad);equal(b,get(b,base,kind,"authority_id"),field(b,ledger,LEDGER,"authority_id"),bad);
    }
    private static Current current(R8WordBuilder b,NativeContext context,Label bad){
        Reg ledger=ledger(b,context,bad),directory=directory(b,context,bad),root=loadWord(b,context.context(),80);b.pointer(root,"HEAP");root(b,root,WORKER_CONTEXT,magic("AICACT1\0"),context,ledger,bad);
        equal(b,get(b,root,WORKER_CONTEXT,"process_scope"),field(b,directory,"MemoryDirectoryPrefix","process_scope"),bad);nonzero(b,get(b,root,WORKER_CONTEXT,"lifetime_evidence_id"),bad);
        Table workers=table(b,get(b,root,WORKER_CONTEXT,"worker_base"),get(b,root,WORKER_CONTEXT,"worker_capacity"),get(b,root,WORKER_CONTEXT,"worker_extent"),get(b,root,WORKER_CONTEXT,"worker_charge_id"),stride(WORKER),bad);
        Reg worker=item(b,workers,get(b,root,WORKER_CONTEXT,"current_worker_ordinal"),bad),wid=get(b,worker,WORKER,"worker_id"),wgen=get(b,worker,WORKER,"worker_generation");nonzero(b,wid,bad);nonzero(b,wgen,bad);equal(b,wid,get(b,root,WORKER_CONTEXT,"current_worker_id"),bad);equal(b,wgen,get(b,root,WORKER_CONTEXT,"current_worker_generation"),bad);
        expected(b,worker,WORKER,"lifecycle_state",RUNNING,bad);equal(b,get(b,worker,WORKER,"process_scope"),get(b,root,WORKER_CONTEXT,"process_scope"),bad);expected(b,worker,WORKER,"reserved_zero",0,bad);for(String name:List.of("lifetime_id","native_thread_identity","admission_evidence_id","worker_scope","charge_id"))nonzero(b,get(b,worker,WORKER,name),bad);
        Table actors=table(b,get(b,root,WORKER_CONTEXT,"actor_base"),get(b,root,WORKER_CONTEXT,"actor_capacity"),get(b,root,WORKER_CONTEXT,"actor_extent"),get(b,root,WORKER_CONTEXT,"actor_charge_id"),stride(ACTOR),bad);
        Reg actor=item(b,actors,get(b,worker,WORKER,"current_actor_ordinal"),bad),aid=get(b,actor,ACTOR,"actor_id"),agen=get(b,actor,ACTOR,"actor_generation");nonzero(b,aid,bad);nonzero(b,agen,bad);equal(b,aid,get(b,worker,WORKER,"current_actor_id"),bad);equal(b,agen,get(b,worker,WORKER,"current_actor_generation"),bad);equal(b,wid,get(b,actor,ACTOR,"owner_worker_id"),bad);equal(b,wgen,get(b,actor,ACTOR,"owner_worker_generation"),bad);expected(b,actor,ACTOR,"lifecycle_state",RUNNING,bad);expected(b,actor,ACTOR,"reserved_zero",0,bad);for(String name:List.of("actor_scope","lifecycle_evidence_id","actor_charge_id","next_semantic_sequence"))nonzero(b,get(b,actor,ACTOR,name),bad);
        Table occurrences=table(b,get(b,actor,ACTOR,"occurrence_base"),get(b,actor,ACTOR,"occurrence_capacity"),get(b,actor,ACTOR,"occurrence_extent"),get(b,actor,ACTOR,"occurrence_charge_id"),stride(BINDING),bad);atMost(b,occurrences.count(),b.literal(1024),bad);
        Reg denialOrdinal=get(b,worker,WORKER,"denial_ordinal"),denialDescriptor=field(b,ledger,LEDGER,"denial_cells");R8NativeGuardLowering.Table denials=descriptor(b,denialDescriptor,DENIAL,22,bad);equal(b,denials.capacity(),field(b,ledger,LEDGER,"denial_capacity"),bad);Reg denial=rowWithinCapacity(b,denials,denialOrdinal,bad);nonzero(b,field(b,denial,DENIAL,"slot_id"),bad);equal(b,field(b,denial,DENIAL,"slot_id"),get(b,worker,WORKER,"denial_slot_id"),bad);atMost(b,denialOrdinal,b.literal(0xff_ff_feL),bad);
        Reg outcomes=loadWord(b,context.context(),96);b.pointer(outcomes,"HEAP");root(b,outcomes,OUTCOMES,magic("AICOUT1\0"),context,ledger,bad);nonzero(b,get(b,outcomes,OUTCOMES,"drain_authority_id"),bad);
        return new Current(ledger,root,worker,actor,wid,wgen,aid,agen,denialOrdinal,denial,get(b,worker,WORKER,"frame_depth_ordinal"),occurrences,outcomes);
    }
    private static Reg actualDepth(R8WordBuilder b,Current c,Label bad){
        String name="FrameDepthRecord";R8NativeGuardLowering.Table table=descriptor(b,field(b,c.ledger(),LEDGER,"depth_table"),name,21,bad);equal(b,table.capacity(),field(b,c.ledger(),LEDGER,"depth_capacity"),bad);Reg depthRecord=rowWithinCapacity(b,table,c.depthOrdinal(),bad);equal(b,field(b,depthRecord,name,"worker_id"),c.workerId(),bad);equal(b,field(b,depthRecord,name,"worker_generation"),c.workerGen(),bad);Reg depth=field(b,depthRecord,name,"current_depth"),limit=field(b,depthRecord,name,"limit");nonzero(b,depth,bad);nonzero(b,limit,bad);atMost(b,limit,b.literal(1024),bad);atMost(b,depth,limit,bad);atMost(b,depth,c.occurrences().count(),bad);return depth;
    }
    private static Reg slotAtDepth(R8WordBuilder b,Current current,Reg depth,Label bad){Reg index=checkedSubtract(b,depth,b.literal(1),bad),slot=item(b,current.occurrences(),index,bad);verifySlot(b,current,slot,depth,bad);return slot;}
    private static void verifySlot(R8WordBuilder b,Current current,Reg slot,Reg depth,Label bad){
        pointer(b,slot,8,bad);equal(b,get(b,slot,BINDING,"frame_depth"),depth,bad);equal(b,get(b,slot,BINDING,"actor_id"),current.actorId(),bad);nonzero(b,field(b,slot,STEP,"slot_id"),bad);equal(b,field(b,slot,STEP,"charge_id"),current.occurrences().charge(),bad);equal(b,field(b,slot,STEP,"worker_id"),current.workerId(),bad);equal(b,field(b,slot,STEP,"worker_generation"),current.workerGen(),bad);
    }
    private static Reg verifyExistingSlot(R8WordBuilder b,Current c,Reg slot,Label bad){Reg relative=checkedSubtract(b,slot,c.occurrences().base(),bad);aligned(b,relative,stride(BINDING),bad);Reg index=binary(b,"LSHR",relative,b.literal(7));Reg actual=item(b,c.occurrences(),index,bad);equal(b,actual,slot,bad);verifySlot(b,c,actual,checkedAdd(b,index,b.literal(1),bad),bad);return actual;}
    private static Ring ring(R8WordBuilder b,Current c,Label bad){
        Reg root=c.outcomes();Table table=table(b,get(b,root,OUTCOMES,"base"),get(b,root,OUTCOMES,"capacity"),get(b,root,OUTCOMES,"extent"),get(b,root,OUTCOMES,"charge_id"),stride(OUTCOME),bad);
        constant(b,and(b,table.count(),sub(b,table.count(),b.literal(1))),0,bad);Reg next=get(b,root,OUTCOMES,"next_sequence"),retained=get(b,root,OUTCOMES,"retained_through"),receipt=get(b,root,OUTCOMES,"retention_receipt_id");nonzero(b,next,bad);require(b,ult(b,retained,next),bad);Reg used=checkedSubtract(b,checkedSubtract(b,next,b.literal(1),bad),retained,bad);atMost(b,used,table.count(),bad);
        Label none=b.label("outcome-no-ack"),ready=b.label("outcome-ack-ready");b.branchZero(retained,none);nonzero(b,receipt,bad);b.jump(ready);b.mark(none);constant(b,receipt,0,bad);b.mark(ready);return new Ring(root,table,next,retained,receipt);
    }
    private static Reg ringRow(R8WordBuilder b,Ring ring,Reg sequence,Label bad){nonzero(b,sequence,bad);return item(b,ring.table(),and(b,sub(b,sequence,b.literal(1)),sub(b,ring.table().count(),b.literal(1))),bad);}
    private static void prior(R8WordBuilder b,Current current,Ring ring,Reg slot,Label bad){
        Reg state=field(b,slot,STEP,"evidence_state"),seq=get(b,slot,BINDING,"reserved_outcome_sequence"),id=get(b,slot,BINDING,"reserved_outcome_id");require(b,binary(b,"OR",eq(b,state,b.literal(KNOWN)),eq(b,state,b.literal(NOT_STARTED))),bad);
        Label initial=b.label("occurrence-initial"),retained=b.label("occurrence-retained"),done=b.label("occurrence-prior-ready");b.branchZero(seq,initial);nonzero(b,id,bad);equal(b,field(b,slot,STEP,"observation_id"),id,bad);equal(b,field(b,slot,STEP,"owner_actor"),current.actorId(),bad);equal(b,field(b,slot,STEP,"actor_generation"),current.actorGen(),bad);require(b,ult(b,seq,ring.next()),bad);
        b.branchZero(ult(b,ring.retained(),seq),retained);Reg row=ringRow(b,ring,seq,bad);equal(b,get(b,row,OUTCOME,"sequence"),seq,bad);equal(b,get(b,row,OUTCOME,"outcome_id"),id,bad);equal(b,get(b,row,OUTCOME,"actor_id"),current.actorId(),bad);equal(b,get(b,row,OUTCOME,"actor_generation"),current.actorGen(),bad);equal(b,get(b,row,OUTCOME,"occurrence_slot_id"),field(b,slot,STEP,"slot_id"),bad);equal(b,get(b,row,OUTCOME,"evidence_state"),state,bad);b.jump(done);
        b.mark(retained);nonzero(b,ring.receipt(),bad);b.jump(done);
        b.mark(initial);constant(b,id,0,bad);constant(b,state,NOT_STARTED,bad);constant(b,field(b,slot,STEP,"observation_id"),0,bad);constant(b,field(b,slot,STEP,"observed_admission_ordinal"),0,bad);b.mark(done);
    }
    StepSlot step(R8WordBuilder b,NativeContext context,R8LegalIR.Operation operation,Label invalid){
        Current c=current(b,context,invalid);Reg depth=actualDepth(b,c,invalid),slot=slotAtDepth(b,c,depth,invalid),site=b.literal(catalog.site(operation)),eventSequence=b.fresh();Reg lock=ledgerLock(b,c.ledger());aligned(b,lock,4,invalid);
        Label retry=b.label("actor-outcome-reserve"),lockedBad=b.label("actor-reserve-invalid"),full=b.label("actor-outcome-buffer-full"),available=b.label("actor-outcome-buffer-ready"),done=b.label("actor-occurrence-reserved");
        b.mark(retry);acquire(b,lock);Ring ring=ring(b,c,lockedBad);Reg outstanding=checkedSubtract(b,checkedSubtract(b,ring.next(),b.literal(1),lockedBad),ring.retained(),lockedBad);b.branchZero(ult(b,outstanding,ring.table().count()),full);b.jump(available);
        b.mark(full);release(b,lock);Reg gate=field(b,c.ledger(),LEDGER,"step_gate");require(b,eq(b,and(b,gate,b.literal(Long.MIN_VALUE)),b.literal(0)),invalid);b.jump(retry);
        b.mark(available);prior(b,c,ring,slot,lockedBad);Reg row=ringRow(b,ring,ring.next(),lockedBad);reusable(b,ring,row,lockedBad);Reg sequence=get(b,c.actor(),ACTOR,"next_semantic_sequence");nonzero(b,sequence,lockedBad);b.move(eventSequence,sequence);Reg sequenceAfter=checkedAdd(b,sequence,b.literal(1),lockedBad),outcomeSequenceAfter=checkedAdd(b,ring.next(),b.literal(1),lockedBad),identity=nextIdentity(b,c.ledger(),lockedBad);
        set(b,row,OUTCOME,"outcome_id",identity);set(b,row,OUTCOME,"sequence",ring.next());set(b,row,OUTCOME,"actor_id",c.actorId());set(b,row,OUTCOME,"actor_generation",c.actorGen());set(b,row,OUTCOME,"worker_id",c.workerId());set(b,row,OUTCOME,"worker_generation",c.workerGen());set(b,row,OUTCOME,"semantic_site",site);set(b,row,OUTCOME,"semantic_sequence",eventSequence);
        for(String field:List.of("admission_ordinal","outcome_code","diagnostic_id","lane_plus_one","observed_gate_word","winner_denial_slot_id"))set(b,row,OUTCOME,field,b.literal(0));
        set(b,row,OUTCOME,"occurrence_slot_id",field(b,slot,STEP,"slot_id"));set(b,row,OUTCOME,"occurrence_charge_id",field(b,slot,STEP,"charge_id"));set(b,row,OUTCOME,"ring_charge_id",ring.table().charge());set(b,row,OUTCOME,"ledger_generation",field(b,c.ledger(),LEDGER,"ledger_generation"));
        set(b,slot,BINDING,"reserved_outcome_sequence",ring.next());set(b,slot,BINDING,"reserved_outcome_id",identity);set(b,c.actor(),ACTOR,"next_semantic_sequence",sequenceAfter);set(b,ring.header(),OUTCOMES,"next_sequence",outcomeSequenceAfter);physicalFence(b);set(b,row,OUTCOME,"evidence_state",b.literal(PREPARED));release(b,lock);b.jump(done);
        b.mark(lockedBad);release(b,lock);b.jump(invalid);b.mark(done);
        return new StepSlot(c.workerId(),c.workerGen(),c.actorId(),c.actorGen(),site,eventSequence,b.literal(catalog.diagnostic("E_LIMIT")),c.denialOrdinal(),slot,c.denialCell());
    }
    private static void reusable(R8WordBuilder b,Ring ring,Reg row,Label bad){
        Reg sequence=get(b,row,OUTCOME,"sequence"),state=get(b,row,OUTCOME,"evidence_state"),id=get(b,row,OUTCOME,"outcome_id");Label empty=b.label("outcome-ring-unused"),done=b.label("outcome-ring-reusable");b.branchZero(sequence,empty);
        nonzero(b,id,bad);atMost(b,sequence,ring.retained(),bad);nonzero(b,ring.receipt(),bad);equal(b,ringRow(b,ring,sequence,bad),row,bad);require(b,binary(b,"OR",eq(b,state,b.literal(KNOWN)),eq(b,state,b.literal(NOT_STARTED))),bad);b.jump(done);
        b.mark(empty);constant(b,id,0,bad);constant(b,state,0,bad);b.mark(done);
    }
    private static Reservation reservation(R8WordBuilder b,Current c,Ring ring,Reg slot,Label bad){
        Reg seq=get(b,slot,BINDING,"reserved_outcome_sequence"),id=get(b,slot,BINDING,"reserved_outcome_id");nonzero(b,seq,bad);nonzero(b,id,bad);require(b,ult(b,seq,ring.next()),bad);require(b,ult(b,ring.retained(),seq),bad);Reg row=ringRow(b,ring,seq,bad);
        equal(b,get(b,row,OUTCOME,"sequence"),seq,bad);equal(b,get(b,row,OUTCOME,"outcome_id"),id,bad);expected(b,row,OUTCOME,"evidence_state",PREPARED,bad);equal(b,get(b,row,OUTCOME,"actor_id"),c.actorId(),bad);equal(b,get(b,row,OUTCOME,"actor_generation"),c.actorGen(),bad);equal(b,get(b,row,OUTCOME,"worker_id"),c.workerId(),bad);equal(b,get(b,row,OUTCOME,"worker_generation"),c.workerGen(),bad);
        equal(b,get(b,row,OUTCOME,"occurrence_slot_id"),field(b,slot,STEP,"slot_id"),bad);equal(b,get(b,row,OUTCOME,"occurrence_charge_id"),field(b,slot,STEP,"charge_id"),bad);equal(b,get(b,row,OUTCOME,"ring_charge_id"),ring.table().charge(),bad);equal(b,get(b,row,OUTCOME,"ledger_generation"),field(b,c.ledger(),LEDGER,"ledger_generation"),bad);equal(b,get(b,row,OUTCOME,"semantic_site"),field(b,slot,STEP,"semantic_site"),bad);equal(b,get(b,row,OUTCOME,"semantic_sequence"),field(b,slot,STEP,"semantic_sequence"),bad);return new Reservation(id,seq,row);
    }
    /** Read the existing PREPARED semantic outcome reservation. It is not a service effect completion. */
    record ServiceReservation(Reg identity,Reg sequence){}
    static ServiceReservation activeServiceReservation(R8WordBuilder b,NativeContext context,Admission admission,Label invalid){
        Current c=current(b,context,invalid);StepSlot ticket=admission.slot();Reg slot=slotAtDepth(b,c,actualDepth(b,c,invalid),invalid);
        equal(b,slot,ticket.occurrenceRecord(),invalid);expectedField(b,slot,STEP,"evidence_state",STARTED,invalid);equal(b,ticket.actorId(),c.actorId(),invalid);equal(b,ticket.actorGeneration(),c.actorGen(),invalid);equal(b,ticket.workerId(),c.workerId(),invalid);equal(b,ticket.workerGeneration(),c.workerGen(),invalid);
        equal(b,field(b,slot,STEP,"semantic_site"),ticket.semanticSite(),invalid);equal(b,field(b,slot,STEP,"semantic_sequence"),ticket.eventSequence(),invalid);nonzero(b,admission.ordinal(),invalid);equal(b,field(b,slot,STEP,"observed_admission_ordinal"),admission.ordinal(),invalid);
        Reg lock=ledgerLock(b,c.ledger()),identity=b.fresh("service-active-outcome-reservation"),sequence=b.fresh("service-active-outcome-sequence");Label bad=b.label("service-outcome-reservation-invalid"),done=b.label("service-outcome-reservation-read");
        acquire(b,lock);Reservation existing=reservation(b,c,ring(b,c,bad),slot,bad);constant(b,get(b,existing.row(),OUTCOME,"admission_ordinal"),0,bad);b.move(identity,existing.id());b.move(sequence,existing.sequence());release(b,lock);b.jump(done);b.mark(bad);release(b,lock);b.jump(invalid);b.mark(done);
        return new ServiceReservation(identity,sequence);
    }
    private static long outcomeCode(String value){Long id=Holder.GEOMETRY.outcomes.get(value);if(id==null)throw defect("Unknown exact native occurrence outcome "+value);return id;}
    Reg observation(R8WordBuilder b,NativeContext context,Admission admission,String outcome,String diagnostic,Reg lane,Label invalid){
        if(outcome.equals("NOT_STARTED"))throw defect("An admitted observation cannot use the unstarted outcome");long code=outcomeCode(outcome),diag=catalog.diagnostic(diagnostic);if(outcome.equals("TRAPPED")&&diag==0)throw defect("Actual trapped outcome requires exact diagnostic");
        StepSlot ticket=admission.slot();Current c=current(b,context,invalid);equal(b,ticket.actorId(),c.actorId(),invalid);equal(b,ticket.actorGeneration(),c.actorGen(),invalid);equal(b,ticket.workerId(),c.workerId(),invalid);equal(b,ticket.workerGeneration(),c.workerGen(),invalid);Reg slot=verifyExistingSlot(b,c,ticket.occurrenceRecord(),invalid);expectedField(b,slot,STEP,"evidence_state",STARTED,invalid);nonzero(b,admission.ordinal(),invalid);equal(b,field(b,slot,STEP,"observed_admission_ordinal"),admission.ordinal(),invalid);equal(b,field(b,slot,STEP,"semantic_site"),ticket.semanticSite(),invalid);equal(b,field(b,slot,STEP,"semantic_sequence"),ticket.eventSequence(),invalid);equal(b,ticket.semanticSite(),b.literal(catalog.site(admission.operation())),invalid);
        Reg laneWord=b.literal(0);if(lane!=null){atMost(b,lane,b.literal(15),invalid);b.move(laneWord,checkedAdd(b,lane,b.literal(1),invalid));}
        Reg lock=ledgerLock(b,c.ledger());Label bad=b.label("observation-invalid"),done=b.label("observation-appended");Reg result=b.fresh();acquire(b,lock);Ring ring=ring(b,c,bad);Reservation reserved=reservation(b,c,ring,slot,bad);Reg row=reserved.row();set(b,row,OUTCOME,"admission_ordinal",admission.ordinal());set(b,row,OUTCOME,"outcome_code",b.literal(code));set(b,row,OUTCOME,"diagnostic_id",b.literal(diag));set(b,row,OUTCOME,"lane_plus_one",laneWord);physicalFence(b);set(b,row,OUTCOME,"evidence_state",b.literal(outcome.equals("UNKNOWN")?UNKNOWN:KNOWN));b.move(result,reserved.id());release(b,lock);b.jump(done);
        b.mark(bad);release(b,lock);b.jump(invalid);b.mark(done);return result;
    }
    /** Re-observe the original admitted semantic occurrence in a generated private helper, without charging a new source step. */
    Admission activeAdmission(R8WordBuilder b,NativeContext context,R8LegalIR.Operation operation,Label invalid){
        Current current=current(b,context,invalid);Reg slot=slotAtDepth(b,current,actualDepth(b,current,invalid),invalid);
        expectedField(b,slot,STEP,"evidence_state",STARTED,invalid);
        Reg site=field(b,slot,STEP,"semantic_site"),sequence=field(b,slot,STEP,"semantic_sequence"),ordinal=field(b,slot,STEP,"observed_admission_ordinal");
        equal(b,site,b.literal(catalog.site(operation)),invalid);nonzero(b,sequence,invalid);nonzero(b,ordinal,invalid);
        StepSlot ticket=new StepSlot(current.workerId(),current.workerGen(),current.actorId(),current.actorGen(),site,sequence,b.literal(catalog.diagnostic("E_LIMIT")),current.denialOrdinal(),slot,current.denialCell());
        return new Admission(operation,ticket,ordinal);
    }
    /** A generated private helper owns no additional source step. It closes its caller's exact active ticket on a trap. */
    void helperTrap(R8WordBuilder b,NativeContext context,R8LegalIR.Operation operation,String diagnostic,Reg lane,Label invalid){
        Admission admitted=activeAdmission(b,context,operation,invalid);Reg actual=observation(b,context,admitted,"TRAPPED",diagnostic,lane,invalid);
        settleOccurrence(b,admitted.slot(),admitted.ordinal(),actual,false,invalid);
    }
    /** Consume a proved helper trap without appending another observation or debiting another step. */
    void verifyHelperTrap(R8WordBuilder b,NativeContext context,Admission admission,Label invalid){
        Current c=current(b,context,invalid);StepSlot ticket=admission.slot();Reg slot=verifyExistingSlot(b,c,ticket.occurrenceRecord(),invalid);
        equal(b,ticket.actorId(),c.actorId(),invalid);equal(b,ticket.actorGeneration(),c.actorGen(),invalid);equal(b,ticket.workerId(),c.workerId(),invalid);equal(b,ticket.workerGeneration(),c.workerGen(),invalid);
        expectedField(b,slot,STEP,"evidence_state",KNOWN,invalid);equal(b,field(b,slot,STEP,"semantic_site"),ticket.semanticSite(),invalid);equal(b,field(b,slot,STEP,"semantic_sequence"),ticket.eventSequence(),invalid);equal(b,field(b,slot,STEP,"observed_admission_ordinal"),admission.ordinal(),invalid);
        Reg lock=ledgerLock(b,c.ledger());Label bad=b.label("helper-trap-locked-invalid"),retained=b.label("helper-trap-retained"),done=b.label("helper-trap-proved");acquire(b,lock);Ring ring=ring(b,c,bad);prior(b,c,ring,slot,bad);
        Reg sequence=get(b,slot,BINDING,"reserved_outcome_sequence");b.branchZero(ult(b,ring.retained(),sequence),retained);
        Reg row=ringRow(b,ring,sequence,bad);equal(b,get(b,row,OUTCOME,"outcome_code"),b.literal(outcomeCode("TRAPPED")),bad);nonzero(b,get(b,row,OUTCOME,"diagnostic_id"),bad);b.jump(done);
        b.mark(retained);nonzero(b,ring.receipt(),bad);b.jump(done);
        b.mark(bad);release(b,lock);b.jump(invalid);b.mark(done);release(b,lock);
    }
    /** Observe the actual current helper source trap before releasing its physical packet. */
    static Reg helperTrapObservation(R8WordBuilder b,NativeContext context,Label invalid){
        Current c=current(b,context,invalid);Reg slot=slotAtDepth(b,c,actualDepth(b,c,invalid),invalid);
        expectedField(b,slot,STEP,"evidence_state",KNOWN,invalid);Reg observation=field(b,slot,STEP,"observation_id");nonzero(b,observation,invalid);
        Reg lock=ledgerLock(b,c.ledger());Label bad=b.label("helper-terminal-trap-invalid"),ready=b.label("helper-terminal-trap-observed");
        acquire(b,lock);Ring ring=ring(b,c,bad);prior(b,c,ring,slot,bad);Reg sequence=get(b,slot,BINDING,"reserved_outcome_sequence");
        // A packet release requires the actual trap row, not merely a retained-prefix count.
        require(b,ult(b,ring.retained(),sequence),bad);Reg row=ringRow(b,ring,sequence,bad);
        equal(b,get(b,row,OUTCOME,"outcome_id"),observation,bad);equal(b,get(b,row,OUTCOME,"outcome_code"),b.literal(outcomeCode("TRAPPED")),bad);nonzero(b,get(b,row,OUTCOME,"diagnostic_id"),bad);
        release(b,lock);b.jump(ready);b.mark(bad);release(b,lock);b.jump(invalid);b.mark(ready);return observation;
    }
    /** A private AIC call has its own descendant occurrence. The caller records a separately linked terminal outcome. */
    void verifyCallTerminal(R8WordBuilder b,NativeContext context,Admission admission,int status,Reg callerObservation,Label invalid){
        String outcome=switch(status){case 1->"TRAPPED";case 2->"UNKNOWN";case 3->"BLOCKED";default->throw defect("Invalid nested call terminal status");};
        Current c=current(b,context,invalid);StepSlot ticket=admission.slot();Reg slot=verifyExistingSlot(b,c,ticket.occurrenceRecord(),invalid);
        expectedField(b,slot,STEP,"evidence_state",STARTED,invalid);equal(b,ticket.actorId(),c.actorId(),invalid);equal(b,ticket.actorGeneration(),c.actorGen(),invalid);equal(b,ticket.workerId(),c.workerId(),invalid);equal(b,ticket.workerGeneration(),c.workerGen(),invalid);
        equal(b,field(b,slot,STEP,"semantic_site"),ticket.semanticSite(),invalid);equal(b,field(b,slot,STEP,"semantic_sequence"),ticket.eventSequence(),invalid);equal(b,field(b,slot,STEP,"observed_admission_ordinal"),admission.ordinal(),invalid);
        nonzero(b,callerObservation,invalid);equal(b,callerObservation,get(b,slot,BINDING,"reserved_outcome_id"),invalid);
        Reg lock=ledgerLock(b,c.ledger());Label bad=b.label("call-terminal-invalid"),retained=b.label("call-terminal-retained"),done=b.label("call-terminal-proved");acquire(b,lock);Ring ring=ring(b,c,bad);
        Reg sequence=get(b,slot,BINDING,"reserved_outcome_sequence");nonzero(b,sequence,bad);require(b,ult(b,sequence,ring.next()),bad);b.branchZero(ult(b,ring.retained(),sequence),retained);
        Reg row=ringRow(b,ring,sequence,bad);equal(b,get(b,row,OUTCOME,"sequence"),sequence,bad);equal(b,get(b,row,OUTCOME,"outcome_id"),callerObservation,bad);equal(b,get(b,row,OUTCOME,"actor_id"),c.actorId(),bad);equal(b,get(b,row,OUTCOME,"actor_generation"),c.actorGen(),bad);equal(b,get(b,row,OUTCOME,"worker_id"),c.workerId(),bad);equal(b,get(b,row,OUTCOME,"worker_generation"),c.workerGen(),bad);equal(b,get(b,row,OUTCOME,"occurrence_slot_id"),field(b,slot,STEP,"slot_id"),bad);equal(b,get(b,row,OUTCOME,"semantic_site"),ticket.semanticSite(),bad);equal(b,get(b,row,OUTCOME,"semantic_sequence"),ticket.eventSequence(),bad);equal(b,get(b,row,OUTCOME,"admission_ordinal"),admission.ordinal(),bad);
        expected(b,row,OUTCOME,"outcome_code",outcomeCode(outcome),bad);expected(b,row,OUTCOME,"evidence_state",status==2?UNKNOWN:KNOWN,bad);if(status==1)nonzero(b,get(b,row,OUTCOME,"diagnostic_id"),bad);b.jump(done);
        b.mark(retained);if(status==2)b.jump(bad);else{nonzero(b,ring.receipt(),bad);b.jump(done);}
        b.mark(bad);release(b,lock);b.jump(invalid);b.mark(done);release(b,lock);
    }
    /** Actual losing/winning gate denial is distinct from an invalid or interrupted native observation. */
    Reg denied(R8WordBuilder b,NativeContext context,boolean gateClosed){
        Reg status=b.literal(2);if(!gateClosed)return status;
        Label unknown=b.label("native-denial-unknown"),lockedBad=b.label("native-denial-locked-invalid"),done=b.label("native-denial-return");Current c=current(b,context,unknown);Reg slot=slotAtDepth(b,c,actualDepth(b,c,unknown),unknown);
        Reg gate=field(b,c.ledger(),LEDGER,"step_gate");nonzero(b,and(b,gate,b.literal(Long.MIN_VALUE)),unknown);Reg encoded=and(b,binary(b,"LSHR",gate,b.literal(32)),b.literal(0xff_ff_ffL)),reason=and(b,binary(b,"LSHR",gate,b.literal(56)),b.literal(0x7f));nonzero(b,encoded,unknown);nonzero(b,reason,unknown);atMost(b,reason,b.literal(8),unknown);
        Reg denialOrdinal=checkedSubtract(b,encoded,b.literal(1),unknown);R8NativeGuardLowering.Table denialTable=descriptor(b,field(b,c.ledger(),LEDGER,"denial_cells"),DENIAL,22,unknown);equal(b,denialTable.capacity(),field(b,c.ledger(),LEDGER,"denial_capacity"),unknown);Reg winner=rowWithinCapacity(b,denialTable,denialOrdinal,unknown),winnerId=field(b,winner,DENIAL,"slot_id");nonzero(b,winnerId,unknown);
        Label witness=b.label("native-denial-winner-witness"),wait=b.label("native-denial-winner-await"),winnerReady=b.label("native-denial-winner-known");b.mark(witness);physicalFence(b);Reg winnerState=field(b,winner,DENIAL,"evidence_state");b.branchZero(eq(b,winnerState,b.literal(KNOWN)),wait);b.jump(winnerReady);
        b.mark(wait);expectedField(b,winner,DENIAL,"evidence_state",PREPARED,unknown);equal(b,field(b,winner,DENIAL,"observed_gate_word"),gate,unknown);b.jump(witness);
        b.mark(winnerReady);equal(b,field(b,winner,DENIAL,"observed_gate_word"),gate,unknown);equal(b,field(b,winner,DENIAL,"gate_reason"),reason,unknown);nonzero(b,field(b,winner,DENIAL,"diagnostic_code"),unknown);
        Label general=b.label("native-denial-non-step"),winnerValidated=b.label("native-denial-winner-validated");b.branchZero(eq(b,reason,b.literal(R8NativeSidecars.enumCode("ENUM_GATE_REASON","STEP_LIMIT"))),general);
        constant(b,and(b,gate,b.literal(0xffff_ffffL)),0,unknown);nonzero(b,field(b,winner,DENIAL,"owner_actor"),unknown);nonzero(b,field(b,winner,DENIAL,"actor_generation"),unknown);nonzero(b,field(b,winner,DENIAL,"semantic_site"),unknown);nonzero(b,field(b,winner,DENIAL,"event_sequence"),unknown);b.jump(winnerValidated);b.mark(general);b.jump(winnerValidated);b.mark(winnerValidated);
        expectedField(b,slot,STEP,"evidence_state",NOT_STARTED,unknown);expectedField(b,slot,STEP,"intended_amount",0,unknown);expectedField(b,slot,STEP,"observed_admission_ordinal",0,unknown);equal(b,field(b,slot,STEP,"owner_actor"),c.actorId(),unknown);equal(b,field(b,slot,STEP,"actor_generation"),c.actorGen(),unknown);
        Reg diag=b.literal(catalog.diagnostic("E_ENFORCEMENT_UNAVAILABLE")),knownLimit=b.literal(0);for(String name:List.of("STEP_LIMIT","CPU_LIMIT","RSS_LIMIT","HEAP_LIMIT","THREAD_LIMIT"))b.binary("OR",knownLimit,knownLimit,eq(b,reason,b.literal(R8NativeSidecars.enumCode("ENUM_GATE_REASON",name))));
        Label other=b.label("native-denial-other-reason"),auth=b.label("native-denial-auth-reason"),classification=b.label("native-denial-classification");b.branchZero(knownLimit,other);b.literal(diag,catalog.diagnostic("E_LIMIT"));b.literal(status,1);b.jump(classification);b.mark(other);b.branchZero(eq(b,reason,b.literal(R8NativeSidecars.enumCode("ENUM_GATE_REASON","AUTHORIZATION_EXPIRED"))),auth);b.literal(diag,catalog.diagnostic("E_PERMISSION"));b.literal(status,1);b.jump(classification);b.mark(auth);b.jump(classification);b.mark(classification);
        Reg lock=ledgerLock(b,c.ledger());acquire(b,lock);Ring ring=ring(b,c,lockedBad);Reservation actual=reservation(b,c,ring,slot,lockedBad);Reg row=actual.row();set(b,row,OUTCOME,"outcome_code",b.literal(outcomeCode("NOT_STARTED")));set(b,row,OUTCOME,"diagnostic_id",diag);set(b,row,OUTCOME,"observed_gate_word",gate);set(b,row,OUTCOME,"winner_denial_slot_id",winnerId);physicalFence(b);set(b,row,OUTCOME,"evidence_state",b.literal(NOT_STARTED));setField(b,slot,STEP,"observation_id",actual.id());release(b,lock);b.jump(done);
        b.mark(lockedBad);release(b,lock);b.jump(unknown);b.mark(unknown);b.literal(status,2);b.jump(done);b.mark(done);return status;
    }
}
