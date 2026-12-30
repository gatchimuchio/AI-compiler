package aic;

import aic.R8MachineIR.*;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.List;
import java.util.Objects;

/** Machine construction for protected DP08/DP15 headers and DP20 common managed accounting. */
final class R8NativeGuardLowering {
    private static final long U32_MASK=0xffff_ffffL, CLOSED=Long.MIN_VALUE, MAX_STEP_LIMIT=100_000_000L, MAX_FRAME_DEPTH=1024;
    private static final int CONTEXT_BYTES=112,PLAN_BYTES=160,FRAME_BYTES=64;
    record NativeContext(Reg context,Reg plan,Reg arguments,Reg stagedResult){
        NativeContext{Objects.requireNonNull(context);Objects.requireNonNull(plan);Objects.requireNonNull(arguments);Objects.requireNonNull(stagedResult);}
    }
    record HelperShape(byte[] runtimeProfileDigest,byte[] planBytes,long argsPayloadOffset,long resultPayloadOffset,long liveMask){
        HelperShape{
            runtimeProfileDigest=runtimeProfileDigest.clone();planBytes=planBytes.clone();
            if(runtimeProfileDigest.length!=32||planBytes.length!=PLAN_BYTES||argsPayloadOffset<FRAME_BYTES||resultPayloadOffset<FRAME_BYTES||liveMask==0)
                throw invalid("Exact native helper header/layout plan required");
        }
        @Override public byte[] runtimeProfileDigest(){return runtimeProfileDigest.clone();}
        @Override public byte[] planBytes(){return planBytes.clone();}
        long argsBytes(){return word(planBytes,144);}
        long resultBytes(){return word(planBytes,152);}
    }
    record Table(Reg descriptor,Reg base,Reg used,Reg capacity,Reg extent,String kind,int stride){}
    /** Internal registered-storage projections may bind the real root-path slice without fabricating a descriptor payload. */
    record Reference(Reg descriptor,Reg allocation,Reg payload,Reg allocationId,Reg generation,Reg offset,Reg lower,Reg upper,Reg rights,Reg leaseId,Reg life,Reg registeredPath){
        Reference(Reg descriptor,Reg allocation,Reg payload,Reg allocationId,Reg generation,Reg offset,Reg lower,Reg upper,Reg rights,Reg leaseId,Reg life){
            this(descriptor,allocation,payload,allocationId,generation,offset,lower,upper,rights,leaseId,life,null);
        }
    }
    record Access(Reg address,Reg offset,Reg size,Reg allocation,Reg initMap){}
    /** Actual pre-admitted worker's immutable denial slot; no identity derived from an address. */
    record StepSlot(Reg workerId,Reg workerGeneration,Reg actorId,Reg actorGeneration,Reg semanticSite,Reg eventSequence,Reg diagnosticCode,Reg denialOrdinal,Reg occurrenceRecord,Reg denialCell){
        StepSlot{Objects.requireNonNull(workerId);Objects.requireNonNull(workerGeneration);Objects.requireNonNull(actorId);Objects.requireNonNull(actorGeneration);Objects.requireNonNull(semanticSite);Objects.requireNonNull(eventSequence);Objects.requireNonNull(diagnosticCode);Objects.requireNonNull(denialOrdinal);Objects.requireNonNull(occurrenceRecord);Objects.requireNonNull(denialCell);}
    }
    interface OccurrenceEmitter {
        void pending(R8WordBuilder builder,StepSlot slot);
        void admitted(R8WordBuilder builder,StepSlot slot,Reg admissionOrdinal);
        void denied(R8WordBuilder builder,StepSlot slot,Reg actualGate);
    }
    /** The separately approved preallocated 96B worker occurrence, with no additional directory-table entry. */
    static OccurrenceEmitter occurrenceEmitter(Label invalid){
        return new OccurrenceEmitter(){
            final String kind="StepOccurrenceRecord";
            @Override public void pending(R8WordBuilder b,StepSlot slot){
                Reg r=slot.occurrenceRecord();pointer(b,r,8,invalid);
                nonzero(b,field(b,r,kind,"slot_id"),invalid);nonzero(b,field(b,r,kind,"charge_id"),invalid);
                equal(b,field(b,r,kind,"worker_id"),slot.workerId(),invalid);equal(b,field(b,r,kind,"worker_generation"),slot.workerGeneration(),invalid);
                Reg state=field(b,r,kind,"evidence_state");
                require(b,binary(b,"OR",eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_EVENT_OBSERVATION","KNOWN"))),
                        eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_EVENT_OBSERVATION","NOT_STARTED")))),invalid);
                setField(b,r,kind,"owner_actor",slot.actorId());setField(b,r,kind,"actor_generation",slot.actorGeneration());
                setField(b,r,kind,"semantic_site",slot.semanticSite());setField(b,r,kind,"semantic_sequence",slot.eventSequence());
                setField(b,r,kind,"intended_amount",b.literal(1));setField(b,r,kind,"observed_admission_ordinal",b.literal(0));
                setField(b,r,kind,"observation_id",b.literal(0));
                setField(b,r,kind,"evidence_state",b.literal(R8NativeSidecars.enumCode("ENUM_EVENT_OBSERVATION","PREPARED")));
            }
            @Override public void admitted(R8WordBuilder b,StepSlot slot,Reg ordinal){
                Reg r=slot.occurrenceRecord();setField(b,r,kind,"observed_admission_ordinal",ordinal);
                setField(b,r,kind,"evidence_state",b.literal(R8NativeSidecars.enumCode("ENUM_EVENT_OBSERVATION","STARTED")));
            }
            @Override public void denied(R8WordBuilder b,StepSlot slot,Reg gate){
                Reg r=slot.occurrenceRecord();setField(b,r,kind,"observed_admission_ordinal",b.literal(0));setField(b,r,kind,"intended_amount",b.literal(0));
                setField(b,r,kind,"evidence_state",b.literal(R8NativeSidecars.enumCode("ENUM_EVENT_OBSERVATION","NOT_STARTED")));
            }
        };
    }
    static void settleOccurrence(R8WordBuilder b,StepSlot slot,Reg ordinal,Reg actualObservation,boolean unknown,Label invalid){
        String kind="StepOccurrenceRecord";Reg r=slot.occurrenceRecord();
        expectedField(b,r,kind,"evidence_state",R8NativeSidecars.enumCode("ENUM_EVENT_OBSERVATION","STARTED"),invalid);
        equal(b,field(b,r,kind,"observed_admission_ordinal"),ordinal,invalid);
        equal(b,field(b,r,kind,"owner_actor"),slot.actorId(),invalid);equal(b,field(b,r,kind,"actor_generation"),slot.actorGeneration(),invalid);
        equal(b,field(b,r,kind,"semantic_site"),slot.semanticSite(),invalid);equal(b,field(b,r,kind,"semantic_sequence"),slot.eventSequence(),invalid);
        nonzero(b,actualObservation,invalid);setField(b,r,kind,"observation_id",actualObservation);
        setField(b,r,kind,"evidence_state",b.literal(R8NativeSidecars.enumCode("ENUM_EVENT_OBSERVATION",unknown?"UNKNOWN":"KNOWN")));
    }
    private R8NativeGuardLowering(){}
    static long word(byte[] data,int offset){return ByteBuffer.wrap(data,offset,8).order(ByteOrder.LITTLE_ENDIAN).getLong();}
    private static long magic(String text){return word(text.getBytes(StandardCharsets.US_ASCII),0);}
    static AicException invalid(String reason){return new AicException("E_LOWERING",reason);}
    static Reg binary(R8WordBuilder b,String op,Reg a,Reg c){Reg result=b.fresh();b.binary(op,result,a,c);return result;}
    static Reg loadWord(R8WordBuilder b,Reg base,long off){Reg r=b.fresh();b.loadWord(r,base,off);return r;}
    static Reg loadByte(R8WordBuilder b,Reg base,long off){Reg r=b.fresh();b.loadByte(r,base,off);return r;}
    static Reg eq(R8WordBuilder b,Reg a,Reg c){return binary(b,"EQ",a,c);}
    static Reg ult(R8WordBuilder b,Reg a,Reg c){return binary(b,"ULT",a,c);}
    static Reg and(R8WordBuilder b,Reg a,Reg c){return binary(b,"AND",a,c);}
    static Reg add(R8WordBuilder b,Reg a,Reg c){return binary(b,"ADD",a,c);}
    static Reg sub(R8WordBuilder b,Reg a,Reg c){return binary(b,"SUB",a,c);}
    static Reg not(R8WordBuilder b,Reg booleanWord){return eq(b,booleanWord,b.literal(0));}
    static void require(R8WordBuilder b,Reg condition,Label fail){b.branchZero(condition,fail);}
    static void nonzero(R8WordBuilder b,Reg a,Label fail){b.branchZero(a,fail);}
    static void equal(R8WordBuilder b,Reg one,Reg other,Label fail){require(b,eq(b,one,other),fail);}
    static void constant(R8WordBuilder b,Reg value,long expected,Label fail){equal(b,value,b.literal(expected),fail);}
    static void atMost(R8WordBuilder b,Reg value,Reg cap,Label fail){require(b,not(b,ult(b,cap,value)),fail);}
    static Reg checkedAdd(R8WordBuilder b,Reg a,Reg c,Label fail){Reg sum=add(b,a,c);require(b,not(b,ult(b,sum,a)),fail);return sum;}
    static Reg checkedSubtract(R8WordBuilder b,Reg a,Reg c,Label fail){atMost(b,c,a,fail);return sub(b,a,c);}
    static Reg checkedMultiply(R8WordBuilder b,Reg count,long stride,Label fail){
        if(stride<0)throw invalid("Negative protected stride");
        if(stride==0)return b.literal(0);
        atMost(b,count,b.literal(Long.divideUnsigned(-1L,stride)),fail);
        return binary(b,"MULLO",count,b.literal(stride));
    }
    static void aligned(R8WordBuilder b,Reg value,long alignment,Label fail){
        if(alignment<=0||(alignment&(alignment-1))!=0)throw invalid("Invalid immutable machine alignment");
        constant(b,and(b,value,b.literal(alignment-1)),0,fail);
    }
    static Reg field(R8WordBuilder b,Reg base,String record,String name){return loadWord(b,base,R8NativeSidecars.fieldOffset(record,name));}
    static void setField(R8WordBuilder b,Reg base,String record,String name,Reg value){b.storeWord(base,R8NativeSidecars.fieldOffset(record,name),value);}
    static void expectedField(R8WordBuilder b,Reg base,String record,String name,long value,Label fail){constant(b,field(b,base,record,name),value,fail);}
    static void pointer(R8WordBuilder b,Reg reg,long alignment,Label fail){nonzero(b,reg,fail);aligned(b,reg,alignment,fail);}

    static void validateHelper(R8WordBuilder b,NativeContext ctx,HelperShape shape,Label fail){
        pointer(b,ctx.context(),8,fail);pointer(b,ctx.plan(),8,fail);pointer(b,ctx.arguments(),8,fail);pointer(b,ctx.stagedResult(),8,fail);
        constant(b,loadWord(b,ctx.context(),0),magic("AICRT\0\1\0"),fail);
        constant(b,loadWord(b,ctx.context(),8),(long)CONTEXT_BYTES<<32|1,fail);
        byte[] profile=shape.runtimeProfileDigest();
        for(int offset=0;offset<32;offset+=8)constant(b,loadWord(b,ctx.context(),16L+offset),word(profile,offset),fail);
        Reg instance=loadWord(b,ctx.context(),48);nonzero(b,instance,fail);
        constant(b,and(b,loadWord(b,ctx.context(),56),b.literal(shape.liveMask())),shape.liveMask(),fail);
        for(int offset=64;offset<CONTEXT_BYTES;offset+=8)pointer(b,loadWord(b,ctx.context(),offset),8,fail);
        byte[] plan=shape.planBytes();
        for(int offset=0;offset<PLAN_BYTES;offset+=8)constant(b,loadWord(b,ctx.plan(),offset),word(plan,offset),fail);
        frame(b,ctx.arguments(),instance,plan,48,shape.argsBytes(),shape.argsPayloadOffset(),fail);
        frame(b,ctx.stagedResult(),instance,plan,80,shape.resultBytes(),shape.resultPayloadOffset(),fail);
        ledger(b,ctx,fail);directory(b,ctx,fail);
    }
    private static void frame(R8WordBuilder b,Reg base,Reg instance,byte[] plan,int hashOffset,long total,long payloadOffset,Label fail){
        if(total<payloadOffset)throw invalid("Actual full helper frame extent is smaller than its aligned payload start");
        long payload=total-payloadOffset;
        constant(b,loadWord(b,base,0),(long)FRAME_BYTES<<32|1,fail);
        for(int offset=0;offset<32;offset+=8)constant(b,loadWord(b,base,8L+offset),word(plan,hashOffset+offset),fail);
        constant(b,loadWord(b,base,40),payload,fail);equal(b,loadWord(b,base,56),instance,fail);
        if(payload!=0)pointer(b,loadWord(b,base,48),1,fail);
        checkedAdd(b,base,b.literal(total),fail);
    }
    static Reg ledger(R8WordBuilder b,NativeContext ctx,Label fail){
        String kind="LedgerDirectoryPrefix";Reg root=loadWord(b,ctx.context(),R8NativeSidecars.LEDGER_CONTEXT_OFFSET);pointer(b,root,8,fail);
        expectedField(b,root,kind,"magic",magic("AICLED1\0"),fail);expectedField(b,root,kind,"version",1,fail);
        expectedField(b,root,kind,"header_bytes",R8NativeSidecars.stride(kind),fail);
        equal(b,field(b,root,kind,"runtime_instance"),loadWord(b,ctx.context(),48),fail);
        for(String name:new String[]{"run_ledger_identity","ledger_generation","authority_id","charge_id"})nonzero(b,field(b,root,kind,name),fail);
        // The protected bootstrap binds this immutable field to the actual approved resource profile.
        atMost(b,field(b,root,kind,"semantic_step_limit"),b.literal(MAX_STEP_LIMIT),fail);
        return root;
    }
    static Reg directory(R8WordBuilder b,NativeContext ctx,Label fail){
        String kind="MemoryDirectoryPrefix";Reg root=loadWord(b,ctx.context(),R8NativeSidecars.MEMORY_CONTEXT_OFFSET);pointer(b,root,8,fail);
        expectedField(b,root,kind,"magic",magic("AICMEM1\0"),fail);expectedField(b,root,kind,"version",1,fail);
        expectedField(b,root,kind,"header_bytes",R8NativeSidecars.stride(kind),fail);
        equal(b,field(b,root,kind,"runtime_instance"),loadWord(b,ctx.context(),48),fail);
        for(String name:new String[]{"domain_generation","process_scope","directory_charge"})nonzero(b,field(b,root,kind,name),fail);
        equal(b,field(b,root,kind,"shared_ledger_ptr"),loadWord(b,ctx.context(),R8NativeSidecars.LEDGER_CONTEXT_OFFSET),fail);
        expectedField(b,root,kind,"table_count",19,fail);return root;
    }
    static Table table(R8WordBuilder b,Reg root,String kind,Label fail){
        R8NativeSidecars.Geometry g=R8NativeSidecars.geometry(kind);
        if(g.tableOrdinal()==null)throw invalid("Not an actual protected table: "+kind);
        long offset=R8NativeSidecars.stride("MemoryDirectoryPrefix")+(long)g.tableOrdinal()*R8NativeSidecars.stride("TableDescriptor");
        return descriptor(b,checkedAdd(b,root,b.literal(offset),fail),kind,g.tableOrdinal()+1,fail);
    }
    static Table descriptor(R8WordBuilder b,Reg table,String kind,int tableKind,Label fail){
        String descriptor="TableDescriptor";int stride=R8NativeSidecars.stride(kind);pointer(b,table,8,fail);
        expectedField(b,table,descriptor,"table_kind",tableKind,fail);
        expectedField(b,table,descriptor,"flags",0,fail);
        nonzero(b,field(b,table,descriptor,"generation"),fail);
        expectedField(b,table,descriptor,"record_stride",stride,fail);
        return backing(b,table,descriptor,kind,stride,fail);
    }
    private static Table backing(R8WordBuilder b,Reg header,String headerKind,String element,int stride,Label fail){
        Reg used=field(b,header,headerKind,"used_count"),capacity=field(b,header,headerKind,"capacity_count"),extent=field(b,header,headerKind,"backing_extent");
        atMost(b,used,capacity,fail);equal(b,checkedMultiply(b,capacity,stride,fail),extent,fail);
        Reg base=field(b,header,headerKind,"base"),charge=field(b,header,headerKind,"charge_id");
        Label empty=b.label("table-empty"),done=b.label("table-ready");
        b.branchZero(capacity,empty);pointer(b,base,stride==1?1:8,fail);nonzero(b,charge,fail);checkedAdd(b,base,extent,fail);b.jump(done);
        b.mark(empty);constant(b,used,0,fail);constant(b,base,0,fail);constant(b,charge,0,fail);b.mark(done);
        return new Table(header,base,used,capacity,extent,element,stride);
    }
    static Table slice(R8WordBuilder b,Reg directory,Reg id,String element,Label fail){
        Reg header=lookup(b,table(b,directory,"SliceDescriptor",fail),id,fail);
        String name="SliceDescriptor";int stride=R8NativeSidecars.sliceStride(element);
        expectedField(b,header,name,"element_kind",R8NativeSidecars.enumCode("ENUM_SLICE_KIND",element),fail);
        expectedField(b,header,name,"element_stride",stride,fail);
        expectedField(b,header,name,"state",R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","LIVE"),fail);
        nonzero(b,field(b,header,name,"generation"),fail);
        return backing(b,header,name,element,stride,fail);
    }
    static Reg fixedPayload(R8WordBuilder b,Reg directory,Reg descriptor,String payloadKind,Label fail){
        Table slice=slice(b,directory,field(b,descriptor,"DescriptorHeader","payload_ref"),payloadKind,fail);
        constant(b,slice.used(),1,fail);return row(b,slice,b.literal(0),fail);
    }
    static Reg row(R8WordBuilder b,Table table,Reg index,Label fail){
        require(b,ult(b,index,table.used()),fail);return rowWithinCapacity(b,table,index,fail);
    }
    static Reg rowWithinCapacity(R8WordBuilder b,Table table,Reg index,Label fail){
        require(b,ult(b,index,table.capacity()),fail);
        Reg offset=checkedMultiply(b,index,table.stride(),fail);
        atMost(b,b.literal(table.stride()),checkedSubtract(b,table.extent(),offset,fail),fail);
        return checkedAdd(b,table.base(),offset,fail);
    }
    /** Actual sorted by-first-ID tables only; compound keys require their exact own search. */
    static Reg lookup(R8WordBuilder b,Table table,Reg id,Label fail){
        nonzero(b,id,fail);Reg low=b.fresh(),high=b.fresh();b.literal(low,0);b.move(high,table.used());
        Label loop=b.label("table-lower-bound"),finish=b.label("table-candidate"),moveHigh=b.label("table-high"),again=b.label("table-recheck");
        b.mark(loop);b.branchZero(ult(b,low,high),finish);
        Reg delta=sub(b,high,low),middle=add(b,low,binary(b,"LSHR",delta,b.literal(1)));
        Reg item=row(b,table,middle,fail),key=loadWord(b,item,0);
        b.branchZero(ult(b,key,id),moveHigh);b.move(low,add(b,middle,b.literal(1)));b.jump(again);
        b.mark(moveHigh);b.move(high,middle);b.mark(again);b.jump(loop);
        b.mark(finish);Reg found=row(b,table,low,fail);equal(b,loadWord(b,found,0),id,fail);return found;
    }
    static Reg valueDescriptor(R8WordBuilder b,Reg directory,Reg id,String valueKind,Reg typeIndex,Label fail){
        Reg d=lookup(b,table(b,directory,"DescriptorHeader",fail),id,fail);
        expectedField(b,d,"DescriptorHeader","value_kind",R8NativeSidecars.enumCode("TYPE_KIND_CODE",valueKind),fail);
        expectedField(b,d,"DescriptorHeader","state",R8NativeSidecars.enumCode("ENUM_VALUE_STATE","LIVE"),fail);
        equal(b,field(b,d,"DescriptorHeader","type_registry_index"),typeIndex,fail);
        return d;
    }
    static Reference reference(R8WordBuilder b,Reg directory,Reg descriptorId,Reg typeIndex,Label fail){
        return reference(b,directory,descriptorId,typeIndex,fail,fail);
    }
    /** Distinguish a known stale/invalid reference from unresolved protected ownership or allocation evidence. */
    static Reference reference(R8WordBuilder b,Reg directory,Reg descriptorId,Reg typeIndex,Label fail,Label unknown){
        String descriptor="DescriptorHeader";Reg d=lookup(b,table(b,directory,descriptor,unknown),descriptorId,fail);
        expectedField(b,d,descriptor,"value_kind",R8NativeSidecars.enumCode("TYPE_KIND_CODE","reference"),fail);
        Reg descriptorState=field(b,d,descriptor,"state");
        require(b,not(b,eq(b,descriptorState,b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","UNKNOWN")))),unknown);
        constant(b,descriptorState,R8NativeSidecars.enumCode("ENUM_VALUE_STATE","LIVE"),fail);
        equal(b,field(b,d,descriptor,"type_registry_index"),typeIndex,fail);
        Reg p=fixedPayload(b,directory,d,"REFERENCE_PAYLOAD",unknown);
        String k="ReferencePayload";Reg allocationId=field(b,p,k,"allocation_id"),generation=field(b,p,k,"generation");
        Reg a=lookup(b,table(b,directory,"AllocationHeader",unknown),allocationId,unknown),allocationState=field(b,a,"AllocationHeader","state");
        require(b,not(b,eq(b,allocationState,b.literal(R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","UNKNOWN")))),unknown);
        constant(b,allocationState,R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","LIVE"),fail);
        equal(b,generation,field(b,a,"AllocationHeader","generation"),fail);
        Reg offset=field(b,p,k,"offset"),lo=field(b,p,k,"lower_bound"),hi=field(b,p,k,"upper_bound"),rights=field(b,p,k,"rights_mask"),lease=field(b,p,k,"lease_id"),life=field(b,p,k,"lifetime_id");
        atMost(b,lo,offset,fail);atMost(b,offset,hi,fail);atMost(b,hi,field(b,a,"AllocationHeader","size_bytes"),fail);
        equal(b,and(b,rights,field(b,a,"AllocationHeader","rights_mask")),rights,fail);
        equal(b,life,field(b,a,"AllocationHeader","lifetime_id"),fail);
        return new Reference(d,a,p,allocationId,generation,offset,lo,hi,rights,lease,life);
    }
    /** Called with the actual metadata gates owned and exact synchronized authority already admitted. */
    static Access access(R8WordBuilder b,Reg directory,Reference reference,Reg actor,Reg scope,Reg size,long alignment,boolean write,boolean atomic,Label fail){
        return access(b,directory,reference,actor,scope,size,alignment,write,atomic,new AccessFailures(fail,fail,fail,fail,fail,fail));
    }
    record AccessFailures(Label ownership,Label rights,Label range,Label overflow,Label alignment,Label unknown){}
    static Access access(R8WordBuilder b,Reg directory,Reference reference,Reg actor,Reg scope,Reg size,long alignment,boolean write,boolean atomic,AccessFailures failures){
        return access(b,directory,reference,actor,scope,size,alignment,write,atomic,failures,false,false);
    }
    /** Ordinary managed access can use actual module/TLS scope authority, which the caller must separately verify per access. */
    static Access ordinaryAccess(R8WordBuilder b,Reg directory,Reference reference,Reg actor,Reg scope,Reg size,long alignment,boolean write,Label fail){
        return access(b,directory,reference,actor,scope,size,alignment,write,false,new AccessFailures(fail,fail,fail,fail,fail,fail),true,reference.registeredPath()!=null);
    }
    static Reg sharedListContains(R8WordBuilder b,Reg directory,Reg list,Reg wanted,Label unknown){
        Table ids=slice(b,directory,list,"ID_WORD",unknown);Reg i=b.fresh(),prior=b.fresh(),found=b.fresh();
        for(Reg r:List.of(i,prior,found))b.literal(r,0);
        Label loop=b.label("shared-use-membership"),done=b.label("shared-use-membership-ready");
        b.mark(loop);b.branchZero(ult(b,i,ids.used()),done);Reg id=loadWord(b,row(b,ids,i,unknown),0);
        require(b,ult(b,prior,id),unknown);b.move(prior,id);b.move(found,binary(b,"OR",found,eq(b,id,wanted)));
        b.move(i,add(b,i,b.literal(1)));b.jump(loop);b.mark(done);return found;
    }
    /** The control lease belongs to the original scope. Dereference authority belongs to an admitted dependent descriptor. */
    static void sharedMember(R8WordBuilder b,Reg directory,Reference ref,Reg shared,Reg actor,Reg scope,Label denied,Label unknown){
        String h="DescriptorHeader",s="SharedScopeRecord";
        equal(b,field(b,ref.descriptor(),h,"owner_actor_id"),actor,denied);
        equal(b,field(b,ref.descriptor(),h,"scope_id"),scope,denied);
        equal(b,field(b,ref.payload(),"ReferencePayload","owner_actor_id"),actor,denied);
        Reg owner=lookup(b,table(b,directory,"OwnerScopeRecord",unknown),scope,unknown);
        equal(b,field(b,owner,"OwnerScopeRecord","actor_id"),actor,denied);
        nonzero(b,sharedListContains(b,directory,field(b,shared,s,"dependent_views"),field(b,ref.descriptor(),h,"descriptor_id"),unknown),denied);
        nonzero(b,sharedListContains(b,directory,field(b,shared,s,"dependent_actors"),actor,unknown),denied);
    }
    private static Access access(R8WordBuilder b,Reg directory,Reference reference,Reg actor,Reg scope,Reg size,long alignment,boolean write,boolean atomic,AccessFailures failures,boolean registeredScope,boolean direct){
        Label owner=failures.ownership(),rights=failures.rights(),range=failures.range(),overflow=failures.overflow(),align=failures.alignment(),unknown=failures.unknown();
        long right=write?3:1;constant(b,and(b,reference.rights(),b.literal(right)),right,rights);
        String a="AllocationHeader";
        Label leased=b.label("ref-leased"),ownerDone=b.label("ref-authority-done");
        b.branchZero(eq(b,reference.leaseId(),b.literal(0)),leased);
        if(!direct){equal(b,field(b,reference.descriptor(),"DescriptorHeader","owner_actor_id"),actor,owner);equal(b,field(b,reference.descriptor(),"DescriptorHeader","scope_id"),scope,owner);}
        if(registeredScope){
            Reg kind=field(b,reference.allocation(),a,"kind"),ownerScope=lookup(b,table(b,directory,"OwnerScopeRecord",unknown),field(b,reference.allocation(),a,"scope_id"),unknown);
            Label tls=b.label("ordinary-static-or-tls"),other=b.label("ordinary-local-owner"),authorityReady=b.label("ordinary-region-owner-ready");
            b.branchZero(eq(b,kind,b.literal(R8NativeSidecars.enumCode("ENUM_ALLOCATION_KIND","STATIC"))),tls);
            expectedField(b,ownerScope,"OwnerScopeRecord","scope_kind",R8NativeSidecars.enumCode("ENUM_SCOPE_KIND","MODULE"),owner);b.jump(authorityReady);
            b.mark(tls);b.branchZero(eq(b,kind,b.literal(R8NativeSidecars.enumCode("ENUM_ALLOCATION_KIND","TLS"))),other);
            expectedField(b,ownerScope,"OwnerScopeRecord","scope_kind",R8NativeSidecars.enumCode("ENUM_SCOPE_KIND","THREAD"),owner);b.jump(authorityReady);
            b.mark(other);if(direct)b.jump(unknown);else equal(b,field(b,reference.allocation(),a,"owner_actor_id"),actor,owner);b.mark(authorityReady);
        }else equal(b,field(b,reference.allocation(),a,"owner_actor_id"),actor,owner);
        expectedField(b,reference.allocation(),a,"shared_mode",R8NativeSidecars.enumCode("ENUM_SHARED_MODE","EXCLUSIVE"),owner);
        b.jump(atomic?owner:ownerDone);b.mark(leased);
        Reg lease=lookup(b,table(b,directory,"LeaseRecord",unknown),reference.leaseId(),unknown);
        Reg leaseState=field(b,lease,"LeaseRecord","state");require(b,not(b,eq(b,leaseState,b.literal(R8NativeSidecars.enumCode("ENUM_LEASE_STATE","UNKNOWN")))),unknown);
        constant(b,leaseState,R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE"),owner);
        equal(b,field(b,lease,"LeaseRecord","allocation_id"),reference.allocationId(),unknown);
        equal(b,field(b,lease,"LeaseRecord","generation"),reference.generation(),owner);
        if(!direct){
            equal(b,field(b,reference.descriptor(),"DescriptorHeader","owner_actor_id"),actor,owner);
            equal(b,field(b,reference.descriptor(),"DescriptorHeader","scope_id"),scope,owner);
            equal(b,field(b,reference.payload(),"ReferencePayload","owner_actor_id"),actor,owner);
        }
        Reg share=field(b,lease,"LeaseRecord","shared_scope"),accessKind=field(b,lease,"LeaseRecord","access");
        Label ordinaryLease=b.label("ref-ordinary-lease"),shareReady=b.label("ref-shared-scope-admitted");
        b.branchZero(eq(b,accessKind,b.literal(R8NativeSidecars.enumCode("ENUM_LEASE_ACCESS","SHARED_SYNC"))),ordinaryLease);
        nonzero(b,share,unknown);Reg shared=lookup(b,table(b,directory,"SharedScopeRecord",unknown),share,unknown);
        equal(b,field(b,shared,"SharedScopeRecord","mode"),field(b,reference.allocation(),a,"shared_mode"),unknown);
        equal(b,field(b,shared,"SharedScopeRecord","original_owner"),field(b,reference.allocation(),a,"scope_id"),unknown);
        Reg quiescence=field(b,shared,"SharedScopeRecord","quiescence");
        require(b,not(b,eq(b,quiescence,b.literal(R8NativeSidecars.enumCode("ENUM_QUIESCENCE","UNKNOWN")))),unknown);
        constant(b,quiescence,R8NativeSidecars.enumCode("ENUM_QUIESCENCE","ACTIVE"),owner);
        Reg controlHolder=lookup(b,table(b,directory,"OwnerScopeRecord",unknown),field(b,lease,"LeaseRecord","holder_scope"),unknown);
        nonzero(b,field(b,controlHolder,"OwnerScopeRecord","actor_id"),unknown);nonzero(b,field(b,controlHolder,"OwnerScopeRecord","lifetime_id"),unknown);
        nonzero(b,field(b,reference.allocation(),a,"sync_binding_id"),unknown);
        if(direct)b.jump(owner);else sharedMember(b,directory,reference,shared,actor,scope,owner,unknown);
        b.jump(shareReady);
        b.mark(ordinaryLease);constant(b,share,0,unknown);equal(b,field(b,lease,"LeaseRecord","holder_scope"),scope,owner);b.mark(shareReady);
        atMost(b,field(b,lease,"LeaseRecord","lower"),reference.offset(),range);
        Reg end=checkedAdd(b,reference.offset(),size,overflow);atMost(b,end,field(b,lease,"LeaseRecord","upper"),range);
        if(atomic){
            expectedField(b,lease,"LeaseRecord","access",R8NativeSidecars.enumCode("ENUM_LEASE_ACCESS","SHARED_SYNC"),owner);
            expectedField(b,reference.allocation(),a,"shared_mode",R8NativeSidecars.enumCode("ENUM_SHARED_MODE","ATOMIC_ONLY"),owner);
        }else {
            require(b,not(b,eq(b,field(b,reference.allocation(),a,"shared_mode"),b.literal(R8NativeSidecars.enumCode("ENUM_SHARED_MODE","ATOMIC_ONLY")))),owner);
            if(write)require(b,not(b,eq(b,field(b,lease,"LeaseRecord","access"),b.literal(R8NativeSidecars.enumCode("ENUM_LEASE_ACCESS","READ")))),rights);
        }
        b.mark(ownerDone);
        checkedAdd(b,reference.offset(),size,overflow);atMost(b,size,checkedSubtract(b,reference.upper(),reference.offset(),unknown),range);
        Reg base=field(b,reference.allocation(),a,"physical_base"),address=checkedAdd(b,base,reference.offset(),unknown);
        Label zero=b.label("empty-region");b.branchZero(size,zero);pointer(b,base,1,unknown);
        checkedAdd(b,address,size,unknown);aligned(b,address,alignment,align);b.mark(zero);
        Reg map=lookup(b,table(b,directory,"InitMapRecord",unknown),field(b,reference.allocation(),a,"init_bitmap_ref"),unknown);
        equal(b,field(b,map,"InitMapRecord","byte_size"),field(b,reference.allocation(),a,"size_bytes"),unknown);
        return new Access(address,reference.offset(),size,reference.allocation(),map);
    }
    private static Reg bitmapBytes(R8WordBuilder b,Reg byteSize){return add(b,binary(b,"LSHR",byteSize,b.literal(3)),not(b,eq(b,and(b,byteSize,b.literal(7)),b.literal(0))));}
    static void initialized(R8WordBuilder b,Reg directory,Access access,Label fail){
        initialized(b,directory,access,fail,fail);
    }
    static void initialized(R8WordBuilder b,Reg directory,Access access,Label uninitialized,Label unknown){
        String k="InitMapRecord";Reg size=bitmapBytes(b,field(b,access.initMap(),k,"byte_size"));
        Table initialized=slice(b,directory,field(b,access.initMap(),k,"initialized_bits"),"INIT_BITMAP",unknown);
        equal(b,initialized.used(),size,unknown);
        Reg evidence=field(b,access.initMap(),k,"evidence"),knownBase=b.fresh();
        Label knownAll=b.label("bitmap-known-all"),ready=b.label("bitmap-ready");
        b.branchZero(eq(b,evidence,b.literal(R8NativeSidecars.enumCode("ENUM_INIT_EVIDENCE","PARTIAL"))),knownAll);
        Table known=slice(b,directory,field(b,access.initMap(),k,"known_bits"),"INIT_BITMAP",unknown);
        equal(b,known.used(),size,unknown);b.move(knownBase,known.base());b.jump(ready);
        b.mark(knownAll);constant(b,evidence,R8NativeSidecars.enumCode("ENUM_INIT_EVIDENCE","KNOWN"),unknown);b.literal(knownBase,0);b.mark(ready);
        Reg cursor=b.fresh();b.literal(cursor,0);Label loop=b.label("bitmap-scan"),done=b.label("bitmap-done"),needInit=b.label("bitmap-test-init");
        b.mark(loop);b.branchZero(ult(b,cursor,access.size()),done);
        Reg bit=checkedAdd(b,access.offset(),cursor,unknown),index=binary(b,"LSHR",bit,b.literal(3)),shift=and(b,bit,b.literal(7));
        Reg mask=binary(b,"SHL",b.literal(1),shift);
        b.branchZero(knownBase,needInit);
        nonzero(b,and(b,loadByte(b,checkedAdd(b,knownBase,index,unknown),0),mask),unknown);
        b.mark(needInit);nonzero(b,and(b,loadByte(b,row(b,initialized,index,unknown),0),mask),uninitialized);
        b.move(cursor,add(b,cursor,b.literal(1)));b.jump(loop);b.mark(done);
    }
    static void copyBytes(R8WordBuilder b,Reg dst,Reg src,Reg size,boolean backwards,Label fail){
        checkedAdd(b,dst,size,fail);checkedAdd(b,src,size,fail);
        Reg index=b.fresh();if(backwards)b.move(index,size);else b.literal(index,0);
        Label loop=b.label("copy-byte"),done=b.label("copy-done");b.mark(loop);
        if(backwards){b.branchZero(index,done);b.move(index,sub(b,index,b.literal(1)));}
        else b.branchZero(ult(b,index,size),done);
        Reg value=loadByte(b,add(b,src,index),0);b.storeByte(add(b,dst,index),0,value);
        if(!backwards)b.move(index,add(b,index,b.literal(1)));b.jump(loop);b.mark(done);
    }
    private static Imm immediate(long value,int width){return new Imm(BigInteger.valueOf(value),width,"UNSIGNED");}
    private static Reg fixed(String name,int width){return new Reg(new Register("PHYSICAL",name,"GPR",width));}
    private static Mem atomicMemory(Reg address,int width){return atomicMemory(address,width,"HEAP");}
    private static Mem atomicMemory(Reg address,int width,String space){return new Mem(address.register(),null,1,BigInteger.ZERO,width,width/8,space,"BASE_ONLY");}
    private static boolean x86(R8WordBuilder b){return switch(b.target()){case T_LX,T_WX,T_MX->true;default->false;};}
    private static boolean a64(R8WordBuilder b){return switch(b.target()){case T_LA,T_WA,T_MA->true;default->false;};}
    /** Internal protected lock; it never issues an AIC synchronization event or source step. */
    static void acquire(R8WordBuilder b,Reg address){
        Label loop=b.label("protected-lock"),owned=b.label("protected-owned");
        b.mark(loop);
        Reg one=b.literal(1),old=b.fresh(),status=b.fresh();
        if(x86(b)){
            b.move(old,one);b.direct("atomic.xchg/32",Map.of("location",atomicMemory(address,32),"value",b.view(old,32)));
            b.branchZero(old,owned);b.jump(loop);
        }else if(a64(b)){
            Label tryStore=b.label("protected-exclusive");
            b.direct("ldaxr",Map.of("width64",immediate(0,1),"address",atomicMemory(address,32),"rt",b.view(old,32)));
            b.branchZero(old,tryStore);b.direct("clrex",Map.of());b.jump(loop);
            b.mark(tryStore);b.direct("stxr",Map.of("width64",immediate(0,1),"address",atomicMemory(address,32),"rt",b.view(one,32),"rs",b.view(status,32)));
            b.branchZero(status,owned);b.jump(loop);
        }else{
            b.direct("amoswap.w",Map.of("rd",old,"address",atomicMemory(address,32),"aq",immediate(1,1),"rl",immediate(0,1),"rs2",one));
            b.branchZero(old,owned);b.jump(loop);
        }
        b.mark(owned);
    }
    static void release(R8WordBuilder b,Reg address){
        if(x86(b)){
            Reg zero=b.literal(0);b.direct("mov.r_rm/32/MR",Map.of("dest",atomicMemory(address,32),"src",b.view(zero,32)));
        }else if(a64(b)){
            b.direct("stlr",Map.of("width64",immediate(0,1),"address",atomicMemory(address,32),"rt",fixed("wzr",32)));
        }else{
            b.direct("amoswap.w",Map.of("rd",fixed("x0",64),"address",atomicMemory(address,32),"aq",immediate(0,1),"rl",immediate(1,1),"rs2",fixed("x0",64)));
        }
    }
    /** One actual physical 64-bit compare/exchange attempt. Returns the observed success bit. */
    static Reg compareExchange(R8WordBuilder b,Reg address,Reg expected,Reg desired){
        return compareExchange(b,address,expected,desired,List.of(),List.of());
    }
    static Reg compareExchangeStatic(R8WordBuilder b,Reg address,Reg expected,Reg desired){
        return compareExchange(b,address,expected,desired,List.of(),List.of(),"STATIC");
    }
    private static Reg compareExchange(R8WordBuilder b,Reg address,Reg expected,Reg desired,List<String> sources,List<String> charges){
        return compareExchange(b,address,expected,desired,sources,charges,"HEAP");
    }
    private static Reg compareExchange(R8WordBuilder b,Reg address,Reg expected,Reg desired,List<String> sources,List<String> charges,String space){
        Reg success=b.fresh();b.literal(success,0);
        if(x86(b)){
            Reg accumulator=fixed("rax",64);b.move(accumulator,expected);
            if(!charges.isEmpty())b.source(sources,charges);
            b.direct("atomic.cmpxchg/64",Map.of("location",atomicMemory(address,64,space),"value",desired));
            b.direct("setcc/byte",Map.of("dest",b.view(success,8),"condition",immediate(4,4)));
        }else{
            Reg old=b.fresh(),status=b.fresh();Label mismatch=b.label("cas-mismatch"),done=b.label("cas-done");
            if(a64(b))b.direct("ldaxr",Map.of("width64",immediate(1,1),"address",atomicMemory(address,64,space),"rt",old));
            else b.direct("lr.d",Map.of("rd",old,"address",atomicMemory(address,64,space),"aq",immediate(1,1),"rl",immediate(0,1)));
            b.branchZero(eq(b,old,expected),mismatch);
            if(!charges.isEmpty())b.source(sources,charges);
            if(a64(b))b.direct("stlxr",Map.of("width64",immediate(1,1),"address",atomicMemory(address,64,space),"rt",desired,"rs",b.view(status,32)));
            else b.direct("sc.d",Map.of("rd",status,"address",atomicMemory(address,64,space),"aq",immediate(0,1),"rl",immediate(1,1),"rs2",desired));
            b.move(success,eq(b,status,b.literal(0)));b.jump(done);
            b.mark(mismatch);if(a64(b))b.direct("clrex",Map.of());b.mark(done);
        }
        return success;
    }
    static void physicalFence(R8WordBuilder b){
        if(x86(b))b.direct("fence.mfence/fixed",Map.of());
        else if(a64(b))b.direct("dmb.ish",Map.of());
        else b.direct("fence",Map.of("pred",immediate(3,4),"succ",immediate(3,4)));
    }
    static Reg emitStep(R8WordBuilder b,NativeContext ctx,StepSlot slot,OccurrenceEmitter recorder,Label rejected,Label invalid){
        return emitStep(b,ctx,slot,recorder,rejected,invalid,List.of(),List.of());
    }
    static Reg emitStep(R8WordBuilder b,NativeContext ctx,StepSlot slot,OccurrenceEmitter recorder,Label rejected,Label invalid,List<String> sourceIds,List<String> chargeIds){
        Objects.requireNonNull(recorder,"Actual protected semantic occurrence producer required");
        String ledgerKind="LedgerDirectoryPrefix",denialKind="DenialCellRecord";
        Reg ledger=ledger(b,ctx,invalid);
        Reg selectedLimit=field(b,ledger,ledgerKind,"semantic_step_limit");atMost(b,selectedLimit,b.literal(MAX_STEP_LIMIT),invalid);
        Reg gate=checkedAdd(b,ledger,b.literal(R8NativeSidecars.fieldOffset(ledgerKind,"step_gate")),invalid);aligned(b,gate,8,invalid);
        Reg denial=field(b,ledger,ledgerKind,"denial_cells");Table table=descriptor(b,denial,denialKind,22,invalid);
        equal(b,table.capacity(),field(b,ledger,ledgerKind,"denial_capacity"),invalid);
        Reg cell=rowWithinCapacity(b,table,slot.denialOrdinal(),invalid);
        equal(b,cell,slot.denialCell(),invalid);nonzero(b,field(b,cell,denialKind,"slot_id"),invalid);
        atMost(b,slot.denialOrdinal(),b.literal(0xff_ff_feL),invalid);
        nonzero(b,slot.actorId(),invalid);nonzero(b,slot.actorGeneration(),invalid);nonzero(b,slot.semanticSite(),invalid);nonzero(b,slot.diagnosticCode(),invalid);
        recorder.pending(b,slot);
        Label retry=b.label("step-cas"),open=b.label("step-open"),denied=b.label("step-denied"),empty=b.label("step-empty"),closeWon=b.label("step-close-won"),accepted=b.label("step-admitted");
        b.mark(retry);
        Reg actual=loadWord(b,gate,0),remaining=and(b,actual,b.literal(U32_MASK));atMost(b,remaining,selectedLimit,invalid);
        b.branchZero(and(b,actual,b.literal(CLOSED)),open);
        recorder.denied(b,slot,actual);b.jump(rejected);
        b.mark(open);equal(b,actual,remaining,invalid);
        b.branchZero(remaining,empty);
        Reg after=sub(b,remaining,b.literal(1)),admitted=compareExchange(b,gate,actual,after,sourceIds,chargeIds);
        b.branchZero(admitted,retry);b.jump(accepted);
        b.mark(empty);
        setField(b,cell,denialKind,"owner_actor",slot.actorId());setField(b,cell,denialKind,"actor_generation",slot.actorGeneration());
        setField(b,cell,denialKind,"semantic_site",slot.semanticSite());setField(b,cell,denialKind,"event_sequence",slot.eventSequence());
        setField(b,cell,denialKind,"diagnostic_code",slot.diagnosticCode());
        setField(b,cell,denialKind,"gate_reason",b.literal(R8NativeSidecars.enumCode("ENUM_GATE_REASON","STEP_LIMIT")));
        setField(b,cell,denialKind,"evidence_state",b.literal(R8NativeSidecars.enumCode("ENUM_EVENT_OBSERVATION","PREPARED")));
        Reg encodedSlot=binary(b,"SHL",add(b,slot.denialOrdinal(),b.literal(1)),b.literal(32));
        Reg closed=binary(b,"OR",encodedSlot,b.literal(CLOSED|(R8NativeSidecars.enumCode("ENUM_GATE_REASON","STEP_LIMIT")<<56)));
        setField(b,cell,denialKind,"observed_gate_word",closed);
        // The cell and closure identity are published before the same atomic closure attempt.
        b.branchZero(compareExchange(b,gate,actual,closed),retry);b.jump(closeWon);
        b.mark(closeWon);setField(b,cell,denialKind,"evidence_state",b.literal(R8NativeSidecars.enumCode("ENUM_EVENT_OBSERVATION","KNOWN")));b.jump(denied);
        b.mark(denied);recorder.denied(b,slot,closed);b.jump(rejected);
        b.mark(accepted);
        Reg ordinal=add(b,sub(b,selectedLimit,remaining),b.literal(1));recorder.admitted(b,slot,ordinal);return ordinal;
    }
    static Reg ledgerLock(R8WordBuilder b,Reg ledger){return add(b,ledger,b.literal(R8NativeSidecars.fieldOffset("LedgerDirectoryPrefix","ledger_lock")));}
    static Reg directoryLock(R8WordBuilder b,Reg directory){return add(b,directory,b.literal(R8NativeSidecars.fieldOffset("MemoryDirectoryPrefix","directory_lock")));}
    static Reg nextIdentity(R8WordBuilder b,Reg ledger,Label fail){
        Reg next=field(b,ledger,"LedgerDirectoryPrefix","next_identity");nonzero(b,next,fail);
        Reg future=checkedAdd(b,next,b.literal(1),fail);setField(b,ledger,"LedgerDirectoryPrefix","next_identity",future);return next;
    }
    private static Reg member(R8WordBuilder b,Table t,String first,Reg one,String second,Reg two,Label fail){
        Reg cursor=b.fresh(),found=b.fresh();b.literal(cursor,0);b.literal(found,0);
        Label loop=b.label("record-scan"),skip=b.label("record-next"),done=b.label("record-found");
        b.mark(loop);b.branchZero(ult(b,cursor,t.used()),done);Reg record=row(b,t,cursor,fail);
        b.branchZero(eq(b,field(b,record,t.kind(),first),one),skip);b.branchZero(eq(b,field(b,record,t.kind(),second),two),skip);
        constant(b,found,0,fail);b.move(found,record);
        b.mark(skip);b.move(cursor,add(b,cursor,b.literal(1)));b.jump(loop);
        b.mark(done);nonzero(b,found,fail);return found;
    }
    static Reg budgetCounter(R8WordBuilder b,Reg ledger,String metric,Reg scope,long exactLimit,Label fail){
        String k="BudgetCounterRecord";Table counters=descriptor(b,field(b,ledger,"LedgerDirectoryPrefix","counter_table"),k,20,fail);
        equal(b,counters.used(),field(b,ledger,"LedgerDirectoryPrefix","counter_count"),fail);
        Reg record=member(b,counters,"metric_code",b.literal(R8NativeSidecars.enumCode("ENUM_METRIC_KIND",metric)),"scope_identity",scope,fail);
        expectedField(b,record,k,"limit",exactLimit,fail);return record;
    }
    static Reg counterAvailable(R8WordBuilder b,Reg counter,Label fail){
        String k="BudgetCounterRecord";
        Reg remaining=checkedSubtract(b,field(b,counter,k,"limit"),field(b,counter,k,"used"),fail);
        remaining=checkedSubtract(b,remaining,field(b,counter,k,"reserved"),fail);
        return checkedSubtract(b,remaining,field(b,counter,k,"unknown_hold"),fail);
    }
    /** All coupled counters and a unique receipt must be checked before any one counter is mutated. The ledger gate is held. */
    static void reserveCounter(R8WordBuilder b,Reg counter,Reg amount,Label fail){
        atMost(b,amount,counterAvailable(b,counter,fail),fail);
        String k="BudgetCounterRecord";Reg reserved=field(b,counter,k,"reserved");
        setField(b,counter,k,"reserved",checkedAdd(b,reserved,amount,fail));
    }
    static void settleCounter(R8WordBuilder b,Reg counter,Reg reservedByReceipt,Reg consumed,boolean unknown,Label fail){
        String k="BudgetCounterRecord";
        atMost(b,consumed,reservedByReceipt,fail);
        Reg remaining=checkedSubtract(b,field(b,counter,k,"reserved"),reservedByReceipt,fail);
        Reg used=checkedAdd(b,field(b,counter,k,"used"),consumed,fail);
        Reg held=field(b,counter,k,"unknown_hold");
        if(unknown)held=checkedAdd(b,held,sub(b,reservedByReceipt,consumed),fail);
        Reg limit=field(b,counter,k,"limit");atMost(b,held,checkedSubtract(b,checkedSubtract(b,limit,used,fail),remaining,fail),fail);
        setField(b,counter,k,"reserved",remaining);setField(b,counter,k,"used",used);setField(b,counter,k,"unknown_hold",held);
    }
    record Arena(Reg identity,Reg base,Reg extent,Reg charge){}
    record Fit(Reg interval,Reg lower,Reg upper,Reg selected,Reg end,Reg address,Reg tableIndex){}
    /** First fit in the actual sorted free-interval table. Growth requires the separate approved provider route. */
    static Fit firstFit(R8WordBuilder b,Reg directory,Arena arena,Reg size,long alignment,Label exhausted,Label fail){
        if(alignment<=0||(alignment&(alignment-1))!=0)throw invalid("Exact arena allocation alignment required");
        pointer(b,arena.base(),1,fail);nonzero(b,arena.identity(),fail);nonzero(b,arena.charge(),fail);
        checkedAdd(b,arena.base(),arena.extent(),fail);
        Table intervals=table(b,directory,"FreeIntervalRecord",fail);String kind=intervals.kind();
        Reg cursor=b.fresh(),selectedRecord=b.fresh(),lower=b.fresh(),upper=b.fresh(),selected=b.fresh(),end=b.fresh(),address=b.fresh();
        b.literal(cursor,0);Label loop=b.label("arena-first-fit"),next=b.label("arena-next"),found=b.label("arena-fit");
        b.mark(loop);b.branchZero(ult(b,cursor,intervals.used()),exhausted);
        Reg interval=row(b,intervals,cursor,fail);
        b.branchZero(eq(b,field(b,interval,kind,"arena_id"),arena.identity()),next);
        b.branchZero(eq(b,field(b,interval,kind,"state"),b.literal(R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","LIVE"))),next);
        Reg lo=field(b,interval,kind,"lower"),hi=field(b,interval,kind,"upper");
        atMost(b,lo,hi,fail);atMost(b,hi,arena.extent(),fail);
        Reg padding=and(b,sub(b,b.literal(0),checkedAdd(b,arena.base(),lo,fail)),b.literal(alignment-1)),available=sub(b,hi,lo);
        b.branchZero(not(b,ult(b,available,padding)),next);
        Reg start=add(b,lo,padding),usable=sub(b,hi,start);
        b.branchZero(not(b,ult(b,usable,size)),next);
        Reg finish=add(b,start,size);
        b.move(selectedRecord,interval);b.move(lower,lo);b.move(upper,hi);b.move(selected,start);b.move(end,finish);
        b.move(address,checkedAdd(b,arena.base(),start,fail));b.jump(found);
        b.mark(next);b.move(cursor,add(b,cursor,b.literal(1)));b.jump(loop);
        b.mark(found);return new Fit(selectedRecord,lower,upper,selected,end,address,cursor);
    }
    static Reg frameDepth(R8WordBuilder b,Reg ledger,Reg worker,Reg generation,Label fail){
        String k="FrameDepthRecord";Table depths=descriptor(b,field(b,ledger,"LedgerDirectoryPrefix","depth_table"),k,21,fail);
        equal(b,depths.capacity(),field(b,ledger,"LedgerDirectoryPrefix","depth_capacity"),fail);
        Reg frame=member(b,depths,"worker_id",worker,"worker_generation",generation,fail);frameLimit(b,frame,fail);return frame;
    }
    private static Reg frameLimit(R8WordBuilder b,Reg frame,Label fail){Reg limit=field(b,frame,"FrameDepthRecord","limit");atMost(b,limit,b.literal(MAX_FRAME_DEPTH),fail);return limit;}
    static void reserveFrame(R8WordBuilder b,Reg frame,Label fail){
        String k="FrameDepthRecord";Reg remaining=checkedSubtract(b,frameLimit(b,frame,fail),field(b,frame,k,"current_depth"),fail);
        Reg reserved=field(b,frame,k,"reserved_depth");remaining=checkedSubtract(b,remaining,reserved,fail);
        remaining=checkedSubtract(b,remaining,field(b,frame,k,"unknown_hold"),fail);nonzero(b,remaining,fail);
        setField(b,frame,k,"reserved_depth",add(b,reserved,b.literal(1)));
    }
    static void settleFrame(R8WordBuilder b,Reg frame,boolean entered,boolean unknown,Label fail){
        String k="FrameDepthRecord";Reg reserved=checkedSubtract(b,field(b,frame,k,"reserved_depth"),b.literal(1),fail);
        Reg current=field(b,frame,k,"current_depth"),held=field(b,frame,k,"unknown_hold");
        if(entered)current=checkedAdd(b,current,b.literal(1),fail);if(unknown)held=checkedAdd(b,held,b.literal(1),fail);
        atMost(b,held,checkedSubtract(b,checkedSubtract(b,frameLimit(b,frame,fail),current,fail),reserved,fail),fail);
        setField(b,frame,k,"reserved_depth",reserved);setField(b,frame,k,"current_depth",current);setField(b,frame,k,"unknown_hold",held);
    }
    static void leaveFrame(R8WordBuilder b,Reg frame,Label fail){setField(b,frame,"FrameDepthRecord","current_depth",checkedSubtract(b,field(b,frame,"FrameDepthRecord","current_depth"),b.literal(1),fail));}
    static Table referencePath(R8WordBuilder b,Reg directory,Reference reference,Label fail){
        return slice(b,directory,reference.registeredPath()!=null?reference.registeredPath():field(b,reference.payload(),"ReferencePayload","reference_identity"),"PATH_STEP",fail);
    }
    static Reg samePath(R8WordBuilder b,Table a,Table c,Label fail){
        if(!a.kind().equals("PATH_STEP")||!c.kind().equals("PATH_STEP"))throw invalid("Exact protected path required");
        Reg result=b.fresh(),cursor=b.fresh();b.literal(result,0);b.literal(cursor,0);
        Label loop=b.label("path-compare"),same=b.label("path-equal"),done=b.label("path-done");
        b.branchZero(eq(b,a.used(),c.used()),done);b.mark(loop);b.branchZero(ult(b,cursor,a.used()),same);
        Reg one=row(b,a,cursor,fail),other=row(b,c,cursor,fail);
        for(int offset=0;offset<R8NativeSidecars.stride("PathStepRecord");offset+=8)b.branchZero(eq(b,loadWord(b,one,offset),loadWord(b,other,offset)),done);
        b.move(cursor,add(b,cursor,b.literal(1)));b.jump(loop);b.mark(same);b.literal(result,1);b.mark(done);return result;
    }
    static Reg typedCell(R8WordBuilder b,Reg directory,Reference ref,Reg typeIndex,Reg size,boolean read,Label fail){
        return typedCell(b,directory,ref,typeIndex,size,read,false,fail,fail);
    }
    /** A known moved or invalidated plain/managed destination can be restored by a separately guarded typed store. */
    static Reg typedCell(R8WordBuilder b,Reg directory,Reference ref,Reg typeIndex,Reg size,boolean read,boolean revive,Label fail,Label unknown){
        String k="TypedCellRecord";Table ids=slice(b,directory,field(b,ref.allocation(),"AllocationHeader","cell_table_ref"),"ID_WORD",fail);
        Table cells=table(b,directory,k,fail),path=referencePath(b,directory,ref,fail);
        Reg limit=checkedAdd(b,ref.offset(),size,fail),cursor=b.fresh(),matched=b.fresh(),matchedLive=b.fresh();
        b.literal(cursor,0);b.literal(matched,0);b.literal(matchedLive,0);Label loop=b.label("typed-cell-scan"),next=b.label("typed-cell-next"),done=b.label("typed-cell-done");
        b.mark(loop);b.branchZero(ult(b,cursor,ids.used()),done);
        Reg c=lookup(b,cells,loadWord(b,row(b,ids,cursor,fail),0),fail);
        equal(b,field(b,c,k,"allocation_id"),ref.allocationId(),fail);equal(b,field(b,c,k,"generation"),ref.generation(),fail);
        b.branchZero(eq(b,field(b,c,k,"type_index"),typeIndex),next);b.branchZero(eq(b,field(b,c,k,"lower"),ref.offset()),next);
        b.branchZero(eq(b,field(b,c,k,"upper"),limit),next);
        Table selected=slice(b,directory,field(b,c,k,"path_slice"),"PATH_STEP",fail);
        b.branchZero(samePath(b,path,selected,fail),next);
        Reg state=field(b,c,k,"value_state");
        require(b,not(b,eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","UNKNOWN")))),unknown);
        if(read)b.branchZero(eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","VALID"))),next);
        else if(revive){
            Label previous=b.label("typed-cell-restore-previous");b.branchZero(eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","VALID"))),previous);
            constant(b,matchedLive,0,unknown);b.literal(matchedLive,1);b.move(matched,c);b.jump(next);b.mark(previous);
            Reg restorable=binary(b,"OR",eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","UNINITIALIZED"))),
                    binary(b,"OR",eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","MOVED"))),eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","INVALIDATED")))));
            b.branchZero(and(b,restorable,not(b,matchedLive)),next);b.move(matched,c);b.jump(next);
        }else b.branchZero(binary(b,"OR",eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","VALID"))),eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","UNINITIALIZED")))),next);
        if(!revive||read){constant(b,matched,0,fail);b.move(matched,c);}
        b.mark(next);b.move(cursor,add(b,cursor,b.literal(1)));b.jump(loop);
        b.mark(done);nonzero(b,matched,fail);
        if(read)expectedField(b,matched,k,"initialized",R8NativeSidecars.enumCode("ENUM_INIT_STATE","INITIALIZED"),fail);
        return matched;
    }
    static void clockBefore(R8WordBuilder b,Reg directory,Reg oldId,Reg currentId,Label race,Label fail){
        String c="ClockRecord";
        Table clocks=table(b,directory,c,fail);
        Reg current=lookup(b,clocks,currentId,fail);
        Table now=slice(b,directory,field(b,current,c,"clock_entries"),"CLOCK_ENTRY",fail);
        equal(b,now.used(),field(b,current,c,"entry_count"),fail);
        clockBefore(b,directory,oldId,now,race,fail);
    }
    /** Compare against actual staged immutable clock entries without publishing an unstarted event. */
    static void clockBefore(R8WordBuilder b,Reg directory,Reg oldId,Table now,Label race,Label fail){
        String c="ClockRecord",entry="ClockEntryRecord";
        Reg old=lookup(b,table(b,directory,c,fail),oldId,fail);
        Table a=slice(b,directory,field(b,old,c,"clock_entries"),"CLOCK_ENTRY",fail);
        equal(b,a.used(),field(b,old,c,"entry_count"),fail);
        Reg i=b.fresh();b.literal(i,0);Label loop=b.label("clock-before"),done=b.label("clock-ordered");
        b.mark(loop);b.branchZero(ult(b,i,a.used()),done);
        Reg previous=row(b,a,i,fail),actor=field(b,previous,entry,"actor_id"),generation=field(b,previous,entry,"actor_generation"),tick=field(b,previous,entry,"tick");
        Reg j=b.fresh(),observed=b.fresh();b.literal(j,0);b.literal(observed,0);
        Label scan=b.label("clock-find"),skip=b.label("clock-next"),found=b.label("clock-found");
        b.mark(scan);b.branchZero(ult(b,j,now.used()),found);
        Reg candidate=row(b,now,j,fail);
        b.branchZero(eq(b,field(b,candidate,entry,"actor_id"),actor),skip);b.branchZero(eq(b,field(b,candidate,entry,"actor_generation"),generation),skip);
        b.move(observed,field(b,candidate,entry,"tick"));b.jump(found);
        b.mark(skip);b.move(j,add(b,j,b.literal(1)));b.jump(scan);
        b.mark(found);atMost(b,tick,observed,race);b.move(i,add(b,i,b.literal(1)));b.jump(loop);b.mark(done);
    }
    /** Exact conflict guard. The corresponding split/update is part of the same staged transaction. */
    static void racePreflight(R8WordBuilder b,Reg directory,Reference ref,Reg length,Reg currentClock,boolean write,Label race,Label fail){
        String c="ClockRecord";
        Reg current=lookup(b,table(b,directory,c,fail),currentClock,fail);
        Table now=slice(b,directory,field(b,current,c,"clock_entries"),"CLOCK_ENTRY",fail);
        equal(b,now.used(),field(b,current,c,"entry_count"),fail);
        racePreflight(b,directory,ref,length,now,write,race,fail);
    }
    static void racePreflight(R8WordBuilder b,Reg directory,Reference ref,Reg length,Table currentClock,boolean write,Label race,Label fail){
        String k="RaceIntervalRecord";Table intervals=table(b,directory,k,fail);
        Reg end=checkedAdd(b,ref.offset(),length,fail),i=b.fresh();b.literal(i,0);
        Table locations=table(b,directory,"AtomicLocationRecord",fail);Reg at=b.fresh();b.literal(at,0);
        Label atomicLoop=b.label("race-atomic-check"),atomicNext=b.label("race-atomic-next"),atomicDone=b.label("race-atomic-done");
        b.branchZero(length,atomicDone);b.mark(atomicLoop);b.branchZero(ult(b,at,locations.used()),atomicDone);Reg loc=row(b,locations,at,fail);
        b.branchZero(eq(b,field(b,loc,locations.kind(),"allocation_id"),ref.allocationId()),atomicNext);
        b.branchZero(eq(b,field(b,loc,locations.kind(),"generation"),ref.generation()),atomicNext);
        b.branchZero(eq(b,field(b,loc,locations.kind(),"location_state"),b.literal(R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","LIVE"))),atomicNext);
        Reg atomicOverlap=and(b,ult(b,ref.offset(),field(b,loc,locations.kind(),"upper")),ult(b,field(b,loc,locations.kind(),"lower"),end));
        constant(b,atomicOverlap,0,race);b.mark(atomicNext);b.move(at,add(b,at,b.literal(1)));b.jump(atomicLoop);b.mark(atomicDone);
        Label loop=b.label("race-check"),next=b.label("race-next"),done=b.label("race-ready");b.branchZero(length,done);b.mark(loop);
        b.branchZero(ult(b,i,intervals.used()),done);Reg interval=row(b,intervals,i,fail);
        b.branchZero(eq(b,field(b,interval,k,"allocation_id"),ref.allocationId()),next);
        b.branchZero(eq(b,field(b,interval,k,"generation"),ref.generation()),next);
        Reg lo=field(b,interval,k,"lower"),hi=field(b,interval,k,"upper");require(b,ult(b,lo,hi),fail);
        b.branchZero(and(b,ult(b,ref.offset(),hi),ult(b,lo,end)),next);
        Reg last=field(b,interval,k,"last_write_clock");Label reads=b.label("race-read-clocks");
        b.branchZero(last,reads);clockBefore(b,directory,last,currentClock,race,fail);b.mark(reads);
        if(write){
            Table readers=slice(b,directory,field(b,interval,k,"ordinary_reads"),"READ_CLOCK_ENTRY",fail);
            Reg j=b.fresh();b.literal(j,0);Label scan=b.label("race-reader"),finish=b.label("race-readers-done");b.mark(scan);
            b.branchZero(ult(b,j,readers.used()),finish);Reg r=row(b,readers,j,fail);
            clockBefore(b,directory,field(b,r,"ReadClockEntry","observed_clock"),currentClock,race,fail);
            b.move(j,add(b,j,b.literal(1)));b.jump(scan);b.mark(finish);
        }
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(loop);b.mark(done);
    }
}
