package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeArenaAllocator.MetadataBacking;
import aic.R8NativeArenaAllocator.Runtime;
import aic.R8NativeFrameAdmission.Region;
import aic.R8NativeFrameAdmission.Root;
import aic.R8NativeGuardLowering.NativeContext;
import aic.R8NativeLifecycleRegistry.Authority;
import aic.R8NativeLifecycleRegistry.Claim;
import aic.R8NativeLifecycleRegistry.Publication;
import aic.R8NativeLifecycleRegistry.Reservation;
import aic.R8NativeModuleLifecycleLowering.BoundPlan;
import aic.R8NativeModuleLifecycleLowering.Instance;
import aic.R8NativeOperationEvents.MemoryRun;
import java.nio.charset.StandardCharsets;
import java.util.HexFormat;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import static aic.R8NativeGuardLowering.*;

/** One exact process-owned lifecycle registry in the admitted protected arena.
 * The retained registry publication, not a guessed allocation address, authorizes later lookups. */
final class R8InstalledLifecycleRegistry implements Authority {
    static final long RESERVED=120, CLAIMED=121, PUBLISHED=122, CANCELLED=123;
    private static final long MAGIC=word("AICLIFE1".getBytes(StandardCharsets.US_ASCII),0);
    private static final String ALLOCATION="AllocationHeader", SCOPE="OwnerScopeRecord";
    private record Backing(Runtime runtime,MetadataBacking actual,MemoryRun events,Reg allocation,Reg scope,Reg lifetime,Reg publication,Reg cancelInterval) {}
    private final Map<Reservation,Backing> prepared=new IdentityHashMap<>();

    private static Reg code(R8WordBuilder b,String domain,String value){return b.literal(R8NativeSidecars.enumCode(domain,value));}
    private static Runtime runtime(R8WordBuilder b,NativeContext c,Root root,Reg scope,Label bad){
        return new Runtime(c,R8NativeOperationGuardRoot.validatedArenaDirectory(b,c,bad),root.actor(),scope);
    }
    private static Reg selectEvent(R8WordBuilder b,Root root,R8NativeOperationEvents.Roots roots,long kind,Label bad){
        Reg found=b.literal(0),i=b.literal(0),used=loadWord(b,roots.guard(),160);
        atMost(b,used,roots.memoryCapacity(),bad);
        Label scan=b.label("lifecycle-retained-event-scan"),next=b.label("lifecycle-retained-event-next"),done=b.label("lifecycle-retained-event-selected");
        b.mark(scan);b.branchZero(ult(b,i,used),done);
        Reg row=checkedAdd(b,roots.memoryBase(),checkedMultiply(b,i,R8NativeOperationGuardRoot.MEMORY_EVENT_BYTES,bad),bad);b.pointer(row,"HEAP");
        b.branchZero(eq(b,loadWord(b,row,72),b.literal(kind)),next);
        b.branchZero(eq(b,loadWord(b,row,80),b.literal(R8NativeOperationEvents.KNOWN)),next);
        equal(b,loadWord(b,row,16),root.instance(),bad);equal(b,loadWord(b,row,24),root.generation(),bad);
        equal(b,loadWord(b,row,40),root.actor(),bad);equal(b,loadWord(b,row,48),root.actorGeneration(),bad);
        equal(b,loadWord(b,row,128),root.worker(),bad);equal(b,loadWord(b,row,136),root.workerGeneration(),bad);
        constant(b,found,0,bad);b.move(found,row);
        b.mark(next);b.move(i,checkedAdd(b,i,b.literal(1),bad));b.jump(scan);b.mark(done);return found;
    }
    private static Reg payload(R8WordBuilder b,Reg row,int index){return loadWord(b,row,R8NativeOperationEvents.MEMORY_PAYLOAD+8L*index);}
    private static Reg publish(R8WordBuilder b,MemoryRun events,long kind,List<Reg> facts,Label bad){
        Reg row=R8NativeOperationEvents.memoryRow(b,events,bad),id=loadWord(b,row,0);nonzero(b,id,bad);
        R8NativeOperationEvents.publishMemory(b,events,row,kind,facts,bad);
        constant(b,loadWord(b,row,72),kind,bad);constant(b,loadWord(b,row,80),R8NativeOperationEvents.KNOWN,bad);
        for(int i=0;i<facts.size();i++)equal(b,payload(b,row,i),facts.get(i),bad);
        return id;
    }
    @Override public Reservation reserve(R8WordBuilder b,NativeContext c,Root root,BoundPlan plan,long headerExtent,long rowExtent,Label denied,Label unknown){
        R8NativeFrameAdmission.verifyRoot(b,c,root,denied);
        var actor=R8NativeActorLowering.privateFrameRows(b,c,denied);constant(b,field(b,actor.depthRow(),"FrameDepthRecord","current_depth"),0,denied);
        var rt=runtime(b,c,root,actor.activeScope(),denied);var roots=R8NativeOperationEvents.roots(b,c,denied);
        MemoryRun events=R8NativeOperationEvents.reserveAdapterMemory(b,rt,roots,root,root.observation(),4,denied,unknown);
        var ids=R8NativeArenaAllocator.reserveIdentityRange(b,rt,b.literal(6),unknown);
        Reg scope=ids.next(b,unknown),allocation=ids.next(b,unknown),lifetime=ids.next(b,unknown),interval=ids.next(b,unknown),publication=ids.next(b,unknown),cancelInterval=ids.next(b,unknown);
        long total=Math.addExact(headerExtent,rowExtent);Reg bytes=b.literal(total),one=b.literal(1),zero=b.literal(0);
        Reg gate=directoryLock(b,root.directory());Label bad=b.label("lifecycle-registry-reservation-unresolved"),unavailable=b.label("lifecycle-registry-no-storage"),ready=b.label("lifecycle-registry-reserved");acquire(b,gate);
        constant(b,selectEvent(b,root,roots,RESERVED,bad),0,bad);
        MetadataBacking actual=R8NativeArenaAllocator.prepareMetadataBacking(b,rt,root.directory(),bytes,interval,unavailable,bad);
        Reg header=actual.address();b.pointer(header,"HEAP");Reg rowsAddress=rowExtent==0?zero:checkedAdd(b,header,b.literal(headerExtent),bad);
        if(rowExtent!=0)b.pointer(rowsAddress,"HEAP");
        var owner=new R8NativeMemoryTransaction.NewRecord(SCOPE,Map.of("owner_scope_id",scope,"actor_id",root.actor(),"scope_kind",code(b,"ENUM_SCOPE_KIND","HEAP_OWNER"),"scope_identity",allocation,"lifetime_id",lifetime));
        var backing=new R8NativeMemoryTransaction.NewRecord(ALLOCATION,Map.ofEntries(
                Map.entry("allocation_id",allocation),Map.entry("generation",one),Map.entry("kind",code(b,"ENUM_ALLOCATION_KIND","HEAP")),Map.entry("state",code(b,"ENUM_ALLOC_STATE","LIVE")),
                Map.entry("size_bytes",bytes),Map.entry("alignment_bytes",b.literal(8)),Map.entry("physical_base",header),Map.entry("charged_extent_bytes",bytes),
                Map.entry("owner_actor_id",root.actor()),Map.entry("scope_id",scope),Map.entry("rights_mask",b.literal(3)),Map.entry("shared_mode",code(b,"ENUM_SHARED_MODE","EXCLUSIVE")),
                Map.entry("sync_binding_id",zero),Map.entry("init_bitmap_ref",zero),Map.entry("cell_table_ref",zero),Map.entry("lease_table_ref",zero),Map.entry("pin_count",zero),
                Map.entry("charge_id",actual.charge()),Map.entry("region_contract_id",actual.arenaId()),Map.entry("lifetime_id",lifetime)));
        var ownerInsertion=R8NativeMemoryTransaction.prepareInsertion(b,table(b,root.directory(),SCOPE,bad),List.of("owner_scope_id"),List.of(owner),unavailable);
        var allocationInsertion=R8NativeMemoryTransaction.prepareInsertion(b,table(b,root.directory(),ALLOCATION,bad),List.of("allocation_id"),List.of(backing),unavailable);
        R8NativeArenaAllocator.commitMetadataBacking(b,actual);R8NativeMemoryTransaction.applyInsertion(b,ownerInsertion);R8NativeMemoryTransaction.applyInsertion(b,allocationInsertion);
        Reg i=b.literal(0);Label clear=b.label("lifecycle-registry-zero"),cleared=b.label("lifecycle-registry-zero-complete");
        b.mark(clear);b.branchZero(ult(b,i,bytes),cleared);Reg address=checkedAdd(b,header,i,bad);b.pointer(address,"HEAP");b.storeWord(address,0,zero);b.move(i,checkedAdd(b,i,b.literal(8),bad));b.jump(clear);b.mark(cleared);
        physicalFence(b);Reg obs=publish(b,events,RESERVED,List.of(allocation,scope,lifetime,header,bytes,rowsAddress,b.literal(rowExtent),actual.charge(),publication,root.observation()),bad);
        Region headerRegion=new Region("HEAP","HEAP_OWNER",header,allocation,one,scope,allocation,lifetime,actual.charge(),actual.arenaId(),obs);
        Region rowRegion=rowExtent==0?null:new Region("HEAP","HEAP_OWNER",rowsAddress,allocation,one,scope,allocation,lifetime,actual.charge(),actual.arenaId(),obs);
        R8NativeFrameAdmission.verifyBackingLocked(b,root,headerRegion,headerExtent,8,true,bad);
        if(rowRegion!=null)R8NativeFrameAdmission.verifyBackingLocked(b,root,rowRegion,rowExtent,8,true,bad);
        release(b,gate);b.jump(ready);
        b.mark(unavailable);R8NativeOperationEvents.finishMemory(b,events,bad);release(b,gate);b.jump(denied);
        b.mark(bad);release(b,gate);b.jump(unknown);b.mark(ready);
        Instance instance=new Instance(header,b.literal(headerExtent),actual.charge(),rowsAddress,b.literal(rowExtent),rowRegion==null?zero:actual.charge(),
                allocation,one,root.instance(),root.run(),root.generation(),root.authority(),root.authority(),root.actor(),root.actorGeneration(),actor.activeScope(),obs);
        Reservation result=new Reservation(instance,headerRegion,rowRegion,obs,root.observation(),publication);
        prepared.put(result,new Backing(rt,actual,events,allocation,scope,lifetime,publication,cancelInterval));return result;
    }

    private Backing backing(Reservation reservation){Backing result=prepared.get(reservation);if(result==null)throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual lifecycle backing selection absent");return result;}
    @Override public Claim claimLocked(R8WordBuilder b,NativeContext c,Root root,BoundPlan plan,Reservation reservation,Label unknown){
        Backing actual=backing(reservation);Instance instance=reservation.instance();
        constant(b,loadWord(b,instance.registry(),0),0,unknown);
        Reg observation=publish(b,actual.events(),CLAIMED,List.of(reservation.reservation(),instance.identity(),instance.generation(),reservation.publicationSlot(),instance.registry(),root.observation()),unknown);
        return new Claim(b.literal(0),reservation.reservation(),instance.identity(),instance.generation(),reservation.publicationSlot(),observation);
    }
    @Override public Publication publishLocked(R8WordBuilder b,NativeContext c,Root root,BoundPlan plan,Reservation reservation,Claim claim,Label unknown){
        Backing actual=backing(reservation);Instance instance=reservation.instance();
        constant(b,loadWord(b,instance.registry(),0),MAGIC,unknown);
        Reg observation=publish(b,actual.events(),PUBLISHED,List.of(reservation.reservation(),actual.allocation(),actual.scope(),actual.lifetime(),instance.registry(),instance.rows(),instance.rowsExtent(),instance.headerCharge(),claim.observation(),root.observation()),unknown);
        R8NativeOperationEvents.finishMemory(b,actual.events(),unknown);
        return new Publication(reservation.reservation(),instance.identity(),instance.generation(),reservation.publicationSlot(),claim.observation(),observation);
    }
    @Override public Reg cancelUnstarted(R8WordBuilder b,NativeContext c,Root root,BoundPlan plan,Reservation reservation,Reg refusal,Label unknown){
        Backing actual=backing(reservation);Reg gate=directoryLock(b,root.directory());Label bad=b.label("lifecycle-registry-cancel-unproved"),done=b.label("lifecycle-registry-cancel-observed");acquire(b,gate);
        // A validation failure without an independent no-start refusal cannot authorize return.
        nonzero(b,refusal,bad);constant(b,actual.events().cursor(),1,bad);
        R8NativeFrameAdmission.verifyBackingLocked(b,root,reservation.header(),R8NativeModuleLifecycleLowering.HEADER_BYTES,8,true,bad);
        constant(b,loadWord(b,reservation.instance().registry(),0),0,bad);
        Reg header=lookup(b,table(b,root.directory(),ALLOCATION,bad),actual.allocation(),bad);
        R8NativeArenaAllocator.releaseMetadataBackingLocked(b,actual.runtime(),root.directory(),actual.actual(),actual.cancelInterval(),bad,bad);
        setField(b,header,ALLOCATION,"state",code(b,"ENUM_ALLOC_STATE","RETIRED"));physicalFence(b);
        Reg result=publish(b,actual.events(),CANCELLED,List.of(reservation.reservation(),actual.allocation(),refusal),bad);
        R8NativeOperationEvents.finishMemory(b,actual.events(),bad);release(b,gate);b.jump(done);
        b.mark(bad);release(b,gate);b.jump(unknown);b.mark(done);return result;
    }
    @Override public void holdLocked(R8WordBuilder b,NativeContext c,Root root,BoundPlan plan,Reservation reservation,Claim attempted){
        Backing actual=backing(reservation);Label exhausted=b.label("lifecycle-retention-hold-exhausted"),ready=b.label("lifecycle-retention-held");
        // The precharged event retains UNKNOWN without modifying or returning the possible registry.
        R8NativeOperationEvents.unknownMemory(b,actual.events(),exhausted);b.jump(ready);
        b.mark(exhausted);b.jump(ready);b.mark(ready);
    }
    /** A later semantic helper obtains the same retained process registry by actual guard event,
     * then revalidates the adopted header and backing before consuming any lifecycle state. */
    static Instance lookupInstance(R8WordBuilder b,NativeContext c,Root root,BoundPlan plan,Label unknown){
        R8NativeFrameAdmission.verifyRoot(b,c,root,unknown);var roots=R8NativeOperationEvents.roots(b,c,unknown);
        Reg gate=directoryLock(b,root.directory());Label bad=b.label("lifecycle-published-lookup-invalid"),ready=b.label("lifecycle-published-lookup-ready");acquire(b,gate);
        Reg source=selectEvent(b,root,roots,PUBLISHED,bad);nonzero(b,source,bad);
        Reg allocation=payload(b,source,1),scope=payload(b,source,2),lifetime=payload(b,source,3),header=payload(b,source,4),rows=payload(b,source,5),rowsExtent=payload(b,source,6),charge=payload(b,source,7);
        equal(b,payload(b,source,9),root.observation(),bad);
        Reg event=loadWord(b,source,0),one=b.literal(1);nonzero(b,event,bad);
        long extent=Math.multiplyExact((long)plan.rows.size(),R8NativeModuleLifecycleLowering.ROW_BYTES);constant(b,rowsExtent,extent,bad);
        Reg allocationRecord=lookup(b,table(b,root.directory(),ALLOCATION,bad),allocation,bad);Reg arena=field(b,allocationRecord,ALLOCATION,"region_contract_id");
        Region headerRegion=new Region("HEAP","HEAP_OWNER",header,allocation,one,scope,allocation,lifetime,charge,arena,event);
        R8NativeFrameAdmission.verifyBackingLocked(b,root,headerRegion,R8NativeModuleLifecycleLowering.HEADER_BYTES,8,true,bad);
        if(extent==0)constant(b,rows,0,bad);else R8NativeFrameAdmission.verifyBackingLocked(b,root,new Region("HEAP","HEAP_OWNER",rows,allocation,one,scope,allocation,lifetime,charge,arena,event),extent,8,true,bad);
        constant(b,loadWord(b,header,0),MAGIC,bad);byte[] digest=HexFormat.of().parseHex(plan.resolved.initPlan().sha256());
        for(int i=0;i<4;i++)constant(b,loadWord(b,header,72+8L*i),word(digest,8*i),bad);
        equal(b,loadWord(b,header,56),allocation,bad);constant(b,loadWord(b,header,64),1,bad);
        equal(b,loadWord(b,header,104),rows,bad);equal(b,loadWord(b,header,128),rowsExtent,bad);equal(b,loadWord(b,header,160),charge,bad);
        equal(b,loadWord(b,header,168),root.authority(),bad);var actor=R8NativeActorLowering.privateFrameRows(b,c,bad);
        release(b,gate);b.jump(ready);b.mark(bad);release(b,gate);b.jump(unknown);b.mark(ready);
        return new Instance(header,b.literal(R8NativeModuleLifecycleLowering.HEADER_BYTES),charge,rows,rowsExtent,extent==0?b.literal(0):charge,
                allocation,one,root.instance(),root.run(),root.generation(),root.authority(),root.authority(),root.actor(),root.actorGeneration(),actor.activeScope(),event);
    }
}
