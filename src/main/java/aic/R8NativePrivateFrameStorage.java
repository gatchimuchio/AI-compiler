package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeArenaAllocator.PrivatePacketRole;
import aic.R8NativeArenaAllocator.Runtime;
import aic.R8NativeFrameAdmission.FrameTicket;
import aic.R8NativeFrameAdmission.Frames;
import aic.R8NativeFrameAdmission.Root;
import aic.R8NativeGuardLowering.NativeContext;
import aic.R8NativeHelperPlans.FrameShape;
import aic.R8NativeHelperPlans.FunctionEntry;
import aic.R8NativeProtectedCalls.Calling;
import aic.R8NativePrivateReceipts.Role;
import aic.R8NativePrivateReceipts.RoleBacking;
import aic.R8NativeOperationEvents.MemoryRun;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import static aic.R8NativeGuardLowering.*;

/** Native ValueFrame storage and recipient owner-scope publication from the actual charged arena. */
final class R8NativePrivateFrameStorage {
    private static final String OWNER="OwnerScopeRecord",DEPTH="FrameDepthRecord",IDENTITY="IdentityRecord";
    private R8NativePrivateFrameStorage(){}
    record CallIdentity(Reg ticket,Reg resourceReservation){}
    record Reservation(Calling calling,List<RoleBacking> backing,Reg generation,Reg parentIdentity,Reg parentLifetime,Reg module,Reg function,Reg beforeEffectObservation){
        Reservation{backing=List.copyOf(backing);}
    }
    record HelperReservation(Frames frames,Reg reservation,List<RoleBacking> backing,Reg parentIdentity,Reg parentLifetime,MemoryRun completion){
        HelperReservation{backing=List.copyOf(backing);}
    }
    private record Owner(Reg scope,Reg identity,Reg lifetime){}

    /** Select the exact identity before requesting the installed receipt/stack admission. */
    static CallIdentity callIdentity(R8WordBuilder b,NativeContext context,Root root,Label refused){
        R8NativeFrameAdmission.verifyRoot(b,context,root,refused);
        var active=R8NativeActorLowering.privateFrameRows(b,context,refused);
        var ids=R8NativeArenaAllocator.reserveIdentityRange(b,runtime(b,context,root,active.activeScope(),refused),b.literal(2),refused);
        return new CallIdentity(ids.next(b,refused),ids.next(b,refused));
    }

    /** Call from a provider that has already acquired the exact before-effect evidence/retention reservation. */
    static Reservation reserve(R8WordBuilder b,NativeContext context,Root root,FunctionEntry entry,String parentKind,
                               CallIdentity identities,Reg beforeEffectObservation,Reg immutablePlan,Label refused,Label unknown){
        R8NativeFrameAdmission.verifyRoot(b,context,root,unknown);nonzero(b,beforeEffectObservation,refused);
        var active=R8NativeActorLowering.privateFrameRows(b,context,unknown);
        Runtime runtime=runtime(b,context,root,active.activeScope(),unknown);
        int roles=roleCount(entry.args(),entry.result());
        if(!parentKind.equals("FUNCTION_FRAME"))throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Nonsemantic private frame allocation requires its admitted adapter reservation");
        MemoryRun events=memoryEvents(b,runtime,roles,refused,unknown);
        return reservePacket(b,root,entry,parentKind,identities,beforeEffectObservation,immutablePlan,active,runtime,events,refused,unknown);
    }
    /** Root adapters have an actual THREAD owner, with canonical absent semantic occurrence. */
    static Reservation reserveAdapter(R8WordBuilder b,NativeContext context,Root root,FunctionEntry entry,
                                     CallIdentity identities,Reg beforeEffectObservation,Reg immutablePlan,Reg sourceSite,Label refused,Label unknown){
        R8NativeFrameAdmission.verifyRoot(b,context,root,unknown);nonzero(b,beforeEffectObservation,refused);
        var active=R8NativeActorLowering.privateFrameRows(b,context,unknown);Runtime runtime=runtime(b,context,root,active.activeScope(),unknown);
        int count=roleCount(entry.args(),entry.result());
        MemoryRun events=R8NativeOperationEvents.reserveAdapterMemory(b,runtime,R8NativeOperationEvents.roots(b,context,unknown),root,sourceSite,count,refused,unknown);
        return reservePacket(b,root,entry,"THREAD",identities,beforeEffectObservation,immutablePlan,active,runtime,events,refused,unknown);
    }
    private static Reservation reservePacket(R8WordBuilder b,Root root,FunctionEntry entry,String parentKind,CallIdentity identities,
                                             Reg beforeEffectObservation,Reg immutablePlan,R8NativeActorLowering.PrivateFrameRows active,Runtime runtime,
                                             MemoryRun events,Label refused,Label unknown){
        int roles=roleCount(entry.args(),entry.result());
        // Reserve all identities before taking the directory gate. A consumed but unused identity is
        // never reissued; no ledger lock is acquired while the memory directory is held.
        var ids=R8NativeArenaAllocator.reserveIdentityRange(b,runtime,b.literal(3L+roles),refused);
        Reg ticket=identities.ticket(),reservation=identities.resourceReservation(),recipient=ids.next(b,unknown),lifetime=ids.next(b,unknown),interval=ids.next(b,unknown);
        List<PrivatePacketRole> requested=roles(b,entry.args(),entry.result(),ids,events,unknown);
        Reg gate=directoryLock(b,root.directory());Label noStart=b.label("private-frame-storage-unavailable"),failed=b.label("private-frame-storage-unresolved"),ready=b.label("private-frame-storage-ready");
        acquire(b,gate);Owner parent=owner(b,root,active.activeScope(),parentKind,failed);
        Reg module=identity(b,root.directory(),"MODULE",entry.graph().moduleId(),null,failed);
        Reg function=identity(b,root.directory(),"FUNCTION",entry.function().id(),module,failed);
        var scope=new R8NativeMemoryTransaction.NewRecord(OWNER,Map.of("owner_scope_id",recipient,"actor_id",root.actor(),"scope_kind",b.literal(R8NativeSidecars.enumCode("ENUM_SCOPE_KIND","FUNCTION_FRAME")),"scope_identity",function,"lifetime_id",lifetime));
        List<RoleBacking> backing=R8NativeArenaAllocator.allocatePrivatePacketLocked(b,runtime,root.directory(),requested,parentKind,parent.identity(),parent.lifetime(),interval,scope,noStart,failed);
        for(var role:backing)observeRole(b,root,events,role,reservation,immutablePlan,failed);
        // Confirm the recipient row actually exists after the complete transaction.
        Reg observed=lookup(b,table(b,root.directory(),OWNER,failed),recipient,failed);equal(b,field(b,observed,OWNER,"actor_id"),root.actor(),failed);
        equal(b,field(b,observed,OWNER,"scope_identity"),function,failed);equal(b,field(b,observed,OWNER,"lifetime_id"),lifetime,failed);
        constant(b,field(b,observed,OWNER,"scope_kind"),R8NativeSidecars.enumCode("ENUM_SCOPE_KIND","FUNCTION_FRAME"),failed);
        Reg depth=field(b,active.depthRow(),DEPTH,"current_depth"),reserved=field(b,active.depthRow(),DEPTH,"reserved_depth"),held=field(b,active.depthRow(),DEPTH,"unknown_hold");
        release(b,gate);b.jump(ready);b.mark(noStart);R8NativeOperationEvents.finishMemory(b,events,failed);release(b,gate);b.jump(refused);b.mark(failed);release(b,gate);b.jump(unknown);b.mark(ready);
        FrameTicket frame=new FrameTicket(ticket,reservation,b.literal(0),b.literal(0),parent.scope(),recipient,function,lifetime,depth,reserved,held);
        return new Reservation(new Calling(frames(backing),frame),backing,b.literal(1),parent.identity(),parent.lifetime(),module,function,beforeEffectObservation);
    }

    /** Helpers share the current semantic frame and never allocate/increment its depth. */
    static HelperReservation reserveHelper(R8WordBuilder b,NativeContext context,Root root,FrameShape args,FrameShape result,
                                           Reg immutablePlan,Label refused,Label unknown){
        R8NativeFrameAdmission.verifyRoot(b,context,root,unknown);nonzero(b,immutablePlan,refused);
        var active=R8NativeActorLowering.privateFrameRows(b,context,unknown);Runtime runtime=runtime(b,context,root,active.activeScope(),unknown);
        int roles=roleCount(args,result);MemoryRun events=memoryEvents(b,runtime,roles+1,refused,unknown);
        var ids=R8NativeArenaAllocator.reserveIdentityRange(b,runtime,b.literal(1L+roles),refused);
        Reg reservation=loadWord(b,events.first(),8),interval=ids.next(b,unknown);List<PrivatePacketRole> requested=roles(b,args,result,ids,events,unknown);
        Reg gate=directoryLock(b,root.directory());Label noStart=b.label("private-helper-storage-unavailable"),failed=b.label("private-helper-storage-unresolved"),ready=b.label("private-helper-storage-ready");
        acquire(b,gate);Owner parent=owner(b,root,active.activeScope(),"FUNCTION_FRAME",failed);
        List<RoleBacking> backing=R8NativeArenaAllocator.allocatePrivatePacketLocked(b,runtime,root.directory(),requested,"FUNCTION_FRAME",parent.identity(),parent.lifetime(),interval,null,noStart,failed);
        for(var role:backing)observeRole(b,root,events,role,reservation,immutablePlan,failed);
        release(b,gate);b.jump(ready);b.mark(noStart);R8NativeOperationEvents.finishMemory(b,events,failed);release(b,gate);b.jump(refused);b.mark(failed);release(b,gate);b.jump(unknown);b.mark(ready);
        return new HelperReservation(frames(backing),reservation,backing,parent.identity(),parent.lifetime(),events);
    }

    /** Resolve the exact live helper packet from the pre-consumption operation rows;
     * incoming pointers select protected records and are never dereferenced here. */
    static R8NativeProtectedCalls.HelperEntering helperEntry(R8WordBuilder b,NativeContext received,Root root,FrameShape args,FrameShape result,Label unknown){
        R8NativeFrameAdmission.verifyRoot(b,received,root,unknown);
        var current=R8NativeActorLowering.currentIdentity(b,received,unknown);
        var roots=R8NativeOperationEvents.roots(b,received,unknown);
        Reg occurrence=R8NativeActorLowering.privateFrameOccurrence(b,received,current.frameDepth(),unknown),site=field(b,occurrence,"StepOccurrenceRecord","semantic_site");
        Reg gate=directoryLock(b,root.directory());Label bad=b.label("private-helper-receipt-unresolved"),done=b.label("private-helper-receipt-bound");
        acquire(b,gate);Owner scope=owner(b,root,current.actorScope(),"FUNCTION_FRAME",bad);
        Reg argumentEvent=helperRoleRow(b,received,root,roots,current,site,Role.ARGUMENT_FRAME,null,received.arguments(),bad);
        Reg reservation=helperPayload(b,argumentEvent,8);nonzero(b,reservation,bad);equal(b,reservation,loadWord(b,argumentEvent,8),bad);
        List<RoleBacking> backing=new ArrayList<>();
        backing.add(helperBacking(b,root,scope,argumentEvent,Role.ARGUMENT_FRAME,args.totalBytes(),args.alignment(),bad));
        if(args.initBitmapBytes()>0)backing.add(helperBacking(b,root,scope,helperRoleRow(b,received,root,roots,current,site,Role.ARGUMENT_BITMAP,reservation,null,bad),Role.ARGUMENT_BITMAP,args.initBitmapBytes(),1,bad));
        backing.add(helperBacking(b,root,scope,helperRoleRow(b,received,root,roots,current,site,Role.RESULT_FRAME,reservation,received.stagedResult(),bad),Role.RESULT_FRAME,result.totalBytes(),result.alignment(),bad));
        if(result.initBitmapBytes()>0)backing.add(helperBacking(b,root,scope,helperRoleRow(b,received,root,roots,current,site,Role.RESULT_BITMAP,reservation,null,bad),Role.RESULT_BITMAP,result.initBitmapBytes(),1,bad));
        release(b,gate);b.jump(done);b.mark(bad);release(b,gate);b.jump(unknown);b.mark(done);
        return new R8NativeProtectedCalls.HelperEntering(frames(backing),received.plan(),reservation,site,current.frameSlot(),current.admissionOrdinal());
    }
    private static Reg helperPayload(R8WordBuilder b,Reg row,int word){return loadWord(b,row,R8NativeOperationEvents.MEMORY_PAYLOAD+8L*word);}
    private static Reg helperRoleRow(R8WordBuilder b,NativeContext received,Root root,R8NativeOperationEvents.Roots roots,R8NativeActorLowering.IdentityCurrent source,Reg site,Role role,Reg group,Reg address,Label unknown){
        Reg used=loadWord(b,roots.guard(),160),index=b.literal(0),selected=b.literal(0);
        atMost(b,used,roots.memoryCapacity(),unknown);
        Label loop=b.label("private-helper-role-search"),next=b.label("private-helper-role-next"),done=b.label("private-helper-role-selected");
        b.mark(loop);b.branchZero(ult(b,index,used),done);
        Reg row=checkedAdd(b,roots.memoryBase(),checkedMultiply(b,index,R8NativeOperationGuardRoot.MEMORY_EVENT_BYTES,unknown),unknown);
        b.branchZero(eq(b,loadWord(b,row,72),b.literal(R8NativeOperationEvents.PRIVATE_PACKET_ALLOC)),next);
        b.branchZero(eq(b,loadWord(b,row,80),b.literal(R8NativeOperationEvents.KNOWN)),next);
        b.branchZero(eq(b,helperPayload(b,row,7),b.literal(role.ordinal()+1L)),next);
        b.branchZero(eq(b,helperPayload(b,row,9),received.plan()),next);
        b.branchZero(eq(b,loadWord(b,row,40),source.actorId()),next);
        b.branchZero(eq(b,loadWord(b,row,48),source.actorGeneration()),next);
        b.branchZero(eq(b,loadWord(b,row,56),source.occurrenceSequence()),next);
        b.branchZero(eq(b,loadWord(b,row,64),source.admissionOrdinal()),next);
        if(group!=null)b.branchZero(eq(b,helperPayload(b,row,8),group),next);
        if(address!=null)b.branchZero(eq(b,helperPayload(b,row,2),address),next);
        Reg allocation=lookup(b,table(b,root.directory(),"AllocationHeader",unknown),helperPayload(b,row,0),unknown);
        b.branchZero(eq(b,field(b,allocation,"AllocationHeader","state"),b.literal(R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","LIVE"))),next);
        constant(b,selected,0,unknown);
        long[] offsets={16,24,32,88,104,112,120,128,136};
        List<Reg> expected=List.of(source.runtimeInstance(),source.ledgerGeneration(),site,roots.charge(),source.actorScope(),source.frameSlot(),source.frameDepth(),source.workerId(),source.workerGeneration());
        for(int i=0;i<offsets.length;i++)equal(b,loadWord(b,row,offsets[i]),expected.get(i),unknown);
        nonzero(b,loadWord(b,row,0),unknown);nonzero(b,loadWord(b,row,8),unknown);nonzero(b,loadWord(b,row,96),unknown);
        b.move(selected,row);b.mark(next);b.move(index,add(b,index,b.literal(1)));b.jump(loop);
        b.mark(done);nonzero(b,selected,unknown);return selected;
    }
    private static RoleBacking helperBacking(R8WordBuilder b,Root root,Owner scope,Reg event,Role role,long extent,long alignment,Label unknown){
        constant(b,helperPayload(b,event,3),extent,unknown);constant(b,helperPayload(b,event,4),alignment,unknown);
        equal(b,helperPayload(b,event,5),scope.scope(),unknown);equal(b,helperPayload(b,event,6),scope.lifetime(),unknown);
        Reg id=helperPayload(b,event,0),row=lookup(b,table(b,root.directory(),"AllocationHeader",unknown),id,unknown);
        var region=new R8NativeFrameAdmission.Region("HEAP","FUNCTION_FRAME",helperPayload(b,event,2),id,helperPayload(b,event,1),scope.scope(),scope.identity(),scope.lifetime(),
                field(b,row,"AllocationHeader","charge_id"),field(b,row,"AllocationHeader","region_contract_id"),loadWord(b,event,0));
        R8NativeFrameAdmission.verifyBackingLocked(b,root,region,extent,alignment,true,unknown);
        constant(b,field(b,row,"AllocationHeader","rights_mask"),3,unknown);
        return new RoleBacking(role,region,extent,alignment,b.literal(3),loadWord(b,event,8));
    }

    /** Invoked only after the protected receipt's one-shot role release claim. */
    static Reg releaseRole(R8WordBuilder b,NativeContext context,Root root,RoleBacking role,Reg releaseObservation,Label unknown){
        R8NativeFrameAdmission.verifyRoot(b,context,root,unknown);nonzero(b,releaseObservation,unknown);
        Runtime runtime=runtime(b,context,root,role.region().scope(),unknown);
        Reg returnIdentity=R8NativeArenaAllocator.reserveIdentityRange(b,runtime,b.literal(1),unknown).next(b,unknown);
        Reg gate=directoryLock(b,root.directory());Label failed=b.label("private-packet-release-unresolved"),ready=b.label("private-packet-release-observed");
        acquire(b,gate);R8NativeFrameAdmission.verifyBackingLocked(b,root,role.region(),role.extent(),role.alignment(),true,failed);
        R8NativeArenaAllocator.releasePrivatePacketLocked(b,runtime,root.directory(),role,returnIdentity,failed);
        Reg row=lookup(b,table(b,root.directory(),"AllocationHeader",failed),role.region().allocation(),failed);
        constant(b,field(b,row,"AllocationHeader","state"),R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","RETIRED"),failed);
        release(b,gate);b.jump(ready);b.mark(failed);release(b,gate);b.jump(unknown);b.mark(ready);return releaseObservation;
    }

    /** Actual ordinary/helper release observation from the same charged native operation event root. */
    static Reg releaseSemanticRole(R8WordBuilder b,NativeContext context,Root root,RoleBacking role,Label unknown){
        R8NativeFrameAdmission.verifyRoot(b,context,root,unknown);Runtime runtime=runtime(b,context,root,role.region().scope(),unknown);
        var roots=R8NativeOperationEvents.roots(b,context,unknown);var current=R8NativeActorLowering.cleanupIdentity(b,context,unknown);
        equal(b,current.actorScope(),role.region().scope(),unknown);
        Reg occurrence=R8NativeActorLowering.privateFrameOccurrence(b,context,current.frameDepth(),unknown),site=field(b,occurrence,"StepOccurrenceRecord","semantic_site");nonzero(b,site,unknown);
        MemoryRun event=R8NativeOperationEvents.reserveMemory(b,runtime,roots,current,site,1,unknown,unknown);
        return releaseObserved(b,context,root,role,event,unknown);
    }
    /** Root caller is still admitted after the child has restored its actual depth. */
    static Reg releaseAdapterRole(R8WordBuilder b,NativeContext context,Root root,RoleBacking role,Reg site,Label unknown){
        R8NativeFrameAdmission.verifyRoot(b,context,root,unknown);Runtime runtime=runtime(b,context,root,role.region().scope(),unknown);
        var roots=R8NativeOperationEvents.roots(b,context,unknown);
        MemoryRun event=R8NativeOperationEvents.reserveAdapterMemory(b,runtime,roots,root,site,1,unknown,unknown);
        return releaseObserved(b,context,root,role,event,unknown);
    }
    private static Reg releaseObserved(R8WordBuilder b,NativeContext context,Root root,RoleBacking role,MemoryRun event,Label unknown){
        Reg release=loadWord(b,event.first(),0);releaseRole(b,context,root,role,release,unknown);
        Reg gate=directoryLock(b,root.directory());Label bad=b.label("private-release-observation-invalid"),done=b.label("private-release-observation-ready");acquire(b,gate);
        Reg row=R8NativeOperationEvents.memoryRow(b,event,bad),allocation=lookup(b,table(b,root.directory(),"AllocationHeader",bad),role.region().allocation(),bad);
        constant(b,field(b,allocation,"AllocationHeader","state"),R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","RETIRED"),bad);
        R8NativeOperationEvents.publishMemory(b,event,row,8,List.of(role.region().allocation(),role.region().generation(),role.exclusiveReservation(),role.region().receipt(),role.region().address(),b.literal(role.extent()),role.region().charge()),bad);
        release(b,gate);b.jump(done);b.mark(bad);release(b,gate);b.jump(unknown);b.mark(done);return release;
    }

    /** Complete a value-only recipient scope using a real protected inventory and retained event.
     * No storage or alias is retired speculatively. A live/unknown record prevents this specialized path. */
    static R8NativeScopeRetirement.Outcome retireEmptyScope(R8WordBuilder b,NativeContext context,Root root,Reg terminalEvidence,Reg cleanupEvidence,Label unknown){
        R8NativeFrameAdmission.verifyRoot(b,context,root,unknown);nonzero(b,terminalEvidence,unknown);nonzero(b,cleanupEvidence,unknown);
        var current=R8NativeActorLowering.cleanupIdentity(b,context,unknown);Runtime runtime=runtime(b,context,root,current.actorScope(),unknown);
        var roots=R8NativeOperationEvents.roots(b,context,unknown);Reg occurrence=R8NativeActorLowering.privateFrameOccurrence(b,context,current.frameDepth(),unknown);
        Reg site=field(b,occurrence,"StepOccurrenceRecord","semantic_site");nonzero(b,site,unknown);
        MemoryRun event=R8NativeOperationEvents.reserveMemory(b,runtime,roots,current,site,1,unknown,unknown);
        Reg gate=directoryLock(b,root.directory());Label failed=b.label("plain-scope-retirement-unresolved"),ready=b.label("plain-scope-retirement-observed");
        acquire(b,roots.atomicGate());acquire(b,gate);Owner scope=owner(b,root,current.actorScope(),"FUNCTION_FRAME",failed);
        verifyNoLiveScopeRows(b,root.directory(),scope.scope(),"AllocationHeader","scope_id","state","ENUM_ALLOC_STATE","RETIRED",failed);
        verifyNoLiveScopeRows(b,root.directory(),scope.scope(),"DescriptorHeader","scope_id","state","ENUM_VALUE_STATE","INVALIDATED",failed);
        verifyNoLiveScopeRows(b,root.directory(),scope.scope(),"LeaseRecord","holder_scope","state","ENUM_LEASE_STATE","RELEASED",failed);
        Reg row=R8NativeOperationEvents.memoryRow(b,event,failed),observation=loadWord(b,row,0);nonzero(b,observation,failed);
        R8NativeOperationEvents.publishMemory(b,event,row,9,List.of(scope.scope(),scope.identity(),scope.lifetime(),terminalEvidence,cleanupEvidence,current.frameDepth(),current.workerId(),current.workerGeneration()),failed);
        release(b,gate);release(b,roots.atomicGate());b.jump(ready);b.mark(failed);release(b,gate);release(b,roots.atomicGate());b.jump(unknown);b.mark(ready);
        return new R8NativeScopeRetirement.Outcome(b.literal(0),observation,b.literal(0),b.literal(0));
    }
    private static void verifyNoLiveScopeRows(R8WordBuilder b,Reg directory,Reg scope,String kind,String ownerField,String stateField,String states,String terminal,Label unknown){
        var table=table(b,directory,kind,unknown);Reg i=b.literal(0);Label loop=b.label("plain-scope-inventory"),next=b.label("plain-scope-inventory-next"),done=b.label("plain-scope-inventory-clear");
        b.mark(loop);b.branchZero(ult(b,i,table.used()),done);Reg row=row(b,table,i,unknown);b.branchZero(eq(b,field(b,row,kind,ownerField),scope),next);
        Reg state=field(b,row,kind,stateField);
        if(kind.equals("DescriptorHeader"))require(b,binary(b,"OR",eq(b,state,b.literal(R8NativeSidecars.enumCode(states,"INVALIDATED"))),eq(b,state,b.literal(R8NativeSidecars.enumCode(states,"MOVED")))),unknown);
        else constant(b,state,R8NativeSidecars.enumCode(states,terminal),unknown);
        b.mark(next);b.binary("ADD",i,i,b.literal(1));b.jump(loop);b.mark(done);
    }

    private static MemoryRun memoryEvents(R8WordBuilder b,Runtime runtime,int count,Label refused,Label unknown){
        var roots=R8NativeOperationEvents.roots(b,runtime.context(),unknown);var current=R8NativeActorLowering.currentIdentity(b,runtime.context(),unknown);
        equal(b,current.actorScope(),runtime.scope(),unknown);Reg occurrence=R8NativeActorLowering.privateFrameOccurrence(b,runtime.context(),current.frameDepth(),unknown);
        Reg site=field(b,occurrence,"StepOccurrenceRecord","semantic_site");nonzero(b,site,unknown);
        return R8NativeOperationEvents.reserveMemory(b,runtime,roots,current,site,count,refused,unknown);
    }
    private static void observeRole(R8WordBuilder b,Root root,MemoryRun events,RoleBacking role,Reg reservation,Reg immutablePlan,Label unknown){
        R8NativeFrameAdmission.verifyBackingLocked(b,root,role.region(),role.extent(),role.alignment(),true,unknown);
        Reg row=R8NativeOperationEvents.memoryRow(b,events,unknown);equal(b,loadWord(b,row,0),role.region().receipt(),unknown);equal(b,loadWord(b,row,8),role.exclusiveReservation(),unknown);
        R8NativeOperationEvents.publishMemory(b,events,row,R8NativeOperationEvents.PRIVATE_PACKET_ALLOC,List.of(role.region().allocation(),role.region().generation(),role.region().address(),b.literal(role.extent()),b.literal(role.alignment()),role.region().scope(),role.region().lifetime(),b.literal(role.role().ordinal()+1),reservation,immutablePlan),unknown);
    }

    private static Runtime runtime(R8WordBuilder b,NativeContext context,Root root,Reg scope,Label unknown){
        Reg arena=R8NativeOperationGuardRoot.validatedArenaDirectory(b,context,unknown);
        Runtime runtime=new Runtime(context,arena,root.actor(),scope);R8NativeArenaAllocator.validatedDirectory(b,runtime,unknown);return runtime;
    }
    private static int roleCount(FrameShape args,FrameShape result){return 2+(args.initBitmapBytes()>0?1:0)+(result.initBitmapBytes()>0?1:0);}
    private static List<PrivatePacketRole> roles(R8WordBuilder b,FrameShape args,FrameShape result,R8NativeArenaAllocator.IdentityRange ids,MemoryRun events,Label unknown){
        List<PrivatePacketRole> rows=new ArrayList<>();
        role(b,rows,Role.ARGUMENT_FRAME,args.totalBytes(),args.alignment(),ids,events,unknown);role(b,rows,Role.ARGUMENT_BITMAP,args.initBitmapBytes(),1,ids,events,unknown);
        role(b,rows,Role.RESULT_FRAME,result.totalBytes(),result.alignment(),ids,events,unknown);role(b,rows,Role.RESULT_BITMAP,result.initBitmapBytes(),1,ids,events,unknown);return List.copyOf(rows);
    }
    private static void role(R8WordBuilder b,List<PrivatePacketRole> rows,Role role,long extent,long alignment,R8NativeArenaAllocator.IdentityRange ids,MemoryRun events,Label unknown){
        if(extent<=0)return;
        Reg row=checkedAdd(b,events.first(),b.literal(Math.multiplyExact((long)rows.size(),R8NativeOperationGuardRoot.MEMORY_EVENT_BYTES)),unknown);
        constant(b,loadWord(b,row,80),R8NativeOperationEvents.PREPARED,unknown);Reg observation=loadWord(b,row,0),reservation=loadWord(b,row,8);nonzero(b,observation,unknown);nonzero(b,reservation,unknown);
        rows.add(new PrivatePacketRole(role,extent,alignment,ids.next(b,unknown),reservation,observation));
    }
    private static Frames frames(List<RoleBacking> backing){
        var roles=new EnumMap<Role,R8NativeFrameAdmission.Region>(Role.class);for(var role:backing)roles.put(role.role(),role.region());
        return new Frames(roles.get(Role.ARGUMENT_FRAME),roles.get(Role.ARGUMENT_BITMAP),roles.get(Role.RESULT_FRAME),roles.get(Role.RESULT_BITMAP));
    }
    private static Owner owner(R8WordBuilder b,Root root,Reg id,String kind,Label unknown){
        Reg row=lookup(b,table(b,root.directory(),OWNER,unknown),id,unknown);equal(b,field(b,row,OWNER,"actor_id"),root.actor(),unknown);
        constant(b,field(b,row,OWNER,"scope_kind"),R8NativeSidecars.enumCode("ENUM_SCOPE_KIND",kind),unknown);
        Reg identity=field(b,row,OWNER,"scope_identity"),lifetime=field(b,row,OWNER,"lifetime_id");nonzero(b,identity,unknown);nonzero(b,lifetime,unknown);return new Owner(id,identity,lifetime);
    }
    /** Select from immutable protected registry bytes, never compile-time numeric function/region guesses. */
    static Reg identity(R8WordBuilder b,Reg directory,String namespace,String name,Reg parent,Label unknown){
        byte[] expected=name.getBytes(StandardCharsets.US_ASCII);
        var table=table(b,directory,IDENTITY,unknown);Reg i=b.literal(0),selected=b.literal(0),count=b.literal(0);
        Label loop=b.label("private-identity-search"),next=b.label("private-identity-next"),done=b.label("private-identity-selected");
        b.mark(loop);b.branchZero(ult(b,i,table.used()),done);Reg row=row(b,table,i,unknown);
        b.branchZero(eq(b,field(b,row,IDENTITY,"namespace_kind"),b.literal(R8NativeSidecars.enumCode("ENUM_ID_NAMESPACE",namespace))),next);
        if(parent!=null)b.branchZero(eq(b,field(b,row,IDENTITY,"module_index"),parent),next);
        b.branchZero(eq(b,field(b,row,IDENTITY,"byte_count"),b.literal(expected.length)),next);
        var bytes=slice(b,directory,field(b,row,IDENTITY,"exact_ascii_bytes"),"BYTE",unknown);constant(b,bytes.used(),expected.length,unknown);
        for(int at=0;at<expected.length;at++)b.branchZero(eq(b,loadByte(b,bytes.base(),at),b.literal(Byte.toUnsignedInt(expected[at]))),next);
        b.move(selected,field(b,row,IDENTITY,"identity_index"));b.binary("ADD",count,count,b.literal(1));b.mark(next);b.binary("ADD",i,i,b.literal(1));b.jump(loop);
        b.mark(done);constant(b,count,1,unknown);nonzero(b,selected,unknown);return selected;
    }
}
