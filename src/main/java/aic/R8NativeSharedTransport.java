package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeArenaAllocator.Runtime;
import aic.R8NativeArenaAllocator.SharedTransportGrant;
import aic.R8NativeArenaAllocator.SharedViewTransition;
import aic.R8NativeManagedLowering.Environment;
import aic.R8NativeManagedLowering.ValueShape;
import aic.R8TypedCore.Type;
import java.util.List;
import java.util.Objects;
import static aic.R8NativeGuardLowering.*;

/** Product-owned D09/D11 reference handoff after an actual admitted synchronized boundary. */
final class R8NativeSharedTransport {
    private R8NativeSharedTransport(){}
    interface Authority {
        /** Bind the actual source and destination scope, with independently observed handoff and clock evidence. */
        SharedTransportGrant admit(R8WordBuilder b,Runtime runtime,ValueShape source,Type destination,Label unavailable,Label unknown);
        Reg committed(R8WordBuilder b,SharedTransportGrant grant,SharedViewTransition actual,Label unknown);
        Reg notStarted(R8WordBuilder b,SharedTransportGrant grant,Label unknown);
        /** Real protected directory/arena reservation growth; return only after observed success or branch to failure. */
        void grow(R8WordBuilder b,Runtime runtime,SharedTransportGrant refused,Reg notStarted,Label unavailable,Label unknown);
    }
    record Result(SharedViewTransition actual,Reg observation){}
    /** A trusted provider has reserved these bytes, slots and exact source/recipient grant before native creation. */
    record SpawnReservation(Runtime runtime,SharedTransportGrant grant,Reg spawnReservation,Reg reservationEvidence){}
    record SpawnArgument(int ordinal,R8NativeValueLowering.Slot source,R8TypedCore.ParamSpec parameter,R8NativeSharedBoundary.Leaf leaf){
        SpawnArgument(int ordinal,R8NativeValueLowering.Slot source,R8TypedCore.ParamSpec parameter){this(ordinal,source,parameter,null);}
        SpawnArgument{if(ordinal<0||!source.type().equals(parameter.type())||!java.util.Set.of("BORROW","SHARE_SYNC","MOVE").contains(parameter.passMode())||leaf!=null&&leaf.argumentOrdinal()!=ordinal||parameter.passMode().equals("MOVE")&&(leaf==null||!leaf.controlMove()&&!leaf.viewMove()))
            throw invalid("Spawn shared argument must preserve the exact scoped parameter and explicit unique MOVE policy");}
        Type target(){return leaf==null?parameter.type():leaf.type();}
        ValueShape value(){return leaf==null?source.managed():leaf.source();}
        java.util.List<R8LegalIR.PathStep> path(){return leaf==null?java.util.List.of():leaf.path();}
        boolean controlMove(){return leaf!=null&&leaf.controlMove();}
        boolean viewMove(){return leaf!=null&&leaf.viewMove();}
    }
    record PendingStart(SpawnArgument argument,SpawnReservation reservation,R8NativeArenaAllocator.IdentityRange identities){}
    record PublishedStart(PendingStart pending,SharedViewTransition actual){}
    private static void bindSpawn(R8WordBuilder b,Environment env,R8NativeActorServices.Spawn spawn,SpawnReservation actual,Label unknown){
        Runtime runtime=actual.runtime();SharedTransportGrant grant=actual.grant();
        if(!Objects.equals(runtime.context(),env.context())||!Objects.equals(runtime.actor(),env.actor())||!Objects.equals(runtime.scope(),env.scope()))
            throw invalid("Spawn transport context differs from actual sender");
        var sender=spawn.admission();equal(b,sender.actor(),runtime.actor(),unknown);equal(b,sender.actorScope(),runtime.scope(),unknown);
        equal(b,grant.sourceUse().actorGeneration(),sender.actorGeneration(),unknown);
        equal(b,grant.recipientActor(),spawn.actorId(),unknown);equal(b,grant.recipientActorGeneration(),spawn.actorGeneration(),unknown);
        equal(b,grant.recipientScope(),spawn.actorScope(),unknown);equal(b,grant.recipientLifetime(),spawn.actorLifetime(),unknown);
        equal(b,actual.spawnReservation(),spawn.resourceReservation(),unknown);nonzero(b,actual.reservationEvidence(),unknown);
    }
    static PendingStart stageSpawn(R8WordBuilder b,Environment env,R8NativeActorServices.Spawn spawn,SpawnArgument argument,SpawnReservation actual,
                                  Label denied,Label unknown){
        bindSpawn(b,env,spawn,actual,unknown);var runtime=actual.runtime();var grant=actual.grant();
        if(argument.leaf()!=null)constant(b,argument.leaf().active(),1,unknown);
        var ids=R8NativeArenaAllocator.reserveIdentityRange(b,runtime,b.literal(15),unknown);
        Reg directory=directory(b,runtime.context(),unknown),gate=directoryLock(b,directory),atomic=grant.sourceUse().atomicGate();pointer(b,atomic,4,unknown);
        Label refused=b.label("shared-spawn-stage-refused"),invalid=b.label("shared-spawn-stage-unknown"),done=b.label("shared-spawn-stage-ready");
        acquire(b,atomic);acquire(b,gate);
        if(argument.controlMove())R8NativeArenaAllocator.stageSharedControlMoveLocked(b,runtime,directory,env,argument.value(),argument.target(),grant,null,refused,refused,invalid);
        else if(argument.viewMove())R8NativeArenaAllocator.stageSharedSpawnViewMoveLocked(b,runtime,directory,env,argument.value(),argument.target(),grant,refused,refused,invalid);
        else R8NativeArenaAllocator.stageSharedSpawnLocked(b,runtime,directory,env,argument.value(),argument.target(),grant,refused,refused,invalid);
        release(b,gate);release(b,atomic);b.jump(done);
        b.mark(refused);release(b,gate);release(b,atomic);b.jump(denied);
        b.mark(invalid);release(b,gate);release(b,atomic);b.jump(unknown);b.mark(done);
        return new PendingStart(argument,actual,ids);
    }
    /** Exact current grant is checked before any publisher in the actual common START transaction. */
    static void reobserveSpawnLocked(R8WordBuilder b,Environment env,R8NativeActorServices.Spawn spawn,PendingStart pending,
                                     R8NativeActorServices.StartProof start,Reg directory,Label unknown){
        SpawnReservation actual=pending.reservation();bindSpawn(b,env,spawn,actual,unknown);var runtime=actual.runtime();var grant=actual.grant();
        if(pending.argument().leaf()!=null)constant(b,pending.argument().leaf().active(),1,unknown);
        start.verify(b,runtime,directory,grant,unknown);
        if(pending.argument().controlMove())R8NativeArenaAllocator.stageSharedControlMoveLocked(b,runtime,directory,env,pending.argument().value(),pending.argument().target(),grant,null,unknown,unknown,unknown);
        else if(pending.argument().viewMove())R8NativeArenaAllocator.stageSharedSpawnViewMoveLocked(b,runtime,directory,env,pending.argument().value(),pending.argument().target(),grant,unknown,unknown,unknown);
        else R8NativeArenaAllocator.stageSharedSpawnLocked(b,runtime,directory,env,pending.argument().value(),pending.argument().target(),grant,unknown,unknown,unknown);
    }
    /** No receiver clock is manufactured; the caller holds the common atomic and directory gates throughout START publication. */
    static PublishedStart completeSpawnLocked(R8WordBuilder b,Environment env,R8NativeActorServices.Spawn spawn,PendingStart pending,
                                        R8NativeActorServices.StartProof start,Reg directory,Label unknown){
        SpawnReservation actual=pending.reservation();bindSpawn(b,env,spawn,actual,unknown);var runtime=actual.runtime();var grant=actual.grant();
        if(pending.argument().leaf()!=null)constant(b,pending.argument().leaf().active(),1,unknown);
        SharedViewTransition view;
        if(pending.argument().controlMove())view=R8NativeArenaAllocator.sharedSpawnControlMoveLocked(b,runtime,directory,env,pending.argument().value(),pending.argument().target(),grant,start,pending.identities(),unknown,unknown,unknown,unknown);
        else if(pending.argument().viewMove())view=R8NativeArenaAllocator.sharedSpawnViewMoveLocked(b,runtime,directory,env,pending.argument().value(),pending.argument().target(),grant,start,pending.identities(),unknown,unknown,unknown,unknown);
        else view=R8NativeArenaAllocator.sharedSpawnLocked(b,runtime,directory,env,pending.argument().value(),pending.argument().target(),grant,start,pending.identities(),unknown,unknown,unknown,unknown);
        return new PublishedStart(pending,view);
    }

    /** A product-owned proof of an actually admitted local scope boundary. */
    interface ScopeAdmission {void verify(R8WordBuilder b,Runtime rt,Reg directory,SharedTransportGrant pending,Label denied,Label unknown);}
    /** Actual private call/return preparation binds an already admitted frame ticket to its exact receiving scope. */
    record FrameAdmission(R8NativeSelector.Admission occurrence,Reg frameTicket,Reg recipientScope,Reg recipientScopeIdentity,
                          Reg recipientLifetime,Reg boundaryIdentity,Reg authorityEvidence) implements ScopeAdmission {
        FrameAdmission{for(Object value:java.util.List.of(occurrence,frameTicket,recipientScope,recipientScopeIdentity,recipientLifetime,boundaryIdentity,authorityEvidence))Objects.requireNonNull(value);}
        @Override public void verify(R8WordBuilder b,Runtime rt,Reg directory,SharedTransportGrant pending,Label denied,Label unknown){
            var current=R8NativeActorLowering.currentIdentity(b,rt.context(),unknown);var admitted=occurrence.slot();
            equal(b,current.actorId(),rt.actor(),unknown);equal(b,current.actorScope(),rt.scope(),unknown);
            equal(b,current.actorId(),admitted.actorId(),unknown);equal(b,current.actorGeneration(),admitted.actorGeneration(),unknown);
            equal(b,current.workerId(),admitted.workerId(),unknown);equal(b,current.workerGeneration(),admitted.workerGeneration(),unknown);
            equal(b,current.admissionOrdinal(),occurrence.ordinal(),unknown);equal(b,current.occurrenceSequence(),admitted.eventSequence(),unknown);
            equal(b,current.frameSlot(),field(b,admitted.occurrenceRecord(),"StepOccurrenceRecord","slot_id"),unknown);
            equal(b,pending.sourceUse().actorGeneration(),current.actorGeneration(),denied);
            equal(b,pending.recipientActor(),current.actorId(),denied);equal(b,pending.recipientActorGeneration(),current.actorGeneration(),denied);
            equal(b,pending.recipientScope(),recipientScope(),denied);equal(b,pending.recipientScopeIdentity(),recipientScopeIdentity(),denied);
            equal(b,pending.recipientLifetime(),recipientLifetime(),denied);equal(b,pending.boundaryIdentity(),boundaryIdentity(),denied);
            equal(b,pending.authorityEvidence(),authorityEvidence(),denied);require(b,not(b,eq(b,recipientScope(),rt.scope())),denied);
            constant(b,pending.recipientScopeKind(),R8NativeSidecars.enumCode("ENUM_SCOPE_KIND","FUNCTION_FRAME"),denied);
            Reg recipient=lookup(b,table(b,directory,"OwnerScopeRecord",unknown),recipientScope(),unknown);
            equal(b,field(b,recipient,"OwnerScopeRecord","actor_id"),current.actorId(),denied);
            equal(b,field(b,recipient,"OwnerScopeRecord","scope_identity"),recipientScopeIdentity(),denied);
            equal(b,field(b,recipient,"OwnerScopeRecord","lifetime_id"),recipientLifetime(),denied);
            expectedField(b,recipient,"OwnerScopeRecord","scope_kind",R8NativeSidecars.enumCode("ENUM_SCOPE_KIND","FUNCTION_FRAME"),denied);
            Reg binding=lookup(b,table(b,directory,"IdentityRecord",unknown),boundaryIdentity(),unknown);
            expectedField(b,binding,"IdentityRecord","namespace_kind",R8NativeSidecars.enumCode("ENUM_ID_NAMESPACE","BOUNDARY_CONTRACT"),unknown);
            nonzero(b,frameTicket(),unknown);nonzero(b,authorityEvidence(),unknown);
            // No interactor clocks or new semantic events are created for the same-actor frame boundary.
        }
    }
    record ReturnSourceGrant(Reg sourceDescriptor,Reg sourceType,Reg sourceIdentity,Reg sourceLifetime,Reg lifetimeProfile,Reg syncProfile,
                             Reg syncBinding,Reg lifetimeEvidence){}
    record FrameReservation(Runtime runtime,SharedTransportGrant pending,Reg frameTicket,Reg reservationEvidence,ReturnSourceGrant returned){
        FrameReservation(Runtime runtime,SharedTransportGrant pending,Reg frameTicket,Reg reservationEvidence){this(runtime,pending,frameTicket,reservationEvidence,null);}
    }
    static Reg exactIdentity(R8WordBuilder b,Reg directory,Reg identity,String expected,Label unknown){
        Reg row=lookup(b,table(b,directory,"IdentityRecord",unknown),identity,unknown);
        byte[] name=expected.getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        if(name.length==0||!expected.equals(new String(name,java.nio.charset.StandardCharsets.US_ASCII)))throw invalid("Exact ASCII protected identity required");
        constant(b,field(b,row,"IdentityRecord","byte_count"),name.length,unknown);
        Table bytes=slice(b,directory,field(b,row,"IdentityRecord","exact_ascii_bytes"),"BYTE",unknown);constant(b,bytes.used(),name.length,unknown);
        for(int i=0;i<name.length;i++)constant(b,loadByte(b,bytes.base(),i),name[i]&255,unknown);return row;
    }
    static void exactProfile(R8WordBuilder b,Reg directory,Reg identity,R8SymbolCodec.RecordValue expected,Label unknown){
        Reg row=lookup(b,table(b,directory,"ProfileRecord",unknown),identity,unknown);
        Reg id=exactIdentity(b,directory,field(b,row,"ProfileRecord","id_index"),R8TypedCore.text(expected,"id"),unknown);
        expectedField(b,id,"IdentityRecord","namespace_kind",R8NativeSidecars.enumCode("ENUM_ID_NAMESPACE","PROFILE"),unknown);
        byte[] version=R8TypedCore.text(expected,"version").getBytes(java.nio.charset.StandardCharsets.UTF_8);
        Table actual=slice(b,directory,field(b,row,"ProfileRecord","version_bytes"),"BYTE",unknown);constant(b,actual.used(),version.length,unknown);
        for(int i=0;i<version.length;i++)constant(b,loadByte(b,actual.base(),i),version[i]&255,unknown);
        byte[] hash=java.util.HexFormat.of().parseHex(R8TypedCore.text(expected,"sha256"));if(hash.length!=32)throw invalid("Exact policy digest required");
        var words=java.nio.ByteBuffer.wrap(hash).order(java.nio.ByteOrder.LITTLE_ENDIAN);
        for(int i=0;i<4;i++)constant(b,field(b,row,"ProfileRecord","hash"+i),words.getLong(),unknown);
    }
    /** Actual returned reference must still derive from its declared lifetime source. */
    private static void verifyReturnSource(R8WordBuilder b,Environment env,Reg directory,R8NativeSharedBoundary.Leaf leaf,FrameReservation reservation,Label denied,Label unknown){
        var spec=leaf.returned();var actual=reservation.returned();
        if(spec==null){if(actual!=null)throw invalid("Unexpected return lifetime source grant for a parameter");return;}
        if(actual==null)throw invalid("Actual declared return lifetime source grant required");
        nonzero(b,actual.lifetimeEvidence(),denied);equal(b,actual.syncBinding(),reservation.pending().sourceUse().syncBindingId(),denied);
        exactProfile(b,directory,actual.lifetimeProfile(),spec.lifetimePolicy(),unknown);exactProfile(b,directory,actual.syncProfile(),spec.syncPolicy(),unknown);
        Reg sourceId=exactIdentity(b,directory,actual.sourceIdentity(),spec.sourceId(),unknown),kind=field(b,sourceId,"IdentityRecord","namespace_kind");
        switch(spec.sourceKind()){
            case "PARAMETER"->{
                constant(b,kind,R8NativeSidecars.enumCode("ENUM_ID_NAMESPACE","SIGNATURE_PARAMETER"),unknown);
                Reg enclosing=field(b,sourceId,"IdentityRecord","nominal_parent_scope_index");nonzero(b,enclosing,unknown);
                Reg signature=exactIdentity(b,directory,enclosing,spec.function().signature().id(),unknown);
                expectedField(b,signature,"IdentityRecord","namespace_kind",R8NativeSidecars.enumCode("ENUM_ID_NAMESPACE","CALL_SIGNATURE"),unknown);
            }
            case "GLOBAL"->{
                constant(b,kind,R8NativeSidecars.enumCode("ENUM_ID_NAMESPACE","GLOBAL"),unknown);
                Reg module=exactIdentity(b,directory,field(b,sourceId,"IdentityRecord","module_index"),env.graph().moduleId(),unknown);
                expectedField(b,module,"IdentityRecord","namespace_kind",R8NativeSidecars.enumCode("ENUM_ID_NAMESPACE","MODULE"),unknown);
            }
            case "REGISTERED_REGION"->require(b,binary(b,"OR",eq(b,kind,b.literal(R8NativeSidecars.enumCode("ENUM_ID_NAMESPACE","SCOPE"))),eq(b,kind,b.literal(R8NativeSidecars.enumCode("ENUM_ID_NAMESPACE","BOUNDARY_CONTRACT")))),unknown);
            default->throw invalid("Actual returned reference lifetime source kind differs");
        }
        Reference original=reference(b,directory,actual.sourceDescriptor(),actual.sourceType(),denied,unknown),result=reference(b,directory,leaf.source().single(),env.index(b,leaf.type()),denied,unknown);
        equal(b,original.allocationId(),result.allocationId(),denied);equal(b,original.generation(),result.generation(),denied);
        equal(b,original.life(),result.life(),denied);equal(b,result.life(),actual.sourceLifetime(),denied);
        atMost(b,original.lower(),result.lower(),denied);atMost(b,result.upper(),original.upper(),denied);equal(b,and(b,original.rights(),result.rights()),result.rights(),denied);
        // A source allocated in the exiting frame cannot support a receiver-scoped view after that frame's lifetime closes.
        Reg allocationScope=field(b,result.allocation(),"AllocationHeader","scope_id");require(b,not(b,eq(b,allocationScope,env.scope())),denied);
        nonzero(b,result.leaseId(),denied);
        Reg lease=lookup(b,table(b,directory,"LeaseRecord",unknown),result.leaseId(),unknown);
        expectedField(b,lease,"LeaseRecord","access",R8NativeSidecars.enumCode("ENUM_LEASE_ACCESS","SHARED_SYNC"),denied);
        expectedField(b,lease,"LeaseRecord","state",R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE"),denied);
        equal(b,field(b,lease,"LeaseRecord","shared_scope"),reservation.pending().sourceUse().sharedScopeId(),denied);
    }
    record FrameReceipt(Reg frameTicket,Reg sourceDescriptor,Reg recipientDescriptor,Reg observation,boolean controlMove,boolean viewMove,Reg startEvidence){
        FrameReceipt(Reg frameTicket,Reg sourceDescriptor,Reg recipientDescriptor,Reg observation){this(frameTicket,sourceDescriptor,recipientDescriptor,observation,false,false,null);}
        FrameReceipt(Reg frameTicket,Reg sourceDescriptor,Reg recipientDescriptor,Reg observation,boolean controlMove){this(frameTicket,sourceDescriptor,recipientDescriptor,observation,controlMove,false,null);}
        FrameReceipt(Reg frameTicket,Reg sourceDescriptor,Reg recipientDescriptor,Reg observation,boolean controlMove,boolean viewMove){this(frameTicket,sourceDescriptor,recipientDescriptor,observation,controlMove,viewMove,null);}
        FrameReceipt{if(controlMove&&viewMove)throw invalid("Shared receipt cannot denote two transfer kinds");}
    }
    record FrameObservation(FrameReservation reservation,Reg startEvidence){FrameObservation{Objects.requireNonNull(reservation);Objects.requireNonNull(startEvidence);}}
    interface FrameAuthority {
        FrameReservation admit(R8WordBuilder b,Environment env,FrameAdmission frame,R8NativeSharedBoundary.Leaf leaf,Label unavailable,Label unknown);
        FrameReceipt committed(R8WordBuilder b,FrameAdmission frame,R8NativeSharedBoundary.Leaf leaf,FrameReservation reservation,SharedViewTransition actual,Label unknown);
        /** Reobserve actual common frame START and its exact original leaf grant without a separate start event. */
        FrameObservation reobserveLocked(R8WordBuilder b,Environment env,Reg directory,FrameAdmission frame,R8NativeSharedBoundary.Leaf leaf,FrameReservation reservation,Reg startEvidence,Label unknown);
        FrameReceipt committedLocked(R8WordBuilder b,FrameAdmission frame,R8NativeSharedBoundary.Leaf leaf,FrameReservation reservation,SharedViewTransition actual,Reg startEvidence,Label unknown);
        Reg notStarted(R8WordBuilder b,FrameAdmission frame,R8NativeSharedBoundary.Leaf leaf,FrameReservation reservation,Label unknown);
    }
    record PendingFrame(R8NativeSharedBoundary.Leaf leaf,FrameReservation reservation,R8NativeArenaAllocator.IdentityRange identities,Reg allocation,Reg generation,Reg lease,Reg predicted,Reg attempted){}
    private static void frameLeaf(R8WordBuilder b,FrameAdmission frame,R8NativeSharedBoundary.Leaf leaf,Label unknown){
        if(!java.util.Set.of("call.direct","call.indirect","invoke","ret","error.return","exception.raise","resume").contains(frame.occurrence().operation().opcode()))
            throw invalid("Exact admitted private call or frame-exit boundary required");
        constant(b,leaf.active(),1,unknown);
    }
    private static void frameBinding(R8WordBuilder b,Environment env,FrameAdmission frame,R8NativeSharedBoundary.Leaf leaf,FrameReservation reservation,Label unknown){
        frameLeaf(b,frame,leaf,unknown);
        Runtime runtime=reservation.runtime();
        if(!Objects.equals(runtime.context(),env.context()))
            throw invalid("Actual private frame transport source context differs");
        equal(b,runtime.actor(),env.actor(),unknown);equal(b,runtime.scope(),env.scope(),unknown);
        equal(b,reservation.frameTicket(),frame.frameTicket(),unknown);nonzero(b,reservation.reservationEvidence(),unknown);
    }
    /** Reserve exact material before the enclosing all-argument transaction takes its gates. */
    static PendingFrame reserveFrame(R8WordBuilder b,Environment env,FrameAdmission frame,R8NativeSharedBoundary.Leaf leaf,FrameAuthority authority,Label unavailable,Label unknown){
        frameLeaf(b,frame,leaf,unknown);FrameReservation reservation=Objects.requireNonNull(authority.admit(b,env,frame,leaf,unavailable,unknown));frameBinding(b,env,frame,leaf,reservation,unknown);Runtime runtime=reservation.runtime();
        var ids=R8NativeArenaAllocator.reserveIdentityRange(b,runtime,b.literal(15),unknown);
        return new PendingFrame(leaf,reservation,ids,b.literal(0),b.literal(0),b.literal(0),b.literal(0),b.literal(0));
    }
    private static void prepareFrameLocked(R8WordBuilder b,Environment env,FrameAdmission frame,PendingFrame pending,Reg directory,Label denied,Label unknown){
        var leaf=pending.leaf();var reservation=pending.reservation();Runtime runtime=reservation.runtime();SharedTransportGrant grant=reservation.pending();frameBinding(b,env,frame,leaf,reservation,unknown);
        verifyReturnSource(b,env,directory,leaf,reservation,denied,unknown);
        if(leaf.controlMove())R8NativeArenaAllocator.stageSharedControlMoveLocked(b,runtime,directory,env,leaf.source(),leaf.type(),grant,frame,denied,denied,unknown);
        else if(leaf.viewMove()){for(Reg absent:List.of(grant.sourceClock(),grant.recipientClock(),grant.handoffEvent()))constant(b,absent,0,unknown);R8NativeArenaAllocator.stageSharedRegisteredLocked(b,runtime,directory,env,leaf.source(),grant,frame,b.literal(0),denied,denied,unknown);}
        else R8NativeArenaAllocator.stageSharedFrameLocked(b,runtime,directory,env,leaf.source(),leaf.type(),grant,frame,denied,denied,unknown);
    }
    private static void commonFrameBinding(R8WordBuilder b,PendingFrame pending,Runtime common,Reg directory,Reg atomicGate,Label unknown){
        var runtime=pending.reservation().runtime();var grant=pending.reservation().pending();if(!runtime.context().equals(common.context()))throw invalid("Exact private frame common metadata directory required");
        equal(b,runtime.arenaDirectory(),common.arenaDirectory(),unknown);equal(b,runtime.actor(),common.actor(),unknown);equal(b,runtime.scope(),common.scope(),unknown);equal(b,grant.sourceUse().atomicGate(),atomicGate,unknown);
        pointer(b,atomicGate,4,unknown);constant(b,eq(b,atomicGate,directoryLock(b,directory)),0,unknown);
    }
    static void stageFrameLocked(R8WordBuilder b,Environment env,FrameAdmission frame,PendingFrame pending,Runtime common,Reg directory,Reg atomicGate,R8NativeActorMetadataPrefix.State prefix,Label unavailable,Label denied,Label unknown){
        commonFrameBinding(b,pending,common,directory,atomicGate,unknown);prepareFrameLocked(b,env,frame,pending,directory,denied,unknown);var leaf=pending.leaf();
        Reference selected=reference(b,directory,leaf.source().single(),env.index(b,leaf.type()),denied,unknown);
        b.move(pending.allocation(),selected.allocationId());b.move(pending.generation(),selected.generation());b.move(pending.lease(),selected.leaseId());
        if(leaf.controlMove())b.move(pending.predicted(),R8NativeArenaAllocator.reservedSharedControlDescriptor(b,pending.identities(),unavailable,unknown));
        else{
            b.move(pending.predicted(),R8NativeArenaAllocator.reservedSharedViewDescriptor(b,pending.identities(),unavailable,unknown));
            var grant=pending.reservation().pending();R8NativeActorMetadataPrefix.preview(b,prefix,common,directory,leaf.type(),leaf.source().single(),env.index(b,leaf.type()),grant.recipientActor(),grant.recipientScope(),b.literal(0),pending.identities(),unavailable,unknown);
        }
    }
    private static List<Reg> grantWords(SharedTransportGrant grant){
        var use=grant.sourceUse();if(use.initial()!=null)throw invalid("Scoped shared transfer cannot initialize an atomic location");
        return List.of(use.atomicGate(),use.actorGeneration(),use.sharedScopeId(),use.syncBindingId(),use.authorityEvidence(),grant.sourceDescriptor(),grant.sourceType(),grant.targetType(),grant.recipientActor(),grant.recipientActorGeneration(),grant.recipientScope(),grant.recipientScopeKind(),grant.recipientScopeIdentity(),grant.recipientLifetime(),grant.sourceClock(),grant.recipientClock(),grant.handoffEvent(),grant.boundaryIdentity(),grant.authorityEvidence());
    }
    private static List<Reg> returnWords(ReturnSourceGrant grant){return List.of(grant.sourceDescriptor(),grant.sourceType(),grant.sourceIdentity(),grant.sourceLifetime(),grant.lifetimeProfile(),grant.syncProfile(),grant.syncBinding(),grant.lifetimeEvidence());}
    private static void compareWords(R8WordBuilder b,List<Reg> before,List<Reg> after,Label unknown){for(int i=0;i<before.size();i++)equal(b,before.get(i),after.get(i),unknown);}
    static void reobserveFrameLocked(R8WordBuilder b,Environment env,FrameAdmission frame,PendingFrame pending,FrameAuthority authority,Runtime common,Reg directory,Reg atomicGate,R8NativeActorMetadataPrefix.State prefix,Reg startEvidence,Label unknown){
        nonzero(b,startEvidence,unknown);var before=pending.reservation();var observed=Objects.requireNonNull(authority.reobserveLocked(b,env,directory,frame,pending.leaf(),before,startEvidence,unknown));equal(b,observed.startEvidence(),startEvidence,unknown);
        var actual=observed.reservation();frameBinding(b,env,frame,pending.leaf(),actual,unknown);equal(b,actual.reservationEvidence(),before.reservationEvidence(),unknown);
        equal(b,actual.runtime().arenaDirectory(),before.runtime().arenaDirectory(),unknown);compareWords(b,grantWords(before.pending()),grantWords(actual.pending()),unknown);
        if((before.returned()==null)!=(actual.returned()==null))throw invalid("Shared frame return provenance changed at the actual boundary");if(before.returned()!=null)compareWords(b,returnWords(before.returned()),returnWords(actual.returned()),unknown);
        var source=reference(b,directory,pending.leaf().source().single(),env.index(b,pending.leaf().type()),unknown,unknown);
        equal(b,pending.allocation(),source.allocationId(),unknown);equal(b,pending.generation(),source.generation(),unknown);equal(b,pending.lease(),source.leaseId(),unknown);
        Reg descriptor=pending.leaf().controlMove()?R8NativeArenaAllocator.reservedSharedControlDescriptor(b,pending.identities(),unknown,unknown):
                R8NativeArenaAllocator.reservedSharedViewDescriptor(b,pending.identities(),unknown,unknown);equal(b,pending.predicted(),descriptor,unknown);
        stageFrameLocked(b,env,frame,pending,common,directory,atomicGate,prefix,unknown,unknown,unknown);
    }
    /** First reserve and check all dynamically active standalone frame paths. */
    static PendingFrame stageFrame(R8WordBuilder b,Environment env,FrameAdmission frame,R8NativeSharedBoundary.Leaf leaf,FrameAuthority authority,
                                   Label unavailable,Label denied,Label unknown){
        var pending=reserveFrame(b,env,frame,leaf,authority,unavailable,unknown);var reservation=pending.reservation();Runtime runtime=reservation.runtime();SharedTransportGrant grant=reservation.pending();
        Reg directory=directory(b,runtime.context(),unknown),gate=directoryLock(b,directory),atomic=grant.sourceUse().atomicGate();pointer(b,atomic,4,unknown);
        Label refused=b.label("shared-frame-stage-refused"),unresolved=b.label("shared-frame-stage-unresolved"),done=b.label("shared-frame-stage-ready");
        acquire(b,atomic);acquire(b,gate);
        prepareFrameLocked(b,env,frame,pending,directory,refused,unresolved);
        release(b,gate);release(b,atomic);b.jump(done);
        b.mark(refused);release(b,gate);release(b,atomic);nonzero(b,authority.notStarted(b,frame,leaf,reservation,unknown),unknown);b.jump(denied);
        b.mark(unresolved);release(b,gate);release(b,atomic);b.jump(unknown);b.mark(done);
        return pending;
    }
    private static SharedViewTransition publishFrameLocked(R8WordBuilder b,Environment env,FrameAdmission frame,PendingFrame pending,Reg directory,Label growth,Label refused,Label stale,Label unresolved){
        var leaf=pending.leaf();var reservation=pending.reservation();Runtime runtime=reservation.runtime();SharedTransportGrant grant=reservation.pending();
        verifyReturnSource(b,env,directory,leaf,reservation,refused,unresolved);
        if(leaf.controlMove())return R8NativeArenaAllocator.sharedFrameControlMoveLocked(b,runtime,directory,env,leaf.source(),leaf.type(),grant,frame,pending.identities(),growth,refused,stale,unresolved);
        if(leaf.viewMove()){for(Reg absent:List.of(grant.sourceClock(),grant.recipientClock(),grant.handoffEvent()))constant(b,absent,0,unresolved);return R8NativeArenaAllocator.sharedRegisteredLocked(b,runtime,directory,env,leaf.source(),grant,frame,b.literal(0),pending.identities(),growth,refused,stale,unresolved);}
        return R8NativeArenaAllocator.sharedFrameLocked(b,runtime,directory,env,leaf.source(),leaf.type(),grant,frame,pending.identities(),growth,refused,stale,unresolved);
    }
    private static void frameReceipt(R8WordBuilder b,FrameAdmission frame,R8NativeSharedBoundary.Leaf leaf,SharedViewTransition actual,FrameReceipt receipt,Label unknown){
        if(receipt.controlMove()!=leaf.controlMove()||actual.controlMove()!=leaf.controlMove()||receipt.viewMove()!=leaf.viewMove()||actual.viewMove()!=leaf.viewMove())throw invalid("Actual shared MOVE receipt differs from selected policy");
        equal(b,receipt.frameTicket(),frame.frameTicket(),unknown);equal(b,receipt.sourceDescriptor(),leaf.source().single(),unknown);equal(b,receipt.recipientDescriptor(),actual.descriptorId(),unknown);nonzero(b,receipt.observation(),unknown);
    }
    /** The enclosing frame START is already observed and the common gates stay held; every failure is unresolved. */
    static Result commitFrameLocked(R8WordBuilder b,Environment env,FrameAdmission frame,PendingFrame pending,FrameAuthority authority,Runtime common,Reg directory,Reg atomicGate,Reg startEvidence,Label unknown){
        nonzero(b,startEvidence,unknown);commonFrameBinding(b,pending,common,directory,atomicGate,unknown);var leaf=pending.leaf();var reservation=pending.reservation();frameBinding(b,env,frame,leaf,reservation,unknown);
        Reg type=env.index(b,leaf.type());Reference source=reference(b,directory,leaf.source().single(),type,unknown,unknown);
        Reg predicted=leaf.controlMove()?R8NativeArenaAllocator.reservedSharedControlDescriptor(b,pending.identities(),unknown,unknown):R8NativeArenaAllocator.reservedSharedViewDescriptor(b,pending.identities(),unknown,unknown);
        equal(b,predicted,pending.predicted(),unknown);equal(b,source.allocationId(),pending.allocation(),unknown);equal(b,source.generation(),pending.generation(),unknown);equal(b,source.leaseId(),pending.lease(),unknown);
        b.literal(pending.attempted(),1);
        SharedViewTransition actual=publishFrameLocked(b,env,frame,pending,directory,unknown,unknown,unknown,unknown);
        equal(b,actual.descriptorId(),predicted,unknown);equal(b,actual.allocationId(),source.allocationId(),unknown);equal(b,actual.generation(),source.generation(),unknown);equal(b,actual.leaseId(),source.leaseId(),unknown);
        Reference recipient=reference(b,directory,predicted,type,unknown,unknown);equal(b,recipient.allocationId(),source.allocationId(),unknown);equal(b,recipient.generation(),source.generation(),unknown);equal(b,recipient.leaseId(),source.leaseId(),unknown);
        equal(b,field(b,recipient.descriptor(),"DescriptorHeader","owner_actor_id"),reservation.pending().recipientActor(),unknown);equal(b,field(b,recipient.descriptor(),"DescriptorHeader","scope_id"),frame.recipientScope(),unknown);
        if(leaf.controlMove()||leaf.viewMove()){Reg original=lookup(b,table(b,directory,"DescriptorHeader",unknown),leaf.source().single(),unknown);expectedField(b,original,"DescriptorHeader","state",R8NativeSidecars.enumCode("ENUM_VALUE_STATE","MOVED"),unknown);}
        FrameReceipt receipt=Objects.requireNonNull(authority.committedLocked(b,frame,leaf,reservation,actual,startEvidence,unknown));frameReceipt(b,frame,leaf,actual,receipt,unknown);
        if(receipt.startEvidence()==null)throw invalid("Actual common frame START receipt is required");equal(b,receipt.startEvidence(),startEvidence,unknown);return new Result(actual,receipt.observation());
    }
    static void holdFrameLocked(R8WordBuilder b,Reg directory,PendingFrame pending,Label unknown){
        Label skip=b.label("private-frame-shared-hold-inactive");b.branchZero(pending.leaf().active(),skip);b.branchZero(pending.attempted(),skip);
        Reg allocation=lookup(b,table(b,directory,"AllocationHeader",unknown),pending.allocation(),unknown),lease=lookup(b,table(b,directory,"LeaseRecord",unknown),pending.lease(),unknown);
        equal(b,field(b,allocation,"AllocationHeader","generation"),pending.generation(),unknown);equal(b,field(b,lease,"LeaseRecord","allocation_id"),pending.allocation(),unknown);
        setField(b,allocation,"AllocationHeader","state",b.literal(R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","UNKNOWN")));
        setField(b,lease,"LeaseRecord","state",b.literal(R8NativeSidecars.enumCode("ENUM_LEASE_STATE","UNKNOWN")));
        Reg scope=lookup(b,table(b,directory,"SharedScopeRecord",unknown),pending.reservation().pending().sourceUse().sharedScopeId(),unknown);
        setField(b,scope,"SharedScopeRecord","quiescence",b.literal(R8NativeSidecars.enumCode("ENUM_QUIESCENCE","UNKNOWN")));
        for(Reg id:List.of(pending.leaf().source().single(),pending.predicted())){
            Label absent=b.label("private-frame-shared-hold-descriptor-absent");b.branchZero(id,absent);Reg descriptor=lookup(b,table(b,directory,"DescriptorHeader",unknown),id,absent);
            b.branchZero(eq(b,field(b,descriptor,"DescriptorHeader","state"),b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","LIVE"))),absent);
            setField(b,descriptor,"DescriptorHeader","state",b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","UNKNOWN")));b.mark(absent);
        }b.mark(skip);
    }
    /** Revalidate the same pending source/grant before publishing; all frame resource reservations precede this phase. */
    static Result commitFrame(R8WordBuilder b,Environment env,FrameAdmission frame,PendingFrame pending,FrameAuthority authority,
                              Label unavailable,Label denied,Label unknown){
        var leaf=pending.leaf();var reservation=pending.reservation();Runtime runtime=reservation.runtime();SharedTransportGrant grant=reservation.pending();
        equal(b,reservation.frameTicket(),frame.frameTicket(),unknown);nonzero(b,reservation.reservationEvidence(),unknown);constant(b,leaf.active(),1,unknown);
        Reg directory=directory(b,runtime.context(),unknown),gate=directoryLock(b,directory),atomic=grant.sourceUse().atomicGate();pointer(b,atomic,4,unknown);
        Label growth=b.label("shared-frame-capacity-recheck"),refused=b.label("shared-frame-denied"),stale=b.label("shared-frame-stale"),
                unresolved=b.label("shared-frame-unresolved"),done=b.label("shared-frame-committed");
        acquire(b,atomic);acquire(b,gate);
        SharedViewTransition actual=publishFrameLocked(b,env,frame,pending,directory,growth,refused,stale,unresolved);
        release(b,gate);release(b,atomic);
        FrameReceipt receipt=Objects.requireNonNull(authority.committed(b,frame,leaf,reservation,actual,unknown),"Exact private frame handoff receipt required");
        frameReceipt(b,frame,leaf,actual,receipt,unknown);b.jump(done);
        // The exact bounded pre-reservation became unavailable. Do not retry a partially committed frame or recreate a view.
        b.mark(growth);release(b,gate);release(b,atomic);nonzero(b,authority.notStarted(b,frame,leaf,reservation,unknown),unknown);b.jump(unavailable);
        b.mark(refused);b.mark(stale);release(b,gate);release(b,atomic);nonzero(b,authority.notStarted(b,frame,leaf,reservation,unknown),unknown);b.jump(denied);
        b.mark(unresolved);release(b,gate);release(b,atomic);b.jump(unknown);b.mark(done);
        return new Result(actual,receipt.observation());
    }
    static Result emitFrame(R8WordBuilder b,Environment env,FrameAdmission frame,R8NativeSharedBoundary.Leaf leaf,FrameAuthority authority,
                            Label unavailable,Label denied,Label unknown){
        return commitFrame(b,env,frame,stageFrame(b,env,frame,leaf,authority,unavailable,denied,unknown),authority,unavailable,denied,unknown);
    }
    /** Caller owns the surrounding semantic occurrence. The receiver stays gated until the retained receipt is bound. */
    static Result emit(R8WordBuilder b,Runtime runtime,Environment env,ValueShape source,Type target,Authority authority,
                       Label unavailable,Label denied,Label unknown){
        Objects.requireNonNull(authority,"Actual shared transport authority required");
        if(!Objects.equals(runtime.context(),env.context())||!Objects.equals(runtime.actor(),env.actor())||!Objects.equals(runtime.scope(),env.scope()))
            throw invalid("Exact current transport context and source scope required");
        Label retry=b.label("shared-transport-attempt"),growth=b.label("shared-transport-growth"),refused=b.label("shared-transport-denied"),
                stale=b.label("shared-transport-stale"),unresolved=b.label("shared-transport-unresolved"),done=b.label("shared-transport-committed");
        b.mark(retry);SharedTransportGrant grant=Objects.requireNonNull(authority.admit(b,runtime,source,target,unavailable,unknown));
        var ids=R8NativeArenaAllocator.reserveIdentityRange(b,runtime,b.literal(15),unknown);
        Reg directory=directory(b,runtime.context(),unknown),directoryGate=directoryLock(b,directory),atomicGate=grant.sourceUse().atomicGate();
        pointer(b,atomicGate,4,unknown);acquire(b,atomicGate);acquire(b,directoryGate);
        SharedViewTransition actual=R8NativeArenaAllocator.sharedTransportLocked(b,runtime,directory,env,source,target,grant,ids,growth,refused,stale,unresolved);
        release(b,directoryGate);release(b,atomicGate);Reg observation=authority.committed(b,grant,actual,unknown);nonzero(b,observation,unknown);b.jump(done);
        b.mark(growth);release(b,directoryGate);release(b,atomicGate);Reg stopped=authority.notStarted(b,grant,unknown);nonzero(b,stopped,unknown);
        authority.grow(b,runtime,grant,stopped,unavailable,unknown);b.jump(retry);
        b.mark(refused);b.mark(stale);release(b,directoryGate);release(b,atomicGate);nonzero(b,authority.notStarted(b,grant,unknown),unknown);b.jump(denied);
        b.mark(unresolved);release(b,directoryGate);release(b,atomicGate);b.jump(unknown);b.mark(done);
        return new Result(actual,observation);
    }
}
