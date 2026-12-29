package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeArenaAllocator.IdentityRange;
import aic.R8NativeManagedLowering.Environment;
import aic.R8NativeManagedLowering.Piece;
import aic.R8NativeManagedLowering.ValueShape;
import aic.R8NativeSsaCarrier.BoundaryCarrier;
import aic.R8NativeValueLowering.Slot;
import aic.R8TypedCore.Graph;
import aic.R8TypedCore.Node;
import aic.R8TypedCore.ParamSpec;
import aic.R8TypedCore.Type;
import aic.R8TypedCore.TypeKind;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import static aic.R8NativeGuardLowering.*;

/** Same-actor private frame transport of immutable and originally issued non-memory protected carriers. */
final class R8NativePrivateCarrierTransfer {
    private R8NativePrivateCarrierTransfer(){}
    private static final String H="DescriptorHeader";
    private static final Set<String> CAPABILITY_FIELDS=Set.of("state","descriptor","holder_actor","holder_scope","owner_actor","owner_scope","handle","generation","resource_scope","lifetime","kind","rights","owning","handle_count","active_uses");
    private static final Set<String> TOKEN_FIELDS=Set.of("state","descriptor","holder_actor","holder_scope","chain","domain","sequence","predecessor");
    /** Actual selected DI15 native registry layout evidence. No default struct or guessed registry offset. */
    static final class RegistryLayout {
        private final ContentRef evidence;private final TypeKind type;private final long bytes,live,unknown;private final Long partialKnown;private final Map<String,Long> offsets;
        private RegistryLayout(ContentRef evidence,TypeKind type,long bytes,long live,long unknown,Long partialKnown,Map<String,Long> offsets){this.evidence=evidence;this.type=type;this.bytes=bytes;this.live=live;this.unknown=unknown;this.partialKnown=partialKnown;this.offsets=Map.copyOf(offsets);}
        ContentRef evidence(){return evidence;}
        long offset(String name){Long offset=offsets.get(name);if(offset==null)throw invalid("Actual private carrier registry field absent");return offset;}
        long bytes(){return bytes;}
        TypeKind type(){return type;}
        long liveCode(){return live;}
        long unknownCode(){return unknown;}
        Long partialKnownCode(){return partialKnown;}
        Set<Long> occupiedOffsets(){return Set.copyOf(offsets.values());}
    }
    static RegistryLayout bindLayout(R8EvidenceStore store,ContentRef selected,TypeKind type){
        if(type!=TypeKind.CAPABILITY_HANDLE&&type!=TypeKind.EFFECT_TOKEN)throw invalid("Externally selected registry layout only applies to capability and token");
        store.verifyPresent(selected);Map<String,Object> row=store.readJson(selected);
        if(!"NativePrivateCarrierRegistryLayout/1".equals(row.get("kind"))||!type.wire().equals(row.get("carrier_kind")))throw invalid("Actual selected native carrier registry layout differs");
        long bytes=Long.parseLong(Json.text(row.get("row_bytes"))),live=Long.parseUnsignedLong(Json.text(row.get("live_code"))),unknown=Long.parseUnsignedLong(Json.text(row.get("unknown_code")));
        if(bytes<8||bytes%8!=0||live==unknown)throw invalid("Invalid actual native carrier registry geometry/state codes");
        Long partialKnown=row.get("partial_known_code")==null?null:Long.parseUnsignedLong(Json.text(row.get("partial_known_code")));
        if(partialKnown!=null&&(type!=TypeKind.CAPABILITY_HANDLE||partialKnown==live||partialKnown==unknown))throw invalid("Actual usable partial capability state code differs");
        Map<String,Object> raw=Json.object(row.get("fields"));Set<String> required=type==TypeKind.CAPABILITY_HANDLE?CAPABILITY_FIELDS:TOKEN_FIELDS;
        if(!raw.keySet().equals(required))throw invalid("Actual carrier registry roles differ from exact binding");
        Map<String,Long> fields=new LinkedHashMap<>();Set<Long> positions=new HashSet<>();for(var field:raw.entrySet()){
            long offset=Long.parseLong(Json.text(field.getValue()));if(offset<0||offset%8!=0||offset>bytes-8||!positions.add(offset))throw invalid("Actual carrier registry field extent/overlap differs");fields.put(field.getKey(),offset);
        }return new RegistryLayout(selected,type,bytes,live,unknown,partialKnown,fields);
    }
    record RegistryRow(RegistryLayout layout,Reg base,Reg extent,Reg row,Reg generation,Reg charge,Reg evidence,Reg monitorEvidence,Reg selectedAuthority){}
    interface RegistryAuthority {
        /** Physical material from the actual selected live registry, not a semantic MOVE operation. */
        RegistryRow row(R8WordBuilder b,Environment env,Reg directory,BoundaryCarrier source,R8NativeSharedTransport.FrameAdmission frame,Label unavailable,Label unknown);
    }
    record Material(IdentityRange identities,R8NativeSsaCarrier.Authority carriers,RegistryAuthority registries,Reg monitorEvidence,Map<TypeKind,RegistryLayout> selectedLayouts,R8NativePrivateRawBoundary.Authority raw){
        Material{selectedLayouts=Map.copyOf(selectedLayouts);for(var layout:selectedLayouts.entrySet())if(layout.getKey()!=layout.getValue().type)throw invalid("Selected carrier registry layout key differs");}
        Material(IdentityRange identities,R8NativeSsaCarrier.Authority carriers,RegistryAuthority registries,Reg monitorEvidence,Map<TypeKind,RegistryLayout> selectedLayouts){this(identities,carriers,registries,monitorEvidence,selectedLayouts,null);}
        Material(IdentityRange identities,R8NativeSsaCarrier.Authority carriers,RegistryAuthority registries,Reg monitorEvidence){this(identities,carriers,registries,monitorEvidence,Map.of());}
    }
    record Leaf(int ordinal,int descriptorIndex,int lengthIndex,List<R8LegalIR.PathStep> path,Type type,ValueShape value,Reg active,String mode,ParamSpec parameter){Leaf{path=List.copyOf(path);}}
    record Plan(int ordinal,Slot snapshot,List<Leaf> leaves){Plan{leaves=List.copyOf(leaves);}}
    private record Stage(Leaf leaf,Reg replacement,Reg descriptor,Reg payloadRef,Reg type,Reg stateAddress,Reg currentAddress,Reg holderScopeAddress,Reg ownerScopeAddress,Reg live,Reg unknown,Reg registryEvidence,Reg sourceLifetime,Reg lifetimeEvidence,Reg loanEvidence,R8NativePrivateRawBoundary.Receipt raw){}
    record Receipt(int ordinal,List<R8LegalIR.PathStep> path,String mode,ParamSpec parameter,Reg active,Reg sourceDescriptor,Reg recipientDescriptor,Reg registryEvidence,Reg sourceLifetime,Reg lifetimeEvidence,Reg loanEvidence,R8NativePrivateRawBoundary.Receipt raw){
        Receipt{path=List.copyOf(path);}
        Receipt(int ordinal,List<R8LegalIR.PathStep> path,String mode,ParamSpec parameter,Reg active,Reg sourceDescriptor,Reg recipientDescriptor,Reg registryEvidence,Reg sourceLifetime,Reg lifetimeEvidence,Reg loanEvidence){this(ordinal,path,mode,parameter,active,sourceDescriptor,recipientDescriptor,registryEvidence,sourceLifetime,lifetimeEvidence,loanEvidence,null);}
    }
    static final class Prepared {
        private final List<Stage> stages;private final R8NativeSharedTransport.FrameAdmission frame;private final IdentityRange identities;private final Reg count,actor;private final R8NativeCellLowering.Block block;
        private boolean consumed;
        private Prepared(List<Stage> stages,R8NativeSharedTransport.FrameAdmission frame,IdentityRange identities,Reg count,Reg actor,R8NativeCellLowering.Block block){this.stages=List.copyOf(stages);this.frame=frame;this.identities=identities;this.count=count;this.actor=actor;this.block=block;}
        List<Reg> replacements(){return stages.stream().map(Stage::replacement).toList();}
        List<Receipt> receipts(){return stages.stream().map(stage->new Receipt(stage.leaf().ordinal(),stage.leaf().path(),stage.leaf().mode(),stage.leaf().parameter(),stage.leaf().active(),stage.raw()==null?stage.leaf().value().word(0,64):stage.descriptor(),stage.raw()==null?stage.replacement():stage.descriptor(),stage.registryEvidence(),stage.sourceLifetime(),stage.lifetimeEvidence(),stage.loanEvidence(),stage.raw())).toList();}
        Reg moved(){return count;}
    }
    static final class Combined {
        private final List<Plan> genericPlans;private final Prepared generic;private final R8NativeCapabilityLoan.Group loans;private final Reg borrowed;
        private Combined(List<Plan> genericPlans,Prepared generic,R8NativeCapabilityLoan.Group loans,Reg borrowed){this.genericPlans=List.copyOf(genericPlans);this.generic=generic;this.loans=loans;this.borrowed=borrowed;}
        Prepared generic(){return generic;}R8NativeCapabilityLoan.Group loans(){return loans;}Reg moved(){return generic.moved();}Reg borrowed(){return borrowed;}
        List<Receipt> receipts(){return generic.receipts();}List<R8NativeCapabilityLoan.Receipt> loanReceipts(){return loans==null?List.of():loans.receipts();}
    }
    private static AicException invalid(String detail){return new AicException("E_ABI_MISMATCH",detail);}
    private static boolean carrier(Type type){return Set.of(TypeKind.BYTES,TypeKind.STRING,TypeKind.FUNCTION_REF,TypeKind.RAW_PTR,TypeKind.CAPABILITY_HANDLE,TypeKind.TASK,TypeKind.THREAD,TypeKind.EFFECT_TOKEN).contains(type.kind());}
    static boolean needsTransport(Slot source){return source.pieces().stream().anyMatch(piece->carrier(piece.type()));}
    private static List<Integer> component(Slot slot,List<R8LegalIR.PathStep> path,Type type){
        List<Integer> indices=new ArrayList<>();for(int i=0;i<slot.pieces().size();i++){var piece=slot.pieces().get(i);if(piece.path().equals(path)&&piece.type()==type)indices.add(i);}return indices;
    }
    static Plan plan(R8WordBuilder b,Environment env,int ordinal,Slot source,String mode,Label invalid){
        return plan(b,env,ordinal,source,mode,null,invalid);
    }
    static Plan plan(R8WordBuilder b,Environment env,int ordinal,ParamSpec parameter,Slot source,Label invalid){
        if(parameter==null||parameter.type()!=source.type())throw invalid("Exact private carrier parameter TypeId differs");return plan(b,env,ordinal,source,parameter.passMode(),parameter,invalid);
    }
    private static Plan plan(R8WordBuilder b,Environment env,int ordinal,Slot source,String mode,ParamSpec parameter,Label invalid){
        if(ordinal<0||!Set.of("COPY","MOVE","BORROW","SHARE_SYNC").contains(mode))throw invalid("Exact private non-memory pass mode required");
        Slot snapshot=new Slot(source.id(),source.type(),source.pieces(),R8NativeValueLowering.snapshotActive(b,env.graph(),source,invalid));List<Leaf> leaves=new ArrayList<>();
        for(int i=0;i<source.pieces().size();i++){
            var piece=source.pieces().get(i);Type type=piece.type();if(!carrier(type))continue;List<Integer> indices=component(snapshot,piece.path(),type);if(indices.get(0)!=i)continue;
            boolean immutable=type.kind()==TypeKind.BYTES||type.kind()==TypeKind.STRING;if(indices.size()!=(immutable?2:1))throw invalid("Exact carrier word geometry differs");List<Piece> shape=new ArrayList<>();
            for(int j=0;j<indices.size();j++){var word=source.pieces().get(indices.get(j));if(word.bitWidth()!=64||word.byteOffset()!=piece.byteOffset()+8L*j)throw invalid("Exact protected carrier word offset differs");shape.add(new Piece(snapshot.registers().get(indices.get(j)),64L*j,64));}
            Reg active=R8NativeSharedBoundary.activePath(b,env.graph(),snapshot,piece.path(),type);leaves.add(new Leaf(ordinal,i,immutable?indices.get(1):-1,piece.path(),type,new ValueShape(type,shape),active,mode,parameter));
        }return new Plan(ordinal,snapshot,leaves);
    }
    static R8NativeActorLowering.IdentityCurrent frame(R8WordBuilder b,Environment env,Reg directory,R8NativeSharedTransport.FrameAdmission actual,Label denied,Label unknown){
        var now=R8NativeActorLowering.currentIdentity(b,env.context(),unknown);var occurrence=actual.occurrence();var admitted=occurrence.slot();
        equal(b,now.actorId(),env.actor(),unknown);equal(b,now.actorScope(),env.scope(),unknown);equal(b,now.actorId(),admitted.actorId(),unknown);equal(b,now.actorGeneration(),admitted.actorGeneration(),unknown);
        equal(b,now.workerId(),admitted.workerId(),unknown);equal(b,now.workerGeneration(),admitted.workerGeneration(),unknown);equal(b,now.admissionOrdinal(),occurrence.ordinal(),unknown);equal(b,now.occurrenceSequence(),admitted.eventSequence(),unknown);
        equal(b,now.frameSlot(),field(b,admitted.occurrenceRecord(),"StepOccurrenceRecord","slot_id"),unknown);constant(b,eq(b,env.scope(),actual.recipientScope()),0,denied);
        Reg target=lookup(b,table(b,directory,"OwnerScopeRecord",unknown),actual.recipientScope(),denied);equal(b,field(b,target,"OwnerScopeRecord","actor_id"),env.actor(),denied);
        expectedField(b,target,"OwnerScopeRecord","scope_kind",R8NativeSidecars.enumCode("ENUM_SCOPE_KIND","FUNCTION_FRAME"),denied);equal(b,field(b,target,"OwnerScopeRecord","scope_identity"),actual.recipientScopeIdentity(),denied);equal(b,field(b,target,"OwnerScopeRecord","lifetime_id"),actual.recipientLifetime(),denied);
        Reg contract=lookup(b,table(b,directory,"IdentityRecord",unknown),actual.boundaryIdentity(),unknown);expectedField(b,contract,"IdentityRecord","namespace_kind",R8NativeSidecars.enumCode("ENUM_ID_NAMESPACE","BOUNDARY_CONTRACT"),unknown);
        nonzero(b,actual.frameTicket(),unknown);nonzero(b,actual.authorityEvidence(),unknown);nonzero(b,actual.recipientLifetime(),denied);return now;
    }
    private static void disjoint(R8WordBuilder b,Reg base,Reg bytes,Reg other,Reg length,Label unknown){
        Label empty=b.label("private-carrier-empty-range");b.branchZero(length,empty);Reg end=checkedAdd(b,base,bytes,unknown),otherEnd=checkedAdd(b,other,length,unknown);
        constant(b,and(b,ult(b,base,otherEnd),ult(b,other,end)),0,unknown);b.mark(empty);
    }
    static void registryExtent(R8WordBuilder b,Reg directory,Reg base,Reg extent,Reg row,long bytes,Reg charge,Label unknown){
        pointer(b,base,8,unknown);pointer(b,row,8,unknown);nonzero(b,charge,unknown);atMost(b,base,row,unknown);atMost(b,checkedAdd(b,row,b.literal(bytes),unknown),checkedAdd(b,base,extent,unknown),unknown);
        metadataDisjoint(b,directory,base,extent,unknown);
        for(String name:List.of("AllocationHeader","SliceDescriptor")){
            Table actual=table(b,directory,name,unknown);Reg i=b.fresh();b.literal(i,0);Label scan=b.label("carrier-registry-user-overlap-scan"),next=b.label("carrier-registry-user-overlap-next"),done=b.label("carrier-registry-user-clear");
            b.mark(scan);b.branchZero(ult(b,i,actual.used()),done);Reg item=row(b,actual,i,unknown);
            b.branchZero(not(b,eq(b,field(b,item,name,"state"),b.literal(R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","RETIRED")))),next);
            disjoint(b,base,extent,field(b,item,name,name.equals("AllocationHeader")?"physical_base":"base"),field(b,item,name,name.equals("AllocationHeader")?"size_bytes":"backing_extent"),unknown);
            b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);
        }
    }
    static void metadataDisjoint(R8WordBuilder b,Reg directory,Reg base,Reg extent,Label unknown){
        Reg directoryBytes=checkedAdd(b,b.literal(R8NativeSidecars.stride("MemoryDirectoryPrefix")),checkedMultiply(b,field(b,directory,"MemoryDirectoryPrefix","table_count"),R8NativeSidecars.stride("TableDescriptor"),unknown),unknown);
        disjoint(b,base,extent,directory,directoryBytes,unknown);Reg ledger=field(b,directory,"MemoryDirectoryPrefix","shared_ledger_ptr");disjoint(b,base,extent,ledger,b.literal(R8NativeSidecars.stride("LedgerDirectoryPrefix")),unknown);
        List<String> ledgerFields=List.of("counter_table","depth_table","denial_cells"),ledgerRows=List.of("BudgetCounterRecord","FrameDepthRecord","DenialCellRecord");
        for(int i=0;i<ledgerFields.size();i++){
            Table actual=descriptor(b,field(b,ledger,"LedgerDirectoryPrefix",ledgerFields.get(i)),ledgerRows.get(i),20+i,unknown);
            disjoint(b,base,extent,actual.descriptor(),b.literal(R8NativeSidecars.stride("TableDescriptor")),unknown);disjoint(b,base,extent,actual.base(),actual.extent(),unknown);
        }
        for(String name:List.of("AllocationHeader",H,"SliceDescriptor","IdentityRecord","TypeLayoutRecord","ProfileRecord","OwnerScopeRecord","TypedCellRecord","LeaseRecord","SharedScopeRecord","LogicalViewRecord","InitMapRecord","RawProofRecord","CleanupResourceRecord","CleanupReservationRecord","FreeIntervalRecord","ClockRecord","RaceIntervalRecord","AtomicLocationRecord")){
            Table actual=table(b,directory,name,unknown);disjoint(b,base,extent,actual.base(),actual.extent(),unknown);
        }
    }
    private static Reg cell(R8WordBuilder b,RegistryRow row,String name,Label unknown){return checkedAdd(b,row.row(),b.literal(row.layout().offset(name)),unknown);}
    private static void registryValue(R8WordBuilder b,RegistryRow row,String name,Reg expected,Label unknown){equal(b,loadWord(b,cell(b,row,name,unknown),0),expected,unknown);}
    private static void registryStage(R8WordBuilder b,Environment env,Reg directory,Material material,BoundaryCarrier checked,R8NativeSharedTransport.FrameAdmission frame,Stage stage,Label denied,Label unavailable,Label unknown){
        TypeKind kind=stage.leaf().type().kind();R8NativeSsaCarrier.ActorGrant actor=checked.actor();
        if(actor!=null){
            equal(b,actor.registryPin(),material.monitorEvidence(),unknown);
            b.move(stage.registryEvidence(),actor.registryPin());
            String root=R8NativeSsaCarrier.ActorGeometry.ROOT,row=R8NativeSsaCarrier.ActorGeometry.ROW;Reg registry=actor.registry(),base=R8NativeSsaCarrier.ActorGeometry.get(b,registry,root,"base"),extent=R8NativeSsaCarrier.ActorGeometry.get(b,registry,root,"extent"),charge=R8NativeSsaCarrier.ActorGeometry.get(b,registry,root,"charge_id");
            registryExtent(b,directory,base,extent,checked.actorRow(),R8NativeSsaCarrier.ActorGeometry.stride(row),charge,unknown);
            b.move(stage.stateAddress(),checkedAdd(b,checked.actorRow(),b.literal(R8NativeSsaCarrier.ActorGeometry.field(row,"handle_state")),unknown));
            b.move(stage.currentAddress(),checkedAdd(b,checked.actorRow(),b.literal(R8NativeSsaCarrier.ActorGeometry.field(row,"handle_descriptor")),unknown));
            b.move(stage.holderScopeAddress(),checkedAdd(b,checked.actorRow(),b.literal(R8NativeSsaCarrier.ActorGeometry.field(row,"holder_scope")),unknown));
            b.literal(stage.live(),R8NativeSsaCarrier.ActorGeometry.code("HANDLE","JOINABLE"));b.literal(stage.unknown(),R8NativeSsaCarrier.ActorGeometry.code("HANDLE","UNKNOWN"));return;
        }
        if(material.registries()==null)throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual selected native protected carrier registry material unavailable");
        RegistryRow row=Objects.requireNonNull(material.registries().row(b,env,directory,checked,frame,unavailable,unknown));if(row.layout()!=material.selectedLayouts().get(kind))throw invalid("Actual native registry row is not bound to the selected immutable layout evidence");
        equal(b,row.monitorEvidence(),material.monitorEvidence(),unknown);equal(b,row.selectedAuthority(),frame.authorityEvidence(),unknown);nonzero(b,row.generation(),unknown);
        b.move(stage.registryEvidence(),row.evidence());
        registryExtent(b,directory,row.base(),row.extent(),row.row(),row.layout().bytes,row.charge(),unknown);
        Reg currentState=loadWord(b,cell(b,row,"state",unknown),0);constant(b,eq(b,currentState,b.literal(row.layout().unknown)),0,unknown);
        Reg usable=eq(b,currentState,b.literal(row.layout().live));if(row.layout().partialKnown!=null)usable=binary(b,"OR",usable,eq(b,currentState,b.literal(row.layout().partialKnown)));
        nonzero(b,usable,denied);registryValue(b,row,"descriptor",checked.identity(),denied);registryValue(b,row,"holder_actor",env.actor(),denied);registryValue(b,row,"holder_scope",env.scope(),denied);
        if(kind==TypeKind.CAPABILITY_HANDLE){
            var cap=checked.capability();equal(b,row.evidence(),cap.registryEvidence(),unknown);constant(b,cap.owning(),1,denied);
            for(var value:List.of(Map.entry("owner_actor",cap.registeredOwner()),Map.entry("owner_scope",env.scope()),Map.entry("handle",cap.handle()),Map.entry("generation",cap.generation()),Map.entry("resource_scope",cap.resourceScope()),Map.entry("lifetime",cap.lifetime()),Map.entry("kind",cap.kindIdentity()),Map.entry("rights",cap.rightsIdentity())))registryValue(b,row,value.getKey(),value.getValue(),unknown);
            equal(b,cap.registeredOwner(),env.actor(),denied);registryValue(b,row,"owning",b.literal(1),denied);registryValue(b,row,"handle_count",b.literal(1),denied);registryValue(b,row,"active_uses",b.literal(0),denied);
            b.move(stage.ownerScopeAddress(),cell(b,row,"owner_scope",unknown));
        }else{
            var token=checked.token();equal(b,row.evidence(),token.lineageEvidence(),unknown);
            for(var value:List.of(Map.entry("chain",token.chainIdentity()),Map.entry("domain",token.domain()),Map.entry("sequence",token.sequence()),Map.entry("predecessor",token.predecessor())))registryValue(b,row,value.getKey(),value.getValue(),unknown);
        }
        b.move(stage.stateAddress(),cell(b,row,"state",unknown));b.move(stage.currentAddress(),cell(b,row,"descriptor",unknown));b.move(stage.holderScopeAddress(),cell(b,row,"holder_scope",unknown));b.move(stage.live(),currentState);b.literal(stage.unknown(),row.layout().unknown);
    }
    private static Stage blank(R8WordBuilder b,Leaf leaf){List<Reg> values=new ArrayList<>();for(int i=0;i<14;i++)values.add(b.literal(0));return new Stage(leaf,values.get(0),values.get(1),values.get(2),values.get(3),values.get(4),values.get(5),values.get(6),values.get(7),values.get(8),values.get(9),values.get(10),values.get(11),values.get(12),values.get(13),leaf.type().kind()==TypeKind.RAW_PTR?R8NativePrivateRawBoundary.blank(b):null);}
    private static boolean immutable(Leaf leaf){return Set.of(TypeKind.BYTES,TypeKind.STRING,TypeKind.FUNCTION_REF).contains(leaf.type().kind());}
    private static boolean readLoan(Leaf leaf){
        if(!immutable(leaf)||!leaf.mode().equals("BORROW")||leaf.parameter()==null)return false;
        var policy=leaf.parameter().borrowPolicy();return R8TypedCore.text(policy,"kind").equals("READ")&&Set.of("CALL_ONLY","SOURCE_LIFETIME").contains(R8TypedCore.text(policy,"lifetime"))&&R8TypedCore.text(policy,"escape").equals("FORBID")&&R8TypedCore.option(policy.field("destination_policy_ref"))==null;
    }
    private static boolean illegalImmutableWrite(Leaf leaf){return immutable(leaf)&&leaf.mode().equals("BORROW")&&leaf.parameter()!=null&&R8TypedCore.text(leaf.parameter().borrowPolicy(),"kind").equals("WRITE");}
    private static void immutableLoan(R8WordBuilder b,Environment env,Reg directory,R8NativeSharedTransport.FrameAdmission frame,Stage stage,BoundaryCarrier function,R8NativeManagedLowering.ImmutableView view,Label unknown){
        if(function!=null){b.move(stage.sourceLifetime(),function.function().moduleGeneration());b.move(stage.lifetimeEvidence(),function.function().moduleLiveness());}
        else{
            Label empty=b.label("private-immutable-loan-empty"),done=b.label("private-immutable-loan-lifetime");b.branchZero(view.length(),empty);
            b.move(stage.sourceLifetime(),field(b,view.allocation(),"AllocationHeader","lifetime_id"));b.jump(done);b.mark(empty);
            Reg source=lookup(b,table(b,directory,"OwnerScopeRecord",unknown),env.scope(),unknown);b.move(stage.sourceLifetime(),field(b,source,"OwnerScopeRecord","lifetime_id"));b.mark(done);
            b.move(stage.lifetimeEvidence(),frame.authorityEvidence());
        }
        nonzero(b,stage.sourceLifetime(),unknown);nonzero(b,stage.lifetimeEvidence(),unknown);b.move(stage.loanEvidence(),frame.authorityEvidence());
    }
    private static List<Reg> registryEdits(Stage stage){return List.of(stage.stateAddress(),stage.currentAddress(),stage.holderScopeAddress(),stage.ownerScopeAddress());}
    private static void distinctEdits(R8WordBuilder b,Stage current,List<Stage> prior,Label unknown){
        for(Stage staged:prior)if(staged.leaf().type().linear()&&staged.leaf().mode().equals("MOVE"))
            for(Reg next:registryEdits(current))for(Reg old:registryEdits(staged))constant(b,and(b,not(b,eq(b,next,b.literal(0))),eq(b,next,old)),0,unknown);
    }
    /** Actual common monitor and memory-directory gates must remain held across stage and commit. */
    static Prepared stageLocked(R8WordBuilder b,Environment env,Node original,Reg directory,List<Plan> plans,R8NativeSharedTransport.FrameAdmission actual,Material material,
                                Label grow,Label denied,Label unavailable,Label unknown){
        frame(b,env,directory,actual,denied,unknown);Objects.requireNonNull(material);nonzero(b,material.monitorEvidence(),unknown);Reg count=b.literal(0);List<Stage> stages=new ArrayList<>();
        for(Plan plan:plans)for(Leaf leaf:plan.leaves()){
            Stage stage=blank(b,leaf);Label inactive=b.label("private-carrier-inactive");b.branchZero(leaf.active(),inactive);boolean move=leaf.mode().equals("MOVE")&&leaf.type().linear(),loan=readLoan(leaf);
            if(leaf.mode().equals("COPY")&&!leaf.type().copyable()||leaf.type().kind()==TypeKind.CAPABILITY_HANDLE&&leaf.type().field("kind_id").equals("CLEANUP_ENTRY"))b.jump(denied);
            else if(illegalImmutableWrite(leaf))b.jump(denied);
            else if(!Set.of("COPY","MOVE").contains(leaf.mode())&&!loan)b.jump(unavailable);
            else if(leaf.type().kind()==TypeKind.BYTES||leaf.type().kind()==TypeKind.STRING){
                if(loan){var view=R8NativeManagedLowering.immutable(b,leaf.value(),env,directory,unknown);if(leaf.type().kind()==TypeKind.STRING)R8NativeManagedLowering.validateUtf8(b,view,unknown);immutableLoan(b,env,directory,actual,stage,null,view,unknown);}
                else R8NativeManagedLowering.protectedValue(b,env,directory,leaf.value(),denied,unknown);b.move(stage.replacement(),leaf.value().word(0,64));
            }else if(material.carriers()==null)b.jump(unavailable);
            else if(leaf.type().kind()==TypeKind.RAW_PTR){
                if(material.raw()==null)b.jump(unavailable);
                else{
                    var raw=R8NativeSsaCarrier.validateRawBoundary(b,env,directory,original,leaf.value(),leaf.mode().equals("MOVE"),material.carriers(),actual.occurrence().slot().semanticSite(),unavailable,denied,unknown);
                    var target=Objects.requireNonNull(material.raw().recipient(b,env,directory,leaf,raw,actual,unavailable,denied,unknown));
                    R8NativePrivateRawBoundary.verify(b,env,directory,leaf,raw,target,actual,stage.raw(),unavailable,denied,unknown);b.move(stage.replacement(),stage.raw().bits());
                }
            }
            else{
                BoundaryCarrier checked=R8NativeSsaCarrier.validateBoundary(b,env,directory,original,leaf.value(),move,material.carriers(),unavailable,denied,unknown);
                R8NativeSsaCarrier.Grant sourceGrant=checked.function()!=null?checked.function().grant():checked.capability()!=null?checked.capability().grant():checked.actor()!=null?checked.actor().grant():checked.token().grant();
                equal(b,sourceGrant.sourceSite(),actual.occurrence().slot().semanticSite(),unknown);
                if(move){
                    if(material.identities()==null||checked.actor()==null&&(material.registries()==null||!material.selectedLayouts().containsKey(leaf.type().kind())))b.jump(unavailable);
                    else{
                        for(Stage prior:stages)if(prior.leaf().type().linear()&&prior.leaf().mode().equals("MOVE"))constant(b,and(b,prior.leaf().active(),eq(b,prior.leaf().value().single(),checked.identity())),0,denied);
                        Reg next=checkedAdd(b,material.identities().cursor(),count,unknown);require(b,ult(b,next,material.identities().end()),grow);require(b,ult(b,checked.identity(),next),unknown);
                        b.move(stage.replacement(),next);b.move(stage.descriptor(),checked.descriptor());b.move(stage.payloadRef(),field(b,checked.descriptor(),H,"payload_ref"));b.move(stage.type(),env.index(b,leaf.type()));
                        registryStage(b,env,directory,material,checked,actual,stage,denied,unavailable,unknown);distinctEdits(b,stage,stages,unknown);b.move(count,add(b,count,b.literal(1)));
                    }
                }else{b.move(stage.replacement(),checked.identity());if(checked.function()!=null)b.move(stage.registryEvidence(),checked.function().codeEvidence());if(loan)immutableLoan(b,env,directory,actual,stage,checked,null,unknown);}
            }
            b.mark(inactive);stages.add(stage);
        }
        Table descriptors=table(b,directory,H,unknown);Reg start=b.literal(0),source=b.literal(0),target=b.literal(0),bytes=b.literal(0),used=b.literal(0);Label empty=b.label("private-no-carrier-move");b.branchZero(count,empty);
        if(material.identities()==null)b.jump(unavailable);else{var block=R8NativeCellLowering.prepareBlock(b,descriptors,material.identities().cursor(),count,0,grow,unknown);b.move(start,block.start());b.move(source,block.suffixSource());b.move(target,block.suffixTarget());b.move(bytes,block.suffixBytes());b.move(used,block.finalUsed());}
        b.mark(empty);return new Prepared(stages,actual,material.identities(),count,env.actor(),new R8NativeCellLowering.Block(descriptors,start,source,target,bytes,used));
    }
    static List<Slot> replace(R8WordBuilder b,Graph graph,List<Plan> plans,List<Slot> handed,Prepared prepared,Label unknown){
        List<Slot> result=new ArrayList<>(handed);int index=0;for(Plan plan:plans){Slot target=result.get(plan.ordinal());if(target.type()!=plan.snapshot().type())throw invalid("Exact private carrier recipient TypeId differs");
            List<Reg> regs=new ArrayList<>(R8NativeValueLowering.snapshotActive(b,graph,target,unknown));Slot output=new Slot(target.id(),target.type(),target.pieces(),regs);
            for(Leaf leaf:plan.leaves()){
                Stage stage=prepared.stages.get(index++);if(stage.leaf()!=leaf)throw invalid("Exact private carrier receipt order differs");List<Integer> positions=component(target,leaf.path(),leaf.type());if(positions.size()!=(leaf.lengthIndex()<0?1:2))throw invalid("Private carrier recipient geometry differs");
                equal(b,leaf.active(),R8NativeSharedBoundary.activePath(b,graph,output,leaf.path(),leaf.type()),unknown);Label inactive=b.label("private-carrier-replacement-inactive");b.branchZero(leaf.active(),inactive);
                b.move(regs.get(positions.get(0)),stage.replacement());if(leaf.lengthIndex()>=0)b.move(regs.get(positions.get(1)),leaf.value().word(8,64));b.mark(inactive);
            }result.set(plan.ordinal(),output);
        }if(index!=prepared.stages.size())throw invalid("Exact private carrier receipt population differs");return List.copyOf(result);
    }
    static Reg commitLocked(R8WordBuilder b,Prepared actual,Reg observation,Label unknown){
        if(actual.consumed)throw invalid("Private carrier transition already consumed");actual.consumed=true;nonzero(b,observation,unknown);
        if(actual.identities==null){constant(b,actual.count,0,unknown);return observation;}
        Label done=b.label("private-carrier-commit-done");b.branchZero(actual.count,done);
        for(Stage stage:actual.stages)if(stage.leaf().type().linear()&&stage.leaf().mode().equals("MOVE")){
            Label inactive=b.label("private-carrier-move-inactive");b.branchZero(stage.leaf().active(),inactive);
            expectedField(b,stage.descriptor(),H,"state",R8NativeSidecars.enumCode("ENUM_VALUE_STATE","LIVE"),unknown);equal(b,loadWord(b,stage.stateAddress(),0),stage.live(),unknown);equal(b,loadWord(b,stage.currentAddress(),0),stage.leaf().value().single(),unknown);
            b.mark(inactive);
        }
        for(Stage stage:actual.stages)if(stage.leaf().type().linear()&&stage.leaf().mode().equals("MOVE")){
            Label inactive=b.label("private-carrier-owner-rebind-inactive"),noOwner=b.label("private-carrier-no-resource-owner-word");b.branchZero(stage.leaf().active(),inactive);
            b.storeWord(stage.stateAddress(),0,stage.unknown());setField(b,stage.descriptor(),H,"state",b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","MOVED")));
            b.storeWord(stage.currentAddress(),0,stage.replacement());b.storeWord(stage.holderScopeAddress(),0,actual.frame.recipientScope());b.branchZero(stage.ownerScopeAddress(),noOwner);b.storeWord(stage.ownerScopeAddress(),0,actual.frame.recipientScope());b.mark(noOwner);b.mark(inactive);
        }
        R8NativeCellLowering.shiftBlock(b,actual.block);Reg i=b.literal(0),charge=field(b,actual.block.table().descriptor(),"TableDescriptor","charge_id");
        for(Stage stage:actual.stages)if(stage.leaf().type().linear()&&stage.leaf().mode().equals("MOVE")){
            Label inactive=b.label("private-carrier-successor-inactive");b.branchZero(stage.leaf().active(),inactive);Reg row=add(b,actual.block.start(),binary(b,"MULLO",i,b.literal(actual.block.table().stride())));
            setField(b,row,H,"descriptor_id",stage.replacement());setField(b,row,H,"value_kind",b.literal(R8NativeSidecars.enumCode("TYPE_KIND_CODE",stage.leaf().type().kind().wire())));
            setField(b,row,H,"type_registry_index",stage.type());setField(b,row,H,"state",b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","LIVE")));setField(b,row,H,"owner_actor_id",actual.actor);
            setField(b,row,H,"scope_id",actual.frame.recipientScope());setField(b,row,H,"payload_ref",stage.payloadRef());setField(b,row,H,"charge_id",charge);b.move(i,add(b,i,b.literal(1)));b.mark(inactive);
        }
        R8NativeCellLowering.sealBlock(b,actual.block);
        for(Stage stage:actual.stages)if(stage.leaf().type().linear()&&stage.leaf().mode().equals("MOVE")){
            Label inactive=b.label("private-carrier-registry-live-inactive");b.branchZero(stage.leaf().active(),inactive);b.storeWord(stage.stateAddress(),0,stage.live());b.mark(inactive);
        }
        b.move(actual.identities.cursor(),add(b,actual.identities.cursor(),actual.count));b.mark(done);return observation;
    }
    /** Preflight all private nonmemory leaves against the same actual protected frame and directory. */
    static Combined stageCombinedLocked(R8WordBuilder b,Environment env,Node original,Reg directory,List<Plan> plans,R8NativeSharedTransport.FrameAdmission frame,
                                        Material genericMaterial,R8NativeCapabilityLoan.Material loanMaterial,Label grow,Label denied,Label unavailable,Label unknown){
        List<Plan> genericPlans=new ArrayList<>();List<Leaf> borrowed=new ArrayList<>();
        for(Plan plan:plans){List<Leaf> generic=new ArrayList<>();for(Leaf leaf:plan.leaves()){if(R8NativeCapabilityLoan.supports(leaf))borrowed.add(leaf);else generic.add(leaf);}if(!generic.isEmpty())genericPlans.add(new Plan(plan.ordinal(),plan.snapshot(),generic));}
        Prepared normal=stageLocked(b,env,original,directory,genericPlans,frame,genericMaterial,grow,denied,unavailable,unknown);if(borrowed.isEmpty())return new Combined(genericPlans,normal,null,b.literal(0));
        if(loanMaterial==null)throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual dependent capability frame material unavailable");equal(b,genericMaterial.monitorEvidence(),loanMaterial.monitorEvidence(),unknown);
        if(genericMaterial.identities()!=null&&loanMaterial.identities()!=null){var a=genericMaterial.identities();var c=loanMaterial.identities();constant(b,and(b,ult(b,a.cursor(),c.end()),ult(b,c.cursor(),a.end())),0,denied);}
        var loans=R8NativeCapabilityLoan.stageLocked(b,env,original,directory,borrowed,frame,loanMaterial,grow,denied,unavailable,unknown);Table descriptors=table(b,directory,H,unknown);Reg count=checkedAdd(b,normal.moved(),loans.count(),unknown);atMost(b,checkedAdd(b,descriptors.used(),count,unknown),descriptors.capacity(),grow);
        for(Stage stage:normal.stages)if(stage.leaf().type().linear()&&stage.leaf().mode().equals("MOVE")){
            Label inactive=b.label("private-combined-move-inactive");b.branchZero(stage.leaf().active(),inactive);
            for(var loan:loans.stages()){
                Label skip=b.label("private-combined-loan-inactive");b.branchZero(loan.leaf().active(),skip);
                if(stage.leaf().type().kind()==TypeKind.CAPABILITY_HANDLE){Reg payload=fixedPayload(b,directory,stage.descriptor(),"CAPABILITY_PAYLOAD",unknown);constant(b,and(b,eq(b,field(b,payload,"CapabilityPayload","handle"),loan.receipt().handle()),eq(b,field(b,payload,"CapabilityPayload","generation"),loan.receipt().generation())),0,denied);}
                for(Reg edit:registryEdits(stage))for(RegistryRow row:List.of(loan.rows().source(),loan.rows().owner(),loan.rows().dependent())){
                    Reg end=checkedAdd(b,row.row(),b.literal(row.layout().bytes()),unknown);constant(b,and(b,not(b,eq(b,edit,b.literal(0))),and(b,not(b,ult(b,edit,row.row())),ult(b,edit,end))),0,denied);
                }b.mark(skip);
            }b.mark(inactive);
        }return new Combined(genericPlans,normal,loans,loans.count());
    }
    /** Same actual started frame; semantic preflight has already completed for both disjoint groups. */
    static Reg commitCombinedLocked(R8WordBuilder b,Reg directory,Combined actual,Reg observation,Label unknown){
        Reg committed=commitLocked(b,actual.generic(),observation,unknown);if(actual.loans()!=null){R8NativeCapabilityLoan.rebaseBlockLocked(b,directory,actual.loans(),unknown);equal(b,committed,R8NativeCapabilityLoan.commitLocked(b,actual.loans(),observation,unknown),unknown);}return committed;
    }
    static List<Slot> replaceCombined(R8WordBuilder b,Graph graph,List<Slot> handed,Combined actual,Label unknown){
        List<Slot> replaced=replace(b,graph,actual.genericPlans,handed,actual.generic(),unknown);return actual.loans()==null?replaced:R8NativeCapabilityLoan.replace(b,graph,replaced,actual.loans(),unknown);
    }
}
