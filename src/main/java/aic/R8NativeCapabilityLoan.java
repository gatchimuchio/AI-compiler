package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeArenaAllocator.IdentityRange;
import aic.R8NativeManagedLowering.Environment;
import aic.R8NativePrivateCarrierTransfer.Leaf;
import aic.R8NativePrivateCarrierTransfer.RegistryLayout;
import aic.R8NativePrivateCarrierTransfer.RegistryRow;
import aic.R8NativeSharedTransport.FrameAdmission;
import aic.R8NativeSsaCarrier.BoundaryCarrier;
import aic.R8TypedCore.Node;
import aic.R8TypedCore.TypeKind;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import static aic.R8NativeGuardLowering.*;

/** D10 actual same-actor dependent capability admission and known release using selected physical registry roles. */
final class R8NativeCapabilityLoan {
    private static final String H="DescriptorHeader",P="CapabilityPayload";
    private R8NativeCapabilityLoan(){}
    /** Binding of already selected physical registry words, with no default layout or provider semantic callback. */
    static final class Layout {
        private final ContentRef evidence;private final RegistryLayout registry;private final long parent,holderLifetime,dependants,reserved,inflight,closed;
        private Layout(ContentRef evidence,RegistryLayout registry,long parent,long holderLifetime,long dependants,long reserved,long inflight,long closed){this.evidence=evidence;this.registry=registry;this.parent=parent;this.holderLifetime=holderLifetime;this.dependants=dependants;this.reserved=reserved;this.inflight=inflight;this.closed=closed;}
        ContentRef evidence(){return evidence;}RegistryLayout registry(){return registry;}long parent(){return parent;}long holderLifetime(){return holderLifetime;}long dependants(){return dependants;}long reserved(){return reserved;}long inflight(){return inflight;}long closed(){return closed;}
    }
    static Layout bindLayout(R8EvidenceStore store,ContentRef evidence,RegistryLayout registry){
        if(registry==null||registry.type()!=TypeKind.CAPABILITY_HANDLE)throw invalid("Actual selected capability registry layout required");store.verifyPresent(evidence);Map<String,Object> doc=store.readJson(evidence);
        if(!"NativePrivateCapabilityLoanLayout/1".equals(doc.get("kind"))||!registry.evidence().sha256().equals(doc.get("registry_sha256")))throw invalid("Physical dependent capability layout binding differs");
        Map<String,Object> fields=Json.object(doc.get("fields"));if(!fields.keySet().equals(Set.of("parent_descriptor","holder_lifetime","dependent_count")))throw invalid("Exact dependent capability registry roles required");
        Set<Long> positions=new HashSet<>(registry.occupiedOffsets());long parent=offset(fields,"parent_descriptor",registry,positions),holder=offset(fields,"holder_lifetime",registry,positions),dependants=offset(fields,"dependent_count",registry,positions);
        long reserved=Long.parseUnsignedLong(Json.text(doc.get("reserved_code"))),inflight=Long.parseUnsignedLong(Json.text(doc.get("inflight_code"))),closed=Long.parseUnsignedLong(Json.text(doc.get("closed_code")));
        Set<Long> states=new HashSet<>(List.of(registry.liveCode(),registry.unknownCode()));if(registry.partialKnownCode()!=null)states.add(registry.partialKnownCode());if(!states.add(reserved)||!states.add(inflight)||!states.add(closed))throw invalid("Dependent capability state binding overlaps");
        return new Layout(evidence,registry,parent,holder,dependants,reserved,inflight,closed);
    }
    private static long offset(Map<String,Object> fields,String name,RegistryLayout registry,Set<Long> occupied){long value=Long.parseLong(Json.text(fields.get(name)));if(value<0||value%8!=0||value>registry.bytes()-8||!occupied.add(value))throw invalid("Dependent capability protected field overlap");return value;}
    record Rows(Layout layout,RegistryRow source,RegistryRow owner,RegistryRow dependent,Reg ticket,Reg ordinal,Reg piece,Reg type,
                Reg recipientScope,Reg recipientLifetime,Reg reservedDescriptor,Reg reservation,Reg evidence){}
    interface Authority {
        Rows rows(R8WordBuilder b,Environment env,Reg directory,Leaf leaf,BoundaryCarrier source,FrameAdmission frame,Reg successor,Label unavailable,Label denied,Label unknown);
    }
    record Material(IdentityRange identities,R8NativeSsaCarrier.Authority carriers,Authority authority,Layout layout,Reg monitorEvidence){}
    record ActorBoundary(R8NativeActorServices.Spawn spawn,R8NativeSelector.Admission occurrence,Reg serviceOccurrence,Reg frameTicket,Reg recipientScopeIdentity,Reg authorityEvidence){}
    interface ActorAuthority {
        Rows rows(R8WordBuilder b,Environment env,Reg directory,Leaf leaf,BoundaryCarrier source,ActorBoundary boundary,Reg successor,Label unavailable,Label denied,Label unknown);
    }
    record ActorMaterial(IdentityRange identities,R8NativeSsaCarrier.Authority carriers,ActorAuthority authority,Layout layout,Reg monitorEvidence,ActorBoundary boundary){}
    private record CoreMaterial(IdentityRange identities,R8NativeSsaCarrier.Authority carriers,Layout layout,Reg monitorEvidence){}
    private record Boundary(Reg sourceSite,Reg frameTicket,Reg recipientActor,Reg recipientGeneration,Reg recipientScope,Reg recipientLifetime,Reg authorityEvidence){}
    private interface RowSource {Rows rows(Leaf leaf,BoundaryCarrier source,Reg successor);}
    record Receipt(int ordinal,int piece,List<R8LegalIR.PathStep> path,R8TypedCore.ParamSpec parameter,Reg active,Reg source,Reg recipient,Reg owner,
                   Reg type,Reg actor,Reg actorGeneration,Reg sourceScope,Reg sourceLifetime,Reg recipientActor,Reg recipientGeneration,Reg recipientScope,Reg recipientLifetime,Reg handle,Reg generation,
                   Reg resourceScope,Reg resourceLifetime,Reg ownerActor,Reg ownerScope,Reg kind,Reg rights,Reg ticket,Reg authority,
                   Reg registration,Reg reservation,Reg observation){Receipt{path=List.copyOf(path);}}
    record Stage(Leaf leaf,Rows rows,Receipt receipt,Reg payloadRef,Reg sourceState,Reg ownerState,Reg parentCount,Reg ownerCount,Reg parentAfter,Reg ownerAfter){}
    static final class Group {
        private final List<Stage> stages;private final CoreMaterial material;private final Reg count;private R8NativeCellLowering.Block block;private boolean consumed;
        Group(List<Stage> stages,CoreMaterial material,Reg count,R8NativeCellLowering.Block block){this.stages=List.copyOf(stages);this.material=material;this.count=count;this.block=block;}
        List<Stage> stages(){return stages;}CoreMaterial material(){return material;}Reg count(){return count;}R8NativeCellLowering.Block block(){return block;}List<Receipt> receipts(){return stages.stream().map(Stage::receipt).toList();}
    }
    /** Only descriptor insertion geometry can change after an independently preflighted sibling publication under the same gates. */
    static void rebaseBlockLocked(R8WordBuilder b,Reg directory,Group group,Label unknown){
        if(group.consumed)throw invalid("Consumed capability loan group cannot rebase metadata");Table table=table(b,directory,H,unknown);Reg start=b.literal(0),source=b.literal(0),target=b.literal(0),bytes=b.literal(0),used=b.literal(0);Label empty=b.label("capability-rebase-no-active-loan");b.branchZero(group.count(),empty);
        var actual=R8NativeCellLowering.prepareBlock(b,table,group.material().identities().cursor(),group.count(),0,unknown,unknown);b.move(start,actual.start());b.move(source,actual.suffixSource());b.move(target,actual.suffixTarget());b.move(bytes,actual.suffixBytes());b.move(used,actual.finalUsed());b.mark(empty);group.block=new R8NativeCellLowering.Block(table,start,source,target,bytes,used);
    }
    static boolean supports(Leaf leaf){
        if(leaf.type().kind()!=TypeKind.CAPABILITY_HANDLE||leaf.parameter()==null||leaf.type().field("kind_id").equals("CLEANUP_ENTRY"))return false;
        var policy=leaf.parameter().borrowPolicy();String kind=R8TypedCore.text(policy,"kind");boolean admitted=leaf.mode().equals("BORROW")&&Set.of("READ","WRITE").contains(kind)||leaf.mode().equals("SHARE_SYNC")&&kind.equals("SYNC");
        return admitted&&Set.of("CALL_ONLY","SOURCE_LIFETIME").contains(R8TypedCore.text(policy,"lifetime"))&&R8TypedCore.text(policy,"escape").equals("FORBID")&&R8TypedCore.option(policy.field("destination_policy_ref"))==null;
    }
    private static Reg address(R8WordBuilder b,RegistryRow row,String field,Label unknown){return checkedAdd(b,row.row(),b.literal(row.layout().offset(field)),unknown);}
    private static Reg get(R8WordBuilder b,RegistryRow row,String field,Label unknown){return loadWord(b,address(b,row,field,unknown),0);}
    private static void put(R8WordBuilder b,RegistryRow row,String field,Reg value,Label unknown){b.storeWord(address(b,row,field,unknown),0,value);}
    private static Reg extra(R8WordBuilder b,RegistryRow row,long offset){return loadWord(b,row.row(),offset);}
    private static void compare(R8WordBuilder b,RegistryRow row,String field,Reg expected,Label unknown){equal(b,get(b,row,field,unknown),expected,unknown);}
    private static void sameRegistry(R8WordBuilder b,RegistryRow actual,RegistryRow expected,Layout layout,Reg monitor,Reg authority,Label unknown){
        if(actual.layout()!=layout.registry())throw invalid("Actual capability loan row has another selected layout");
        List<Reg> values=List.of(actual.base(),actual.extent(),actual.generation(),actual.charge(),actual.monitorEvidence(),actual.selectedAuthority());List<Reg> bound=List.of(expected.base(),expected.extent(),expected.generation(),expected.charge(),monitor,authority);
        for(int i=0;i<values.size();i++)equal(b,values.get(i),bound.get(i),unknown);nonzero(b,actual.evidence(),unknown);nonzero(b,actual.generation(),unknown);
    }
    private static void distinct(R8WordBuilder b,RegistryRow a,RegistryRow c,Label unknown){
        Reg aEnd=checkedAdd(b,a.row(),b.literal(a.layout().bytes()),unknown),cEnd=checkedAdd(b,c.row(),b.literal(c.layout().bytes()),unknown);constant(b,and(b,ult(b,a.row(),cEnd),ult(b,c.row(),aEnd)),0,unknown);
    }
    private static Reg usable(R8WordBuilder b,RegistryRow row,Layout layout,Label denied,Label unknown){Reg state=get(b,row,"state",unknown);constant(b,eq(b,state,b.literal(layout.registry().unknownCode())),0,unknown);Reg yes=eq(b,state,b.literal(layout.registry().liveCode()));if(layout.registry().partialKnownCode()!=null)yes=binary(b,"OR",yes,eq(b,state,b.literal(layout.registry().partialKnownCode())));nonzero(b,yes,denied);return state;}
    private static void resource(R8WordBuilder b,RegistryRow row,Receipt receipt,Label unknown){
        for(var word:List.of(Map.entry("handle",receipt.handle()),Map.entry("generation",receipt.generation()),Map.entry("owner_actor",receipt.ownerActor()),Map.entry("owner_scope",receipt.ownerScope()),Map.entry("resource_scope",receipt.resourceScope()),Map.entry("lifetime",receipt.resourceLifetime()),Map.entry("kind",receipt.kind())))compare(b,row,word.getKey(),word.getValue(),unknown);
    }
    private static List<Reg> receiptWords(Receipt r){return List.of(r.source(),r.recipient(),r.owner(),r.type(),r.actor(),r.actorGeneration(),r.sourceScope(),r.sourceLifetime(),r.recipientActor(),r.recipientGeneration(),r.recipientScope(),r.recipientLifetime(),r.handle(),r.generation(),r.resourceScope(),r.resourceLifetime(),r.ownerActor(),r.ownerScope(),r.kind(),r.rights(),r.ticket(),r.authority(),r.registration(),r.reservation(),r.observation());}
    static void verifyReceipt(R8WordBuilder b,Receipt expected,Receipt actual,Label unknown){
        if(expected.ordinal()!=actual.ordinal()||expected.piece()!=actual.piece()||!expected.path().equals(actual.path())||!expected.parameter().equals(actual.parameter()))throw invalid("Actual capability handoff receipt path and policy differ");
        equal(b,expected.active(),actual.active(),unknown);List<Reg> before=receiptWords(expected),after=receiptWords(actual);for(int i=0;i<before.size();i++)equal(b,before.get(i),after.get(i),unknown);
    }
    private static Receipt blank(R8WordBuilder b,Leaf leaf){return new Receipt(leaf.ordinal(),leaf.descriptorIndex(),leaf.path(),leaf.parameter(),leaf.active(),b.literal(0),b.literal(0),b.literal(0),b.literal(0),b.literal(0),b.literal(0),b.literal(0),b.literal(0),b.literal(0),b.literal(0),b.literal(0),b.literal(0),b.literal(0),b.literal(0),b.literal(0),b.literal(0),b.literal(0),b.literal(0),b.literal(0),b.literal(0),b.literal(0),b.literal(0),b.literal(0),b.literal(0),b.literal(0));}
    static Group stageLocked(R8WordBuilder b,Environment env,Node original,Reg directory,List<Leaf> leaves,FrameAdmission frame,Material material,Label grow,Label denied,Label unavailable,Label unknown){
        R8NativePrivateCarrierTransfer.frame(b,env,directory,frame,denied,unknown);Objects.requireNonNull(material);Objects.requireNonNull(material.authority());
        var boundary=new Boundary(frame.occurrence().slot().semanticSite(),frame.frameTicket(),env.actor(),frame.occurrence().slot().actorGeneration(),frame.recipientScope(),frame.recipientLifetime(),frame.authorityEvidence());
        var core=new CoreMaterial(material.identities(),material.carriers(),material.layout(),material.monitorEvidence());
        return stage(b,env,original,directory,leaves,boundary,core,(leaf,source,successor)->material.authority().rows(b,env,directory,leaf,source,frame,successor,unavailable,denied,unknown),grow,denied,unavailable,unknown);
    }
    private static void verifyActor(R8WordBuilder b,Environment env,Node original,Reg directory,ActorBoundary border,Label unknown){
        var spawn=border.spawn();var admission=spawn.admission();var occurrence=border.occurrence();if(occurrence.operation().node()!=original)throw invalid("Actual capability actor source operation differs");
        var current=R8NativeActorLowering.currentIdentity(b,env.context(),unknown);var slot=occurrence.slot();
        equal(b,current.actorId(),env.actor(),unknown);equal(b,current.actorScope(),env.scope(),unknown);equal(b,current.actorId(),admission.actor(),unknown);equal(b,current.actorGeneration(),admission.actorGeneration(),unknown);equal(b,current.actorScope(),admission.actorScope(),unknown);
        equal(b,current.actorId(),slot.actorId(),unknown);equal(b,current.actorGeneration(),slot.actorGeneration(),unknown);equal(b,current.workerId(),slot.workerId(),unknown);equal(b,current.workerGeneration(),slot.workerGeneration(),unknown);equal(b,current.occurrenceSequence(),slot.eventSequence(),unknown);equal(b,current.admissionOrdinal(),occurrence.ordinal(),unknown);equal(b,current.frameSlot(),field(b,slot.occurrenceRecord(),"StepOccurrenceRecord","slot_id"),unknown);equal(b,border.serviceOccurrence(),admission.occurrence(),unknown);
        Reg recipient=lookup(b,table(b,directory,"OwnerScopeRecord",unknown),spawn.actorScope(),unknown);equal(b,field(b,recipient,"OwnerScopeRecord","actor_id"),spawn.actorId(),unknown);expectedField(b,recipient,"OwnerScopeRecord","scope_kind",R8NativeSidecars.enumCode("ENUM_SCOPE_KIND","FUNCTION_FRAME"),unknown);equal(b,field(b,recipient,"OwnerScopeRecord","scope_identity"),border.recipientScopeIdentity(),unknown);equal(b,field(b,recipient,"OwnerScopeRecord","lifetime_id"),spawn.actorLifetime(),unknown);
        constant(b,eq(b,spawn.actorId(),admission.actor()),0,unknown);for(Reg proof:List.of(border.frameTicket(),border.serviceOccurrence(),border.recipientScopeIdentity(),border.authorityEvidence(),spawn.resourceReservation(),spawn.entryPlan(),spawn.argsEnvelope()))nonzero(b,proof,unknown);
    }
    static Group stageActorLocked(R8WordBuilder b,Environment env,Node original,Reg directory,List<Leaf> leaves,ActorMaterial material,Label grow,Label denied,Label unavailable,Label unknown){
        Objects.requireNonNull(material);Objects.requireNonNull(material.authority());ActorBoundary border=material.boundary();verifyActor(b,env,original,directory,border,unknown);var spawn=border.spawn();
        var boundary=new Boundary(border.occurrence().slot().semanticSite(),border.frameTicket(),spawn.actorId(),spawn.actorGeneration(),spawn.actorScope(),spawn.actorLifetime(),border.authorityEvidence());
        var core=new CoreMaterial(material.identities(),material.carriers(),material.layout(),material.monitorEvidence());
        return stage(b,env,original,directory,leaves,boundary,core,(leaf,source,successor)->material.authority().rows(b,env,directory,leaf,source,border,successor,unavailable,denied,unknown),grow,denied,unavailable,unknown);
    }
    /** Gated actor birth may release the common monitor. Reobserve all actual grants before activation. */
    static Group commitActorLocked(R8WordBuilder b,Environment env,Node original,Reg directory,List<Leaf> leaves,ActorMaterial material,Group reserved,R8NativeActorServices.StartProof start,Reg event,Reg clock,Label unknown){
        start.verifyCarrier(b,env,directory,material.boundary().spawn(),event,clock,unknown);
        Group actual=stageActorLocked(b,env,original,directory,leaves,material,unknown,unknown,unknown,unknown);equal(b,actual.count(),reserved.count(),unknown);
        if(actual.stages().size()!=reserved.stages().size())throw invalid("Exact actor loan leaf population differs");
        for(int i=0;i<actual.stages().size();i++){
            Stage before=reserved.stages().get(i),after=actual.stages().get(i);if(before.leaf()!=after.leaf())throw invalid("Exact retained actor loan leaf differs");
            Label inactive=b.label("actor-capability-reobserve-inactive");b.branchZero(before.leaf().active(),inactive);
            List<Reg> old=receiptWords(before.receipt()),now=receiptWords(after.receipt());for(int j=0;j<old.size();j++)equal(b,old.get(j),now.get(j),unknown);
            for(var pair:List.of(Map.entry(before.rows().source(),after.rows().source()),Map.entry(before.rows().owner(),after.rows().owner()),Map.entry(before.rows().dependent(),after.rows().dependent()))){equal(b,pair.getKey().generation(),pair.getValue().generation(),unknown);equal(b,pair.getKey().evidence(),pair.getValue().evidence(),unknown);}
            equal(b,before.sourceState(),after.sourceState(),unknown);equal(b,before.ownerState(),after.ownerState(),unknown);equal(b,before.parentCount(),after.parentCount(),unknown);equal(b,before.ownerCount(),after.ownerCount(),unknown);b.mark(inactive);
        }
        commitLocked(b,actual,event,unknown);return actual;
    }
    private static Group stage(R8WordBuilder b,Environment env,Node original,Reg directory,List<Leaf> leaves,Boundary boundary,CoreMaterial material,RowSource provider,Label grow,Label denied,Label unavailable,Label unknown){
        nonzero(b,material.monitorEvidence(),unavailable);Reg count=b.literal(0);List<Stage> stages=new ArrayList<>();
        if(material.carriers()==null||material.layout()==null||material.identities()==null)throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual capability dependent registry material unavailable");
        for(Leaf leaf:leaves){
            if(!supports(leaf))throw invalid("Exact legal private capability BORROW path required");Receipt receipt=blank(b,leaf);Label inactive=b.label("capability-loan-inactive");b.branchZero(leaf.active(),inactive);
            BoundaryCarrier checked=R8NativeSsaCarrier.validateBoundary(b,env,directory,original,leaf.value(),false,material.carriers(),unavailable,denied,unknown);var cap=checked.capability();equal(b,cap.grant().sourceSite(),boundary.sourceSite(),unknown);
            if(!R8TypedCore.text(leaf.parameter().borrowPolicy(),"kind").equals("READ"))R8NativeManagedLowering.guardCleanup(b,directory,checked.identity(),b.literal(0),denied,unknown);
            Reg successor=checkedAdd(b,material.identities().cursor(),count,unknown);require(b,ult(b,successor,material.identities().end()),grow);require(b,ult(b,checked.identity(),successor),unknown);
            Rows rows=Objects.requireNonNull(provider.rows(leaf,checked,successor));Layout layout=material.layout();if(rows.layout()!=layout)throw invalid("Actual selected dependent registry layout differs");
            for(RegistryRow row:List.of(rows.source(),rows.owner(),rows.dependent())){sameRegistry(b,row,rows.source(),layout,material.monitorEvidence(),boundary.authorityEvidence(),unknown);R8NativePrivateCarrierTransfer.registryExtent(b,directory,row.base(),row.extent(),row.row(),row.layout().bytes(),row.charge(),unknown);}
            equal(b,rows.source().evidence(),cap.registryEvidence(),unknown);equal(b,rows.ticket(),boundary.frameTicket(),unknown);constant(b,rows.ordinal(),leaf.ordinal(),unknown);constant(b,rows.piece(),leaf.descriptorIndex(),unknown);equal(b,rows.type(),env.index(b,leaf.type()),unknown);equal(b,rows.recipientScope(),boundary.recipientScope(),unknown);equal(b,rows.recipientLifetime(),boundary.recipientLifetime(),unknown);equal(b,rows.reservedDescriptor(),successor,unknown);nonzero(b,rows.reservation(),unavailable);nonzero(b,rows.evidence(),unavailable);
            equal(b,cap.owning(),eq(b,rows.source().row(),rows.owner().row()),unknown);distinct(b,rows.source(),rows.dependent(),unknown);distinct(b,rows.owner(),rows.dependent(),unknown);
            Label sameOwner=b.label("capability-loan-owning-parent");b.branchZero(not(b,cap.owning()),sameOwner);distinct(b,rows.source(),rows.owner(),unknown);b.mark(sameOwner);
            Reg sourceRow=lookup(b,table(b,directory,"OwnerScopeRecord",unknown),env.scope(),unknown),sourceLife=field(b,sourceRow,"OwnerScopeRecord","lifetime_id"),ownerId=get(b,rows.owner(),"descriptor",unknown),ownerScope=get(b,rows.owner(),"owner_scope",unknown);equal(b,field(b,sourceRow,"OwnerScopeRecord","actor_id"),env.actor(),unknown);nonzero(b,sourceLife,unknown);
            Reg ownerDescriptor=lookup(b,table(b,directory,H,unknown),ownerId,unknown);expectedField(b,ownerDescriptor,H,"value_kind",R8NativeSidecars.enumCode("TYPE_KIND_CODE","capability_handle"),unknown);expectedField(b,ownerDescriptor,H,"state",R8NativeSidecars.enumCode("ENUM_VALUE_STATE","LIVE"),unknown);equal(b,field(b,ownerDescriptor,H,"owner_actor_id"),cap.registeredOwner(),unknown);equal(b,field(b,ownerDescriptor,H,"scope_id"),ownerScope,unknown);Reg ownerPayload=fixedPayload(b,directory,ownerDescriptor,"CAPABILITY_PAYLOAD",unknown);
            for(var field:List.of(Map.entry("handle",cap.handle()),Map.entry("generation",cap.generation()),Map.entry("owner_actor",cap.registeredOwner()),Map.entry("scope",cap.resourceScope()),Map.entry("lifetime",cap.lifetime())))equal(b,field(b,ownerPayload,P,field.getKey()),field.getValue(),unknown);
            List<Reg> found=List.of(checked.identity(),successor,ownerId,env.index(b,leaf.type()),env.actor(),cap.grant().actorGeneration(),env.scope(),sourceLife,boundary.recipientActor(),boundary.recipientGeneration(),boundary.recipientScope(),boundary.recipientLifetime(),cap.handle(),cap.generation(),cap.resourceScope(),cap.lifetime(),cap.registeredOwner(),ownerScope,cap.kindIdentity(),cap.rightsIdentity(),boundary.frameTicket(),boundary.authorityEvidence(),rows.evidence(),rows.reservation());List<Reg> saved=receiptWords(receipt);for(int i=0;i<found.size();i++)b.move(saved.get(i),found.get(i));
            Reg sourceState=usable(b,rows.source(),layout,denied,unknown),ownerState=usable(b,rows.owner(),layout,denied,unknown);resource(b,rows.source(),receipt,unknown);resource(b,rows.owner(),receipt,unknown);
            compare(b,rows.source(),"descriptor",receipt.source(),unknown);compare(b,rows.source(),"holder_actor",receipt.actor(),unknown);compare(b,rows.source(),"holder_scope",receipt.sourceScope(),unknown);compare(b,rows.source(),"rights",receipt.rights(),unknown);compare(b,rows.source(),"owning",cap.owning(),unknown);equal(b,extra(b,rows.source(),layout.holderLifetime()),sourceLife,unknown);equal(b,eq(b,extra(b,rows.source(),layout.parent()),b.literal(0)),cap.owning(),unknown);
            compare(b,rows.owner(),"owning",b.literal(1),unknown);compare(b,rows.owner(),"holder_actor",receipt.ownerActor(),unknown);compare(b,rows.owner(),"holder_scope",receipt.ownerScope(),unknown);constant(b,extra(b,rows.owner(),layout.parent()),0,unknown);
            compare(b,rows.dependent(),"state",b.literal(layout.reserved()),unknown);for(String field:List.of("descriptor","owning","handle_count","active_uses"))compare(b,rows.dependent(),field,b.literal(0),unknown);constant(b,extra(b,rows.dependent(),layout.parent()),0,unknown);constant(b,extra(b,rows.dependent(),layout.dependants()),0,unknown);
            Reg parentCount=extra(b,rows.source(),layout.dependants()),ownerCount=get(b,rows.owner(),"handle_count",unknown);nonzero(b,ownerCount,unknown);Reg parentAfter=checkedAdd(b,parentCount,b.literal(1),unknown),ownerAfter=checkedAdd(b,ownerCount,b.literal(1),unknown);
            for(Stage prior:stages){Label skip=b.label("capability-prior-loan-inactive");b.branchZero(prior.leaf().active(),skip);distinct(b,rows.dependent(),prior.rows().dependent(),unknown);distinct(b,rows.dependent(),prior.rows().source(),unknown);distinct(b,rows.dependent(),prior.rows().owner(),unknown);distinct(b,rows.source(),prior.rows().dependent(),unknown);distinct(b,rows.owner(),prior.rows().dependent(),unknown);
                b.move(parentAfter,checkedAdd(b,parentAfter,eq(b,rows.source().row(),prior.rows().source().row()),unknown));b.move(ownerAfter,checkedAdd(b,ownerAfter,eq(b,rows.owner().row(),prior.rows().owner().row()),unknown));b.mark(skip);}
            Stage stage=new Stage(leaf,rows,receipt,field(b,checked.descriptor(),H,"payload_ref"),sourceState,ownerState,parentCount,ownerCount,parentAfter,ownerAfter);stages.add(stage);b.move(count,checkedAdd(b,count,b.literal(1),unknown));b.mark(inactive);
        }
        Table table=table(b,directory,H,unknown);Reg start=b.literal(0),source=b.literal(0),target=b.literal(0),bytes=b.literal(0),used=b.literal(0);Label empty=b.label("capability-no-active-loan");b.branchZero(count,empty);
        var block=R8NativeCellLowering.prepareBlock(b,table,material.identities().cursor(),count,0,grow,unknown);b.move(start,block.start());b.move(source,block.suffixSource());b.move(target,block.suffixTarget());b.move(bytes,block.suffixBytes());b.move(used,block.finalUsed());b.mark(empty);return new Group(stages,material,count,new R8NativeCellLowering.Block(table,start,source,target,bytes,used));
    }
    /** Product-owned publication after actual frame handoff start; monitor and directory gates remain held. */
    static Reg commitLocked(R8WordBuilder b,Group group,Reg actualStart,Label unknown){
        if(group.consumed)throw invalid("Capability dependent group already consumed");group.consumed=true;nonzero(b,actualStart,unknown);Layout layout=group.material().layout();Label done=b.label("capability-loan-group-done");b.branchZero(group.count(),done);
        for(Stage stage:group.stages()){Label skip=b.label("capability-loan-precommit-inactive");b.branchZero(stage.leaf().active(),skip);Rows rows=stage.rows();compare(b,rows.source(),"state",stage.sourceState(),unknown);compare(b,rows.owner(),"state",stage.ownerState(),unknown);compare(b,rows.dependent(),"state",b.literal(layout.reserved()),unknown);equal(b,extra(b,rows.source(),layout.dependants()),stage.parentCount(),unknown);compare(b,rows.owner(),"handle_count",stage.ownerCount(),unknown);b.mark(skip);}
        for(Stage stage:group.stages()){Label skip=b.label("capability-loan-register-inactive");b.branchZero(stage.leaf().active(),skip);Rows rows=stage.rows();Receipt r=stage.receipt();put(b,rows.source(),"state",b.literal(layout.inflight()),unknown);put(b,rows.dependent(),"state",b.literal(layout.registry().unknownCode()),unknown);
            for(var word:List.of(Map.entry("descriptor",r.recipient()),Map.entry("holder_actor",r.recipientActor()),Map.entry("holder_scope",r.recipientScope()),Map.entry("owner_actor",r.ownerActor()),Map.entry("owner_scope",r.ownerScope()),Map.entry("handle",r.handle()),Map.entry("generation",r.generation()),Map.entry("resource_scope",r.resourceScope()),Map.entry("lifetime",r.resourceLifetime()),Map.entry("kind",r.kind()),Map.entry("rights",r.rights())))put(b,rows.dependent(),word.getKey(),word.getValue(),unknown);
            b.storeWord(rows.dependent().row(),layout.parent(),r.source());b.storeWord(rows.dependent().row(),layout.holderLifetime(),r.recipientLifetime());b.storeWord(rows.source().row(),layout.dependants(),stage.parentAfter());put(b,rows.owner(),"handle_count",stage.ownerAfter(),unknown);b.move(r.observation(),actualStart);b.mark(skip);}
        R8NativeCellLowering.shiftBlock(b,group.block());Reg i=b.literal(0),charge=field(b,group.block().table().descriptor(),"TableDescriptor","charge_id");
        for(Stage stage:group.stages()){Label skip=b.label("capability-loan-descriptor-inactive");b.branchZero(stage.leaf().active(),skip);Receipt r=stage.receipt();Reg row=add(b,group.block().start(),binary(b,"MULLO",i,b.literal(group.block().table().stride())));
            setField(b,row,H,"descriptor_id",r.recipient());setField(b,row,H,"value_kind",b.literal(R8NativeSidecars.enumCode("TYPE_KIND_CODE","capability_handle")));setField(b,row,H,"type_registry_index",r.type());setField(b,row,H,"state",b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","LIVE")));setField(b,row,H,"owner_actor_id",r.recipientActor());setField(b,row,H,"scope_id",r.recipientScope());setField(b,row,H,"payload_ref",stage.payloadRef());setField(b,row,H,"charge_id",charge);b.move(i,add(b,i,b.literal(1)));b.mark(skip);}
        R8NativeCellLowering.sealBlock(b,group.block());for(Stage stage:group.stages()){Label skip=b.label("capability-loan-ready-inactive");b.branchZero(stage.leaf().active(),skip);put(b,stage.rows().dependent(),"state",b.literal(layout.registry().liveCode()),unknown);put(b,stage.rows().source(),"state",stage.sourceState(),unknown);b.mark(skip);}
        b.move(group.material().identities().cursor(),add(b,group.material().identities().cursor(),group.count()));b.mark(done);return actualStart;
    }
    /** Replace only exact active loan paths by their admitted dependent descriptor. */
    static List<R8NativeValueLowering.Slot> replace(R8WordBuilder b,R8TypedCore.Graph graph,List<R8NativeValueLowering.Slot> recipient,Group group,Label unknown){
        List<R8NativeValueLowering.Slot> result=new ArrayList<>(recipient);Map<Integer,List<Stage>> grouped=new java.util.LinkedHashMap<>();for(Stage stage:group.stages())grouped.computeIfAbsent(stage.leaf().ordinal(),key->new ArrayList<>()).add(stage);
        for(var item:grouped.entrySet()){var target=result.get(item.getKey());List<Reg> values=new ArrayList<>(R8NativeValueLowering.snapshotActive(b,graph,target,unknown));var output=new R8NativeValueLowering.Slot(target.id(),target.type(),target.pieces(),values);
            for(Stage stage:item.getValue()){Leaf leaf=stage.leaf();int index=leaf.descriptorIndex();var piece=target.pieces().get(index);if(piece.type()!=leaf.type()||!piece.path().equals(leaf.path())||piece.bitWidth()!=64)throw invalid("Exact capability loan recipient geometry differs");equal(b,leaf.active(),R8NativeSharedBoundary.activePath(b,graph,output,leaf.path(),leaf.type()),unknown);Label inactive=b.label("capability-loan-replace-inactive");b.branchZero(leaf.active(),inactive);b.move(values.get(index),stage.receipt().recipient());b.mark(inactive);}
            result.set(item.getKey(),output);
        }return List.copyOf(result);
    }
    record Entered(Receipt retained,Rows actual,Reg entryObservation){}
    record Frame(Reg runtime,Reg runLedger,Reg ledgerGeneration,Reg authority,Reg actor,Reg actorGeneration,Reg scope,Reg lifetime,Reg ticket,Reg receipt,Reg evidence,
                 Reg functionIndex,Reg arguments,Reg result,Reg worker,Reg workerGeneration,Reg scopeIdentity){}
    record Entry(Frame frame,List<Receipt> loans){Entry{loans=List.copyOf(loans);}}
    interface EntryAuthority {
        Entered entered(R8WordBuilder b,Environment env,Reg directory,Frame frame,Leaf leaf,Label unknown);
    }
    private static void verifyFrame(R8WordBuilder b,Environment env,Reg directory,Frame frame,Label unknown){
        var current=R8NativeActorLowering.closingIdentity(b,env.context(),false,unknown);
        List<Reg> found=List.of(frame.runtime(),frame.runLedger(),frame.ledgerGeneration(),frame.authority(),frame.actor(),frame.actorGeneration(),frame.scope());List<Reg> expected=List.of(current.runtimeInstance(),current.runLedger(),current.ledgerGeneration(),current.authority(),current.actor(),current.actorGeneration(),current.actorScope());for(int i=0;i<found.size();i++)equal(b,found.get(i),expected.get(i),unknown);
        equal(b,env.actor(),frame.actor(),unknown);equal(b,env.scope(),frame.scope(),unknown);equal(b,current.worker(),frame.worker(),unknown);equal(b,current.workerGeneration(),frame.workerGeneration(),unknown);Reg scope=lookup(b,table(b,directory,"OwnerScopeRecord",unknown),frame.scope(),unknown);equal(b,field(b,scope,"OwnerScopeRecord","actor_id"),frame.actor(),unknown);expectedField(b,scope,"OwnerScopeRecord","scope_kind",R8NativeSidecars.enumCode("ENUM_SCOPE_KIND","FUNCTION_FRAME"),unknown);equal(b,field(b,scope,"OwnerScopeRecord","lifetime_id"),frame.lifetime(),unknown);equal(b,field(b,scope,"OwnerScopeRecord","scope_identity"),frame.scopeIdentity(),unknown);for(Reg proof:List.of(frame.lifetime(),frame.ticket(),frame.receipt(),frame.evidence(),frame.scopeIdentity()))nonzero(b,proof,unknown);
    }
    private static void matching(Receipt loan,Leaf leaf){
        if(loan.ordinal()!=leaf.ordinal()||loan.piece()!=leaf.descriptorIndex()||!loan.path().equals(leaf.path())||!loan.parameter().id().equals(leaf.parameter().id())||!loan.parameter().type().id().equals(leaf.parameter().type().id())||!loan.parameter().passMode().equals(leaf.parameter().passMode())||!R8NumericDomain.wireValue(loan.parameter().borrowPolicy()).equals(R8NumericDomain.wireValue(leaf.parameter().borrowPolicy())))throw invalid("Exact retained capability loan path and ParamSpec required");
    }
    private static Reg currentDependent(R8WordBuilder b,Reg directory,Layout layout,Rows rows,Receipt r,Reg monitor,Label unknown){
        if(rows.layout()!=layout)throw invalid("Actual selected live dependent layout differs");for(RegistryRow row:List.of(rows.source(),rows.owner(),rows.dependent())){sameRegistry(b,row,rows.source(),layout,monitor,r.authority(),unknown);R8NativePrivateCarrierTransfer.registryExtent(b,directory,row.base(),row.extent(),row.row(),row.layout().bytes(),row.charge(),unknown);}
        equal(b,rows.ticket(),r.ticket(),unknown);constant(b,rows.ordinal(),r.ordinal(),unknown);constant(b,rows.piece(),r.piece(),unknown);equal(b,rows.type(),r.type(),unknown);equal(b,rows.recipientScope(),r.recipientScope(),unknown);equal(b,rows.recipientLifetime(),r.recipientLifetime(),unknown);equal(b,rows.reservedDescriptor(),r.recipient(),unknown);equal(b,rows.reservation(),r.reservation(),unknown);equal(b,rows.evidence(),r.registration(),unknown);nonzero(b,r.observation(),unknown);
        distinct(b,rows.source(),rows.dependent(),unknown);distinct(b,rows.owner(),rows.dependent(),unknown);for(RegistryRow row:List.of(rows.source(),rows.owner(),rows.dependent())){usable(b,row,layout,unknown,unknown);resource(b,row,r,unknown);}
        compare(b,rows.source(),"descriptor",r.source(),unknown);compare(b,rows.source(),"holder_actor",r.actor(),unknown);compare(b,rows.source(),"holder_scope",r.sourceScope(),unknown);compare(b,rows.source(),"rights",r.rights(),unknown);equal(b,extra(b,rows.source(),layout.holderLifetime()),r.sourceLifetime(),unknown);nonzero(b,extra(b,rows.source(),layout.dependants()),unknown);
        compare(b,rows.owner(),"descriptor",r.owner(),unknown);compare(b,rows.owner(),"owning",b.literal(1),unknown);compare(b,rows.owner(),"holder_actor",r.ownerActor(),unknown);compare(b,rows.owner(),"holder_scope",r.ownerScope(),unknown);constant(b,extra(b,rows.owner(),layout.parent()),0,unknown);require(b,ult(b,b.literal(1),get(b,rows.owner(),"handle_count",unknown)),unknown);
        compare(b,rows.dependent(),"descriptor",r.recipient(),unknown);compare(b,rows.dependent(),"holder_actor",r.recipientActor(),unknown);compare(b,rows.dependent(),"holder_scope",r.recipientScope(),unknown);compare(b,rows.dependent(),"rights",r.rights(),unknown);compare(b,rows.dependent(),"owning",b.literal(0),unknown);equal(b,extra(b,rows.dependent(),layout.parent()),r.source(),unknown);equal(b,extra(b,rows.dependent(),layout.holderLifetime()),r.recipientLifetime(),unknown);
        Reg sourceDescriptor=valueDescriptor(b,directory,r.source(),"capability_handle",r.type(),unknown);equal(b,field(b,sourceDescriptor,H,"owner_actor_id"),r.actor(),unknown);equal(b,field(b,sourceDescriptor,H,"scope_id"),r.sourceScope(),unknown);Reg ownerDescriptor=lookup(b,table(b,directory,H,unknown),r.owner(),unknown);expectedField(b,ownerDescriptor,H,"value_kind",R8NativeSidecars.enumCode("TYPE_KIND_CODE","capability_handle"),unknown);expectedField(b,ownerDescriptor,H,"state",R8NativeSidecars.enumCode("ENUM_VALUE_STATE","LIVE"),unknown);equal(b,field(b,ownerDescriptor,H,"owner_actor_id"),r.ownerActor(),unknown);equal(b,field(b,ownerDescriptor,H,"scope_id"),r.ownerScope(),unknown);
        Reg descriptor=valueDescriptor(b,directory,r.recipient(),"capability_handle",r.type(),unknown),payload=fixedPayload(b,directory,descriptor,"CAPABILITY_PAYLOAD",unknown);equal(b,field(b,descriptor,H,"owner_actor_id"),r.recipientActor(),unknown);equal(b,field(b,descriptor,H,"scope_id"),r.recipientScope(),unknown);
        for(var word:List.of(Map.entry("handle",r.handle()),Map.entry("generation",r.generation()),Map.entry("owner_actor",r.ownerActor()),Map.entry("scope",r.resourceScope()),Map.entry("lifetime",r.resourceLifetime())))equal(b,field(b,payload,P,word.getKey()),word.getValue(),unknown);return descriptor;
    }
    /** Actual entry before user body, including all retained inactive paths. */
    static Entry captureLocked(R8WordBuilder b,Environment env,Reg directory,R8NativeHelperPlans.FunctionEntry function,R8NativeValueFrame.EntryFrames frames,Frame frame,List<Leaf> entered,Layout layout,Reg monitor,EntryAuthority authority,Label unknown){
        Objects.requireNonNull(authority);verifyFrame(b,env,directory,frame,unknown);equal(b,frame.runtime(),frames.instance(),unknown);constant(b,frame.functionIndex(),function.functionIndex(),unknown);equal(b,frame.arguments(),frames.arguments().base(),unknown);equal(b,frame.result(),frames.result().base(),unknown);nonzero(b,monitor,unknown);List<Receipt> captured=new ArrayList<>();
        for(Leaf leaf:entered){if(!supports(leaf))throw invalid("Exact entered capability loan leaf required");Entered material=Objects.requireNonNull(authority.entered(b,env,directory,frame,leaf,unknown));Receipt original=material.retained();matching(original,leaf);equal(b,original.active(),leaf.active(),unknown);equal(b,original.recipient(),leaf.value().single(),unknown);Receipt copy=blank(b,leaf);
            Label inactive=b.label("capability-entry-loan-inactive"),done=b.label("capability-entry-loan-verified");b.branchZero(leaf.active(),inactive);equal(b,original.ticket(),frame.ticket(),unknown);equal(b,original.recipientActor(),frame.actor(),unknown);equal(b,original.recipientGeneration(),frame.actorGeneration(),unknown);equal(b,original.recipientScope(),frame.scope(),unknown);equal(b,original.recipientLifetime(),frame.lifetime(),unknown);equal(b,original.type(),env.index(b,leaf.type()),unknown);nonzero(b,material.entryObservation(),unknown);currentDependent(b,directory,layout,material.actual(),original,monitor,unknown);
            for(Receipt earlier:captured){Label skip=b.label("capability-entry-unique-dependent");b.branchZero(earlier.active(),skip);constant(b,eq(b,earlier.recipient(),original.recipient()),0,unknown);b.mark(skip);}
            List<Reg> from=receiptWords(original),target=receiptWords(copy);for(int i=0;i<from.size();i++)b.move(target.get(i),from.get(i));b.jump(done);
            b.mark(inactive);for(Reg word:receiptWords(original))constant(b,word,0,unknown);constant(b,material.entryObservation(),0,unknown);b.mark(done);captured.add(copy);
        }return new Entry(new Frame(freeze(b,frame.runtime()),freeze(b,frame.runLedger()),freeze(b,frame.ledgerGeneration()),freeze(b,frame.authority()),freeze(b,frame.actor()),freeze(b,frame.actorGeneration()),freeze(b,frame.scope()),freeze(b,frame.lifetime()),freeze(b,frame.ticket()),freeze(b,frame.receipt()),freeze(b,frame.evidence()),freeze(b,frame.functionIndex()),freeze(b,frame.arguments()),freeze(b,frame.result()),freeze(b,frame.worker()),freeze(b,frame.workerGeneration()),freeze(b,frame.scopeIdentity())),captured);
    }
    private static Reg freeze(R8WordBuilder b,Reg value){Reg result=b.fresh();b.move(result,value);return result;}
    record Terminal(Reg ticket,Reg frameReceipt,Reg scope,Reg lifetime,Reg evidence,Reg known,Reg observation,Reg functionIndex,Reg arguments,Reg result,Reg worker,Reg workerGeneration,Reg scopeIdentity){}
    record Release(int ordinal,int piece,List<R8LegalIR.PathStep> path,Reg recipient,Reg registration,Reg originalObservation,Reg terminalEvidence,Reg authorization,Reg observation,Rows rows){Release{path=List.copyOf(path);}}
    interface ReleaseAuthority {
        Release release(R8WordBuilder b,Environment env,Reg directory,Frame frame,Receipt retained,Terminal terminal,Label unknown);
    }
    private record CloseStage(Receipt loan,Release actual,Reg descriptor,Reg parentAfter,Reg ownerAfter){}
    /** Known terminal and complete exact retained dependent population; release only after actual quiescence proof. */
    static Reg closeLocked(R8WordBuilder b,Environment env,Reg directory,Entry entered,Terminal terminal,Layout layout,Reg monitor,ReleaseAuthority authority,Label unknown){
        verifyFrame(b,env,directory,entered.frame(),unknown);nonzero(b,monitor,unknown);Frame frame=entered.frame();equal(b,terminal.ticket(),frame.ticket(),unknown);equal(b,terminal.frameReceipt(),frame.receipt(),unknown);equal(b,terminal.scope(),frame.scope(),unknown);equal(b,terminal.lifetime(),frame.lifetime(),unknown);equal(b,terminal.functionIndex(),frame.functionIndex(),unknown);equal(b,terminal.arguments(),frame.arguments(),unknown);equal(b,terminal.result(),frame.result(),unknown);equal(b,terminal.worker(),frame.worker(),unknown);equal(b,terminal.workerGeneration(),frame.workerGeneration(),unknown);equal(b,terminal.scopeIdentity(),frame.scopeIdentity(),unknown);constant(b,terminal.known(),1,unknown);nonzero(b,terminal.evidence(),unknown);nonzero(b,terminal.observation(),unknown);List<CloseStage> staged=new ArrayList<>();
        for(Receipt r:entered.loans()){Release release=Objects.requireNonNull(authority.release(b,env,directory,frame,r,terminal,unknown));if(release.ordinal()!=r.ordinal()||release.piece()!=r.piece()||!release.path().equals(r.path()))throw invalid("Exact retained capability release path differs");equal(b,release.recipient(),r.recipient(),unknown);equal(b,release.registration(),r.registration(),unknown);equal(b,release.originalObservation(),r.observation(),unknown);equal(b,release.terminalEvidence(),terminal.evidence(),unknown);
            Label inactive=b.label("capability-close-inactive"),done=b.label("capability-close-staged");b.branchZero(r.active(),inactive);nonzero(b,release.authorization(),unknown);nonzero(b,release.observation(),unknown);Rows rows=Objects.requireNonNull(release.rows());Reg descriptor=currentDependent(b,directory,layout,rows,r,monitor,unknown);
            compare(b,rows.dependent(),"active_uses",b.literal(0),unknown);constant(b,extra(b,rows.dependent(),layout.dependants()),0,unknown);R8NativeManagedLowering.guardStoredOwner(b,directory,r.recipient(),b.literal(0),unknown,unknown);R8NativeManagedLowering.guardCleanup(b,directory,r.recipient(),b.literal(0),unknown,unknown);
            Reg parentAfter=checkedSubtract(b,extra(b,rows.source(),layout.dependants()),b.literal(1),unknown),ownerAfter=checkedSubtract(b,get(b,rows.owner(),"handle_count",unknown),b.literal(1),unknown);
            for(CloseStage prior:staged){Label skip=b.label("capability-close-prior-inactive");b.branchZero(prior.loan().active(),skip);distinct(b,rows.dependent(),prior.actual().rows().dependent(),unknown);distinct(b,rows.dependent(),prior.actual().rows().source(),unknown);distinct(b,rows.dependent(),prior.actual().rows().owner(),unknown);distinct(b,rows.source(),prior.actual().rows().dependent(),unknown);distinct(b,rows.owner(),prior.actual().rows().dependent(),unknown);
                b.move(parentAfter,checkedSubtract(b,parentAfter,eq(b,rows.source().row(),prior.actual().rows().source().row()),unknown));b.move(ownerAfter,checkedSubtract(b,ownerAfter,eq(b,rows.owner().row(),prior.actual().rows().owner().row()),unknown));b.mark(skip);}
            nonzero(b,ownerAfter,unknown);staged.add(new CloseStage(r,release,descriptor,parentAfter,ownerAfter));b.jump(done);b.mark(inactive);constant(b,release.authorization(),0,unknown);constant(b,release.observation(),0,unknown);b.mark(done);
        }
        for(CloseStage close:staged){Label skip=b.label("capability-close-publish-inactive");b.branchZero(close.loan().active(),skip);Rows rows=close.actual().rows();put(b,rows.dependent(),"state",b.literal(layout.inflight()),unknown);setField(b,close.descriptor(),H,"state",b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","CLOSED")));b.storeWord(rows.source().row(),layout.dependants(),close.parentAfter());put(b,rows.owner(),"handle_count",close.ownerAfter(),unknown);put(b,rows.dependent(),"state",b.literal(layout.closed()),unknown);b.mark(skip);}
        return terminal.observation();
    }
}
