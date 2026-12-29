package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeActorServices.Request;
import aic.R8NativeActorServices.Spawn;
import aic.R8NativeActorServices.StartProof;
import aic.R8NativeManagedLowering.Environment;
import aic.R8NativePrivateCarrierTransfer.Leaf;
import aic.R8NativeValueLowering.Slot;
import aic.R8TypedCore.Node;
import aic.R8TypedCore.TypeKind;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import static aic.R8NativeGuardLowering.*;

/** Actual gated actor argument transport of immutable values and explicitly authorized raw bits. */
final class R8NativeActorValueTransport {
    private static final int GRANT_WORDS=71;
    static int receiptWords(){return GRANT_WORDS+11;}
    record Binding(Reg resourceReservation,Reg startIntent,Reg entryPlan,Reg argsEnvelope,Reg occurrence,Reg semanticSite,Reg ordinal,Reg piece,Reg type,Reg mode,
                   Reg registry,Reg realm,Reg realmId,Reg realmGeneration,Reg admissionReservation,Reg actorAuthorization,
                   Reg sourceActor,Reg sourceGeneration,Reg sourceScope,Reg sourceSlot,Reg sourceSequence,Reg sourceAdmission,
                   Reg recipientActor,Reg recipientGeneration,Reg recipientScope,Reg recipientScopeIdentity,Reg recipientScopeKind,Reg recipientLifetime,Reg monitorEvidence){
        List<Reg> words(){return List.of(resourceReservation,startIntent,entryPlan,argsEnvelope,occurrence,semanticSite,ordinal,piece,type,mode,registry,realm,realmId,realmGeneration,admissionReservation,actorAuthorization,sourceActor,sourceGeneration,sourceScope,sourceSlot,sourceSequence,sourceAdmission,recipientActor,recipientGeneration,recipientScope,recipientScopeIdentity,recipientScopeKind,recipientLifetime,monitorEvidence);}
    }
    /** Exact source referent or code identity, or independently authorized raw bits and their optional original proof. */
    record Source(Reg bits,Reg length,Reg allocation,Reg generation,Reg lifetime,Reg payload,Reg originalActor,Reg originalScope,
                  Reg code,Reg module,Reg function,Reg signature,Reg abi,
                  Reg profile,Reg addressSpace,Reg unsafeScope,Reg unsafeAuthority,Reg permission,Reg proof,Reg proofGeneration,Reg proofAuthority,Reg pin,Reg pinScope,
                  Reg backingCharge,Reg backingRegion,Reg codeEvidence,Reg moduleLiveness){
        List<Reg> words(){return List.of(bits,length,allocation,generation,lifetime,payload,originalActor,originalScope,code,module,function,signature,abi,profile,addressSpace,unsafeScope,unsafeAuthority,permission,proof,proofGeneration,proofAuthority,pin,pinScope,backingCharge,backingRegion,codeEvidence,moduleLiveness);}
    }
    record RawRecipient(Reg profile,Reg addressSpace,Reg unsafeScope,Reg unsafeAuthority,Reg proof,Reg proofGeneration,Reg proofAuthority,Reg pin,Reg pinScope){
        List<Reg> words(){return List.of(profile,addressSpace,unsafeScope,unsafeAuthority,proof,proofGeneration,proofAuthority,pin,pinScope);}
    }
    record Grant(Binding binding,Source source,Reg reservation,Reg retention,Reg lifetimeEvidence,Reg loanEvidence,Reg authority,Reg prepared,RawRecipient raw){
        List<Reg> words(R8WordBuilder b){List<Reg> values=new ArrayList<>(binding.words());values.addAll(source.words());values.addAll(List.of(reservation,retention,lifetimeEvidence,loanEvidence,authority,prepared));if(raw==null)for(int i=0;i<9;i++)values.add(b.literal(0));else values.addAll(raw.words());if(values.size()!=GRANT_WORDS)throw invalid("Actor value grant word geometry differs");return List.copyOf(values);}
    }
    record Completion(Grant actual,Reg event,Reg clock,Reg recipientBits,Reg recipientLength,Reg observation){}
    interface Authority {
        /** Reserve the exact retained immutable backing/module dependency or raw-bits scope permission. No argument publication before actual birth. */
        Grant reserve(R8WordBuilder b,Environment env,Reg directory,Spawn spawn,Leaf leaf,Source source,Label denied,Label unavailable,Label unknown);
        /** Retain the actual child dependency/permission in the observed gated actor handoff. */
        Completion complete(R8WordBuilder b,Environment env,Reg directory,Spawn spawn,Leaf leaf,Source current,Grant reserved,Reg event,Reg clock,Label unknown);
    }
    record Material(Authority transport,R8NativeSsaCarrier.Authority carriers,R8NativeSelector.Admission occurrence,Reg serviceOccurrence,Reg monitorEvidence){
        Material{Objects.requireNonNull(transport);Objects.requireNonNull(occurrence);Objects.requireNonNull(serviceOccurrence);Objects.requireNonNull(monitorEvidence);}
    }
    record PendingLeaf(Leaf leaf,Grant reserved,List<Reg> saved){PendingLeaf{saved=List.copyOf(saved);}}
    record Pending(Spawn spawn,Material material,List<PendingLeaf> leaves){Pending{leaves=List.copyOf(leaves);}}
    record Receipt(int ordinal,int piece,List<R8LegalIR.PathStep> path,String mode,Reg active,Reg source,Reg recipient,Reg length,Reg sourceLifetime,
                   Reg retention,Reg lifetimeEvidence,Reg loanEvidence,Reg event,Reg clock,Reg observation,List<Reg> retained){
        Receipt{path=List.copyOf(path);retained=List.copyOf(retained);}
        List<Reg> words(){List<Reg> actual=new ArrayList<>(List.of(active,source,recipient,length,sourceLifetime,retention,lifetimeEvidence,loanEvidence,event,clock,observation));actual.addAll(retained);return List.copyOf(actual);}
        Binding originalBinding(){if(retained.size()!=GRANT_WORDS)throw invalid("Actual retained actor argument receipt geometry differs");return new Binding(retained.get(0),retained.get(1),retained.get(2),retained.get(3),retained.get(4),retained.get(5),retained.get(6),retained.get(7),retained.get(8),retained.get(9),retained.get(10),retained.get(11),retained.get(12),retained.get(13),retained.get(14),retained.get(15),retained.get(16),retained.get(17),retained.get(18),retained.get(19),retained.get(20),retained.get(21),retained.get(22),retained.get(23),retained.get(24),retained.get(25),retained.get(26),retained.get(27),retained.get(28));}
        Source originalSource(){if(retained.size()!=GRANT_WORDS)throw invalid("Actual retained actor argument receipt geometry differs");return new Source(retained.get(29),retained.get(30),retained.get(31),retained.get(32),retained.get(33),retained.get(34),retained.get(35),retained.get(36),retained.get(37),retained.get(38),retained.get(39),retained.get(40),retained.get(41),retained.get(42),retained.get(43),retained.get(44),retained.get(45),retained.get(46),retained.get(47),retained.get(48),retained.get(49),retained.get(50),retained.get(51),retained.get(52),retained.get(53),retained.get(54),retained.get(55));}
        List<Reg> originalReservation(){return retained.subList(56,62);}
        List<Reg> originalRawRecipient(){return retained.subList(62,71);}
    }
    record Publication(List<Slot> arguments,List<Receipt> receipts){Publication{arguments=List.copyOf(arguments);receipts=List.copyOf(receipts);}}
    private R8NativeActorValueTransport(){}
    private static boolean valueKind(TypeKind kind){return Set.of(TypeKind.BYTES,TypeKind.STRING,TypeKind.FUNCTION_REF,TypeKind.RAW_PTR).contains(kind);}
    static List<Leaf> plans(R8WordBuilder b,Request request,Label unknown){
        var env=request.environment();var sig=env.graph().signatures().get(request.entry().type().field("signature"));if(sig==null)throw invalid("Exact admitted actor argument signature required");
        List<Leaf> selected=new ArrayList<>();for(int i=0;i<request.arguments().size();i++){
            Slot slot=request.arguments().get(i);if(slot.pieces().stream().noneMatch(piece->valueKind(piece.type().kind())))continue;
            R8NativePrivateCarrierTransfer.Plan plan;
            if(i<sig.parameters().size())plan=R8NativePrivateCarrierTransfer.plan(b,env,i,sig.parameters().get(i),slot,unknown);
            else{
                var policy=R8TypedCore.record(sig.syntax().field("variadic_policy"));var callee=R8TypedCore.record(policy.field("callee_binding"));
                if(!Set.of("TYPED_VARIADIC","C_ABI_VARIADIC").contains(R8TypedCore.text(policy,"kind"))||!R8TypedCore.text(callee,"kind").equals("TYPED_PACK")||!slot.type().copyable()||!R8TypedCore.set(policy,"extra_types").contains(slot.type().id()))throw invalid("Actor immutable/raw variadic argument requires admitted copyable typed pack extra");
                plan=R8NativePrivateCarrierTransfer.plan(b,env,i,slot,"COPY",unknown);
            }
            for(Leaf leaf:plan.leaves())if(valueKind(leaf.type().kind()))selected.add(leaf);
        }return List.copyOf(selected);
    }
    private static boolean readLoan(Leaf leaf){
        if(!leaf.mode().equals("BORROW")||leaf.parameter()==null||leaf.type().kind()==TypeKind.RAW_PTR)return false;
        var policy=leaf.parameter().borrowPolicy();return "READ".equals(R8TypedCore.text(policy,"kind"))&&Set.of("CALL_ONLY","SOURCE_LIFETIME").contains(R8TypedCore.text(policy,"lifetime"))&&"FORBID".equals(R8TypedCore.text(policy,"escape"))&&R8TypedCore.option(policy.field("destination_policy_ref"))==null;
    }
    private static boolean acceptedMode(Leaf leaf){return readLoan(leaf)||leaf.mode().equals("COPY")&&leaf.type().copyable()||leaf.mode().equals("MOVE")&&leaf.type().movable();}
    private static R8NativeActorLowering.IdentityCurrent parent(R8WordBuilder b,Environment env,Node original,Spawn spawn,Material material,Label unknown){
        if(material.occurrence().operation().node()!=original)throw invalid("Actual actor value admission differs");var current=R8NativeActorLowering.currentIdentity(b,env.context(),unknown);var a=spawn.admission();var slot=material.occurrence().slot();
        List<Reg> found=List.of(current.actorId(),current.actorGeneration(),current.actorScope(),current.actorId(),current.actorGeneration(),current.workerId(),current.workerGeneration(),current.frameSlot(),current.occurrenceSequence(),current.admissionOrdinal(),a.occurrence());
        List<Reg> expected=List.of(a.actor(),a.actorGeneration(),a.actorScope(),slot.actorId(),slot.actorGeneration(),slot.workerId(),slot.workerGeneration(),field(b,slot.occurrenceRecord(),"StepOccurrenceRecord","slot_id"),slot.eventSequence(),material.occurrence().ordinal(),material.serviceOccurrence());
        for(int i=0;i<found.size();i++)equal(b,found.get(i),expected.get(i),unknown);equal(b,env.actor(),a.actor(),unknown);equal(b,env.scope(),a.actorScope(),unknown);
        nonzero(b,material.monitorEvidence(),unknown);nonzero(b,material.serviceOccurrence(),unknown);constant(b,eq(b,spawn.actorId(),a.actor()),0,unknown);return current;
    }
    private static Source source(R8WordBuilder b,Environment env,Node original,Reg directory,Material material,Leaf leaf,Label denied,Label unavailable,Label unknown){
        TypeKind kind=leaf.type().kind();boolean moving=leaf.mode().equals("MOVE");
        Reg zero=b.literal(0),bits=leaf.value().word(0,64),length=leaf.lengthIndex()<0?zero:leaf.value().word(8,64);
        if(kind==TypeKind.BYTES||kind==TypeKind.STRING){
            var view=R8NativeManagedLowering.immutable(b,leaf.value(),env,directory,unknown);if(kind==TypeKind.STRING)R8NativeManagedLowering.validateUtf8(b,view,unknown);
            Reg allocation=b.literal(0),generation=b.literal(0),life=b.literal(0),payload=b.literal(0),actor=b.literal(0),scope=b.literal(0),charge=b.literal(0),region=b.literal(0);Label empty=b.label("actor-value-empty-immutable"),done=b.label("actor-value-immutable-facts");b.branchZero(bits,empty);
            Reg header=valueDescriptor(b,directory,bits,kind.wire(),env.index(b,leaf.type()),unknown);b.move(allocation,field(b,view.allocation(),"AllocationHeader","allocation_id"));b.move(generation,field(b,view.allocation(),"AllocationHeader","generation"));b.move(life,field(b,view.allocation(),"AllocationHeader","lifetime_id"));b.move(payload,field(b,header,"DescriptorHeader","payload_ref"));b.move(actor,field(b,view.allocation(),"AllocationHeader","owner_actor_id"));b.move(scope,field(b,view.allocation(),"AllocationHeader","scope_id"));
            b.move(charge,field(b,view.allocation(),"AllocationHeader","charge_id"));b.move(region,field(b,view.allocation(),"AllocationHeader","region_contract_id"));nonzero(b,charge,unknown);nonzero(b,region,unknown);nonzero(b,allocation,unknown);nonzero(b,generation,unknown);nonzero(b,life,unknown);b.jump(done);b.mark(empty);
            Reg owner=lookup(b,table(b,directory,"OwnerScopeRecord",unknown),env.scope(),unknown);equal(b,field(b,owner,"OwnerScopeRecord","actor_id"),env.actor(),unknown);b.move(life,field(b,owner,"OwnerScopeRecord","lifetime_id"));nonzero(b,life,unknown);b.mark(done);
            return new Source(bits,length,allocation,generation,life,payload,actor,scope,zero,zero,zero,zero,zero,zero,zero,zero,zero,zero,zero,zero,zero,zero,zero,charge,region,zero,zero);
        }
        if(material.carriers()==null)throw invalid("Actual source carrier provider required");
        if(kind==TypeKind.FUNCTION_REF){
            var actual=R8NativeSsaCarrier.validateBoundary(b,env,directory,original,leaf.value(),moving,material.carriers(),unavailable,denied,unknown);var f=actual.function();equal(b,f.grant().sourceSite(),material.occurrence().slot().semanticSite(),unknown);
            return new Source(bits,zero,zero,zero,f.moduleGeneration(),field(b,actual.descriptor(),"DescriptorHeader","payload_ref"),field(b,actual.descriptor(),"DescriptorHeader","owner_actor_id"),field(b,actual.descriptor(),"DescriptorHeader","scope_id"),f.codeIdentity(),f.moduleIdentity(),f.functionIdentity(),f.signatureIdentity(),f.abiIdentity(),zero,zero,zero,zero,f.grant().permission(),zero,zero,zero,zero,zero,zero,zero,f.codeEvidence(),f.moduleLiveness());
        }
        var raw=R8NativeSsaCarrier.validateRawBoundary(b,env,directory,original,leaf.value(),moving,material.carriers(),material.occurrence().slot().semanticSite(),unavailable,denied,unknown);Reg owner=lookup(b,table(b,directory,"OwnerScopeRecord",unknown),env.scope(),unknown);equal(b,field(b,owner,"OwnerScopeRecord","actor_id"),env.actor(),unknown);Reg life=field(b,owner,"OwnerScopeRecord","lifetime_id");nonzero(b,life,unknown);
        return new Source(bits,zero,zero,zero,life,zero,env.actor(),env.scope(),zero,zero,zero,zero,zero,raw.targetProfile(),raw.addressSpaceIdentity(),raw.unsafeScope(),raw.boundaryAuthority(),raw.grant().permission(),raw.proofId(),raw.proofGeneration(),raw.proofAuthority(),raw.pinLease(),raw.pinHolderScope(),zero,zero,zero,zero);
    }
    private static void equalWords(R8WordBuilder b,List<Reg> actual,List<Reg> expected,Label unknown){if(actual.size()!=expected.size())throw invalid("Actual actor value grant word population differs");for(int i=0;i<actual.size();i++)equal(b,actual.get(i),expected.get(i),unknown);}
    private static void verify(R8WordBuilder b,Environment env,Reg directory,Spawn spawn,Material material,R8NativeActorLowering.IdentityCurrent current,Leaf leaf,Source source,Grant grant,Label denied,Label unavailable,Label unknown){
        var a=spawn.admission();var binding=grant.binding();Reg recipient=lookup(b,table(b,directory,"OwnerScopeRecord",unknown),spawn.actorScope(),unknown);
        List<Reg> expected=List.of(spawn.resourceReservation(),spawn.parentStartIntent(),spawn.entryPlan(),spawn.argsEnvelope(),a.occurrence(),material.occurrence().slot().semanticSite(),b.literal(leaf.ordinal()),b.literal(leaf.descriptorIndex()),env.index(b,leaf.type()),b.literal(R8NativeSidecars.enumCode("ENUM_PASS_MODE",leaf.mode())),a.registry(),a.realm(),a.realmId(),a.realmGeneration(),a.reservation(),a.authorization(),a.actor(),a.actorGeneration(),a.actorScope(),current.frameSlot(),current.occurrenceSequence(),current.admissionOrdinal(),spawn.actorId(),spawn.actorGeneration(),spawn.actorScope(),field(b,recipient,"OwnerScopeRecord","scope_identity"),field(b,recipient,"OwnerScopeRecord","scope_kind"),spawn.actorLifetime(),material.monitorEvidence());
        equalWords(b,binding.words(),expected,unknown);equal(b,field(b,recipient,"OwnerScopeRecord","actor_id"),spawn.actorId(),unknown);equal(b,field(b,recipient,"OwnerScopeRecord","lifetime_id"),spawn.actorLifetime(),unknown);
        Reg scopeKind=binding.recipientScopeKind();require(b,binary(b,"OR",eq(b,scopeKind,b.literal(R8NativeSidecars.enumCode("ENUM_SCOPE_KIND","THREAD"))),eq(b,scopeKind,b.literal(R8NativeSidecars.enumCode("ENUM_SCOPE_KIND","FUNCTION_FRAME")))),denied);
        lookup(b,table(b,directory,"IdentityRecord",unknown),binding.recipientScopeIdentity(),unknown);equalWords(b,grant.source().words(),source.words(),unknown);
        for(Reg required:List.of(grant.reservation(),grant.lifetimeEvidence(),grant.authority(),grant.prepared()))nonzero(b,required,unavailable);
        if(readLoan(leaf))nonzero(b,grant.loanEvidence(),unavailable);else constant(b,grant.loanEvidence(),0,unknown);
        if(leaf.type().kind()==TypeKind.RAW_PTR){
            if(grant.raw()==null){b.jump(unavailable);return;}var raw=grant.raw();constant(b,grant.retention(),0,unknown);equal(b,raw.profile(),source.profile(),denied);equal(b,raw.addressSpace(),source.addressSpace(),denied);nonzero(b,raw.unsafeAuthority(),unavailable);
            Reg identity=lookup(b,table(b,directory,"IdentityRecord",unknown),raw.unsafeScope(),unknown),kind=field(b,identity,"IdentityRecord","namespace_kind");require(b,binary(b,"OR",eq(b,kind,b.literal(R8NativeSidecars.enumCode("ENUM_ID_NAMESPACE","SCOPE"))),eq(b,kind,b.literal(R8NativeSidecars.enumCode("ENUM_ID_NAMESPACE","BOUNDARY_CONTRACT")))),denied);
            for(Reg absent:List.of(raw.proof(),raw.proofGeneration(),raw.proofAuthority(),raw.pin(),raw.pinScope()))constant(b,absent,0,denied);
        }else{
            if(grant.raw()!=null)throw invalid("Immutable actor argument cannot acquire unsafe permission");Label empty=b.label("actor-value-empty-retention"),ready=b.label("actor-value-retention-ready");b.branchZero(source.bits(),empty);nonzero(b,grant.retention(),unavailable);b.jump(ready);b.mark(empty);constant(b,grant.retention(),0,unknown);b.mark(ready);
        }
    }
    private static List<Reg> freeze(R8WordBuilder b,List<Reg> values){List<Reg> result=new ArrayList<>();for(Reg value:values){Reg saved=b.fresh();b.move(saved,value);result.add(saved);}return List.copyOf(result);}
    private static List<Reg> blank(R8WordBuilder b){List<Reg> result=new ArrayList<>();for(int i=0;i<GRANT_WORDS;i++)result.add(b.literal(0));return List.copyOf(result);}
    static Pending stageLocked(R8WordBuilder b,Environment env,Node original,Reg directory,Spawn spawn,List<Leaf> leaves,Material material,Label denied,Label unavailable,Label unknown){
        var current=parent(b,env,original,spawn,material,unknown);List<PendingLeaf> selected=new ArrayList<>();
        for(Leaf leaf:leaves){Label inactive=b.label("actor-value-reservation-inactive");b.branchZero(leaf.active(),inactive);
            if(!acceptedMode(leaf)||material.carriers()==null&&Set.of(TypeKind.FUNCTION_REF,TypeKind.RAW_PTR).contains(leaf.type().kind())){
                boolean unresolvedLoan=leaf.mode().equals("BORROW")&&leaf.parameter()!=null&&"READ".equals(R8TypedCore.text(leaf.parameter().borrowPolicy(),"kind"))&&leaf.type().kind()!=TypeKind.RAW_PTR;
                b.jump(acceptedMode(leaf)||unresolvedLoan?unavailable:denied);b.mark(inactive);selected.add(new PendingLeaf(leaf,null,blank(b)));continue;
            }
            Source source=source(b,env,original,directory,material,leaf,denied,unavailable,unknown);
            Grant grant=Objects.requireNonNull(material.transport().reserve(b,env,directory,spawn,leaf,source,denied,unavailable,unknown));verify(b,env,directory,spawn,material,current,leaf,source,grant,denied,unavailable,unknown);selected.add(new PendingLeaf(leaf,grant,freeze(b,grant.words(b))));b.mark(inactive);
        }return new Pending(spawn,material,selected);
    }
    static Publication commitLocked(R8WordBuilder b,Environment env,Node original,Reg directory,Spawn spawn,StartProof start,Pending pending,Reg event,Reg clock,List<Slot> recipient,Label unknown){
        if(spawn!=pending.spawn())throw invalid("Exact reserved actor value population differs");start.verifyCarrier(b,env,directory,spawn,event,clock,unknown);var material=pending.material();var current=parent(b,env,original,spawn,material,unknown);List<Receipt> receipts=new ArrayList<>();List<Slot> output=new ArrayList<>(recipient);
        for(PendingLeaf item:pending.leaves()){
            Leaf leaf=item.leaf();Reg sourceBits=b.literal(0),result=b.literal(0),length=b.literal(0),life=b.literal(0),retention=b.literal(0),lifetime=b.literal(0),loan=b.literal(0),actualEvent=b.literal(0),actualClock=b.literal(0),observation=b.literal(0);
            List<Reg> retained=new ArrayList<>();for(int i=0;i<item.saved().size();i++)retained.add(b.literal(0));
            Slot slot=output.get(leaf.ordinal());List<Reg> values=new ArrayList<>(R8NativeValueLowering.snapshotActive(b,env.graph(),slot,unknown));Slot placed=new Slot(slot.id(),slot.type(),slot.pieces(),values);var piece=slot.pieces().get(leaf.descriptorIndex());if(piece.type()!=leaf.type()||!piece.path().equals(leaf.path())||piece.bitWidth()!=64)throw invalid("Exact actor value recipient path differs");equal(b,leaf.active(),R8NativeSharedBoundary.activePath(b,env.graph(),placed,leaf.path(),leaf.type()),unknown);
            Label inactive=b.label("actor-value-publication-inactive");b.branchZero(leaf.active(),inactive);
            if(item.reserved()==null)b.jump(unknown);
            else{
            Source actual=source(b,env,original,directory,material,leaf,unknown,unknown,unknown);verify(b,env,directory,spawn,material,current,leaf,actual,item.reserved(),unknown,unknown,unknown);equalWords(b,item.reserved().words(b),item.saved(),unknown);
            Completion completed=Objects.requireNonNull(material.transport().complete(b,env,directory,spawn,leaf,actual,item.reserved(),event,clock,unknown));verify(b,env,directory,spawn,material,current,leaf,actual,completed.actual(),unknown,unknown,unknown);equalWords(b,completed.actual().words(b),item.saved(),unknown);
            equal(b,completed.event(),event,unknown);equal(b,completed.clock(),clock,unknown);equal(b,completed.recipientBits(),actual.bits(),unknown);equal(b,completed.recipientLength(),actual.length(),unknown);nonzero(b,completed.observation(),unknown);
            b.move(sourceBits,actual.bits());b.move(result,completed.recipientBits());b.move(length,completed.recipientLength());b.move(life,actual.lifetime());b.move(retention,completed.actual().retention());b.move(lifetime,completed.actual().lifetimeEvidence());b.move(loan,completed.actual().loanEvidence());b.move(actualEvent,event);b.move(actualClock,clock);b.move(observation,completed.observation());for(int i=0;i<retained.size();i++)b.move(retained.get(i),item.saved().get(i));
            b.move(values.get(leaf.descriptorIndex()),result);if(leaf.lengthIndex()>=0){var second=slot.pieces().get(leaf.lengthIndex());if(second.type()!=leaf.type()||!second.path().equals(leaf.path())||second.bitWidth()!=64||second.byteOffset()!=piece.byteOffset()+8)throw invalid("Exact actor immutable length carrier differs");b.move(values.get(leaf.lengthIndex()),length);}
            }
            b.mark(inactive);output.set(leaf.ordinal(),placed);receipts.add(new Receipt(leaf.ordinal(),leaf.descriptorIndex(),leaf.path(),leaf.mode(),leaf.active(),sourceBits,result,length,life,retention,lifetime,loan,actualEvent,actualClock,observation,retained));
        }return new Publication(output,receipts);
    }
}
