package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeActorLowering.IdentityCurrent;
import aic.R8NativeArenaAllocator.Runtime;
import aic.R8NativeGuardLowering.Reference;
import aic.R8NativeGuardLowering.Table;
import aic.R8NativeManagedLowering.Environment;
import aic.R8NativeManagedLowering.ValueShape;
import aic.R8SymbolCodec.RecordValue;
import aic.R8SymbolCodec.Value;
import aic.R8TypedCore.Decl;
import aic.R8TypedCore.Function;
import aic.R8TypedCore.Graph;
import aic.R8TypedCore.Node;
import aic.R8TypedCore.Type;
import aic.R8TypedCore.TypeKind;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import static aic.R8NativeGuardLowering.*;

/** Registered storage identities selected from the actual frame/module/worker/region authority, never from a user address. */
final class R8NativeAddressLowering {
    record Admission(Reg runtimeInstance,Reg runLedger,Reg ledgerGeneration,Reg authority,Reg actor,Reg actorGeneration,Reg scope,
                     Reg sourceSite,Reg occurrenceSequence,Reg admissionOrdinal,Reg authorizationEvidence){
        Admission{for(Reg r:List.of(runtimeInstance,runLedger,ledgerGeneration,authority,actor,actorGeneration,scope,sourceSite,occurrenceSequence,admissionOrdinal,authorizationEvidence))Objects.requireNonNull(r);}
    }
    record Local(Admission admission,Reg moduleIdentity,Reg functionIdentity,Reg blockIdentity,Reg declarationIdentity,
                 Reg frameDepth,Reg frameSlot,Reg frameScope,Reg descriptorId,Reg allocationId,Reg generation,Reg extent,
                 Reg lifetime,Reg allocationSite,Reg allocationObservation){}
    record Global(Admission admission,Reg moduleIdentity,Reg moduleGeneration,Reg globalIdentity,Reg moduleBindingEvidence,
                  Reg allocationId,Reg generation,Reg rootCellId,Reg rootPathId,Reg exactType,Reg physicalAddress,Reg extent,
                  Reg alignment,Reg ownerScope,Reg scopeIdentity,Reg lifetime,Reg rights,Reg regionIdentity,Reg ownerWorker,Reg workerGeneration,
                  Reg registrationEvidence,Reg initializationEvidence){}
    record External(Admission admission,Reg descriptorId,Reg allocationId,Reg generation,Reg regionContract,Reg ownerScope,Reg lifetime,
                    Reg lower,Reg upper,Reg rights,Reg registrationEvidence,Reg pinEvidence){}
    record Projection(Reg descriptorId,Reg sourceIdentity,Reg allocationId,Reg generation,Reg offset,Reg lower,Reg upper,Reg rights,
                      Reg lifetime,Reg registrationEvidence,Reg authorizationEvidence){}
    /** DI15 emits actual protected receipt lookup/validation; no external provider call is made with the directory gate held. */
    interface Authority {
        default void begin(R8WordBuilder b,Runtime runtime,Node node,Label unavailable,Label unknown){}
        default void refused(R8WordBuilder b,Runtime runtime,Node node,Label unknown){}
        default void unresolved(R8WordBuilder b,Runtime runtime,Node node,Label unknown){}
        Local local(R8WordBuilder b,Runtime runtime,Reg directory,IdentityCurrent current,Function function,Node stackAllocation,Label unavailable,Label denied,Label invalid);
        Global global(R8WordBuilder b,Runtime runtime,Reg directory,IdentityCurrent current,Graph graph,Decl declaration,Label unavailable,Label denied,Label invalid);
        External external(R8WordBuilder b,Runtime runtime,Reg directory,IdentityCurrent current,Reg descriptorId,Type reference,Label unavailable,Label denied,Label invalid);
        /** Exact immutable retention, stored descriptor lifetime and destination ownership authority; no early user effect. */
        void globalValue(R8WordBuilder b,Runtime runtime,Reg directory,IdentityCurrent current,Decl declaration,Reference storage,boolean read,ValueShape written,Label unavailable,Label denied,Label invalid);
        void projected(R8WordBuilder b,Runtime runtime,Node node,Projection actual,Label unknown);
    }
    record Binding(Runtime runtime,Environment managed,Reg actorGeneration,Reg sourceSite,Authority authority,R8NativeArenaDispatch.Growth growth,R8NativeOrdinaryDispatch.Binding ordinary){
        Binding{
            for(Object item:List.of(runtime,managed,actorGeneration,sourceSite,authority))Objects.requireNonNull(item);
            if(!runtime.context().equals(managed.context())||!runtime.actor().equals(managed.actor())||!runtime.scope().equals(managed.scope()))throw invalid("Exact registered address actor/context differs");
            if(ordinary!=null&&(!ordinary.runtime().equals(runtime)||!ordinary.managed().equals(managed)))throw invalid("Exact global typed access runtime differs");
        }
    }
    record Selected(Reference reference,Reg view,Reg identity,Reg registration,Reg authorization){}
    private R8NativeAddressLowering(){}
    private static String id(Value value){Value exact=R8SymbolCodec.content(value);return exact instanceof RecordValue row?R8TypedCore.text(row,"id"):R8TypedCore.text(exact);}
    private static boolean refType(Type type){return type!=null&&type.kind()==TypeKind.REFERENCE;}
    private static boolean nullable(Type type){return R8TypedCore.bool(type.definition(),"nullable");}
    private static boolean nonowner(Type type){return "NONOWNING".equals(type.field("ownership"));}
    private static boolean rw(Type type){return "RW".equals(type.field("rights"));}
    private static boolean writable(Decl global){return "mutable".equals(R8TypedCore.text(global.syntax(),"mutability"));}
    private static Decl global(Graph graph,Node node){return graph.globals().get(node.opId().equals("ref.addr.global")?id(node.attributes().field("global_id")):id(node.operands().get(0)));}
    private static Node local(Function function,Node node){return function==null?null:function.node(id(node.attributes().field("local_id")));}
    private static Type localReference(Graph graph,Node local){
        Type result=local.resultType();if(refType(result))return result;
        if(result==null||result.kind()!=TypeKind.VARIANT)return null;
        return result.components().stream().filter(c->c.id().equals("OK")&&c.typeId()!=null).map(c->graph.types().get(c.typeId())).filter(R8NativeAddressLowering::refType).findFirst().orElse(null);
    }
    static boolean supports(Graph graph,Function function,Node node,List<Type> operands){
        String op=node.opId();Type result=node.resultType();
        if(op.equals("global.read")||op.equals("global.write")){
            Decl global=global(graph,node);if(global==null)return false;boolean read=op.equals("global.read");
            return R8NativeOrdinaryDispatch.supportsGlobal(graph,global.type(),read)&&(read?operands.isEmpty()&&global.type().equals(result):operands.size()==1&&writable(global)&&global.type().equals(operands.get(0)));
        }
        if(!Set.of("ref.addr.local","ref.addr.global","ref.addr.extern").contains(op)||!refType(result))return false;
        if(op.equals("ref.addr.extern")){
            if(operands.size()!=1||!refType(operands.get(0)))return false;Type source=operands.get(0);
            return source.referentTypeId().equals(result.referentTypeId())&&source.field("access_mode").equals(result.field("access_mode"))&&(!rw(result)||rw(source))&&(!nullable(result)||nullable(source))&&
                    (nonowner(result)||(!Set.of("OWNER","SHARED_SYNC").contains(source.field("ownership"))&&source.field("ownership").equals(result.field("ownership"))));
        }
        if(!operands.isEmpty()||nullable(result)||!nonowner(result)||!"ORDINARY".equals(result.field("access_mode")))return false;
        if(op.equals("ref.addr.global")){Decl global=global(graph,node);return global!=null&&global.type().id().equals(result.referentTypeId())&&(!rw(result)||writable(global));}
        Node alloc=local(function,node);if(alloc==null||!alloc.opId().equals("alloc")||!"STACK".equals(R8TypedCore.text(alloc.attributes(),"kind")))return false;
        Type source=localReference(graph,alloc);if(source==null||!"OWNER".equals(source.field("ownership"))||!source.referentTypeId().equals(result.referentTypeId()))return false;
        return alloc.blockId().equals(node.blockId())?alloc.ordinal()<node.ordinal():function.dominance().dominates(alloc.blockId(),node.blockId());
    }
    static Reg emit(R8WordBuilder b,Graph graph,Function function,Node node,List<ValueShape> operands,ValueShape result,Binding binding,Label unknown){
        if(!supports(graph,function,node,operands.stream().map(ValueShape::type).toList())||binding.managed().graph()!=graph)throw invalid("Actual declared address route differs");
        if(node.opId().startsWith("global.")){
            var ordinary=Objects.requireNonNull(binding.ordinary(),"Actual global typed memory authority required");Decl decl=global(graph,node);boolean read=node.opId().equals("global.read");
            return R8NativeOrdinaryDispatch.emitGlobal(b,node,read?result:operands.get(0),decl.type(),read,ordinary,(builder,directory,unavailable,denied,invalid)->{
                equal(builder,binding.actorGeneration(),ordinary.actorGeneration(),invalid);equal(builder,binding.sourceSite(),ordinary.sourceSite(),invalid);
                Reference ref=selectGlobal(builder,directory,node,decl,binding,unavailable,denied,invalid).reference();
                if(R8NativeManagedLowering.supportsProtectedLeaf(decl.type())||R8NativeAggregateMemory.supports(graph,decl.type())){
                    // Scope-bound copies and moves use the registered storage custody preflight.
                    binding.authority().globalValue(builder,binding.runtime(),directory,current(builder,binding,invalid),decl,ref,read,read?null:operands.get(0),unavailable,denied,invalid);
                }
                return ref;
            },unknown);
        }
        if(result==null||!result.type().equals(node.resultType()))throw invalid("Exact declared address result required");
        var runtime=binding.runtime();var env=binding.managed();Label attempt=b.label("address-projection-attempt"),capacity=b.label("address-projection-capacity"),lockedCapacity=b.label("address-projection-locked-capacity"),
                unavailable=b.label("address-source-unavailable"),denied=b.label("address-source-denied"),rights=b.label("address-rights-denied"),invalid=b.label("address-protected-unknown"),done=b.label("address-projected");
        Reg status=b.fresh();Label evidenceUnavailable=b.label("address-evidence-unavailable");b.mark(attempt);binding.authority().begin(b,runtime,node,evidenceUnavailable,unknown);var ids=R8NativeArenaAllocator.reserveIdentityRange(b,runtime,b.literal(4),unknown);
        Reg directory=directory(b,env.context(),unknown),gate=directoryLock(b,directory);acquire(b,gate);
        Selected selected=switch(node.opId()){
            case "ref.addr.local"->selectLocal(b,directory,graph,function,local(function,node),binding,unavailable,denied,invalid);
            case "ref.addr.global"->selectGlobal(b,directory,node,global(graph,node),binding,unavailable,denied,invalid);
            case "ref.addr.extern"->selectExternal(b,directory,operands.get(0),binding,unavailable,denied,invalid);
            default->throw invalid("Unbound address opcode");
        };
        Reference source=selected.reference();Reg targetRights=b.literal(rw(result.type())?3:1);
        equal(b,and(b,source.rights(),targetRights),targetRights,rights);
        Table path=referencePath(b,directory,source,invalid);
        Reg newDescriptor=R8NativeArenaAllocator.projectAddressLocked(b,runtime,directory,source,path,env.index(b,result.type()),targetRights,source.lower(),source.upper(),source.offset(),selected.view(),ids,lockedCapacity,invalid);
        release(b,gate);binding.authority().projected(b,runtime,node,new Projection(newDescriptor,selected.identity(),source.allocationId(),source.generation(),source.offset(),source.lower(),source.upper(),targetRights,source.life(),selected.registration(),selected.authorization()),unknown);
        b.move(result.single(),newDescriptor);b.literal(status,0);b.jump(done);
        b.mark(denied);release(b,gate);binding.authority().refused(b,runtime,node,unknown);b.trap(node.opId().equals("ref.addr.local")?"REFERENCE_LIFETIME_FAILURE":"REFERENCE_PROVENANCE_FAILURE",null);
        b.mark(rights);release(b,gate);binding.authority().refused(b,runtime,node,unknown);b.trap("REFERENCE_RIGHTS_FAILURE",null);
        b.mark(invalid);release(b,gate);binding.authority().unresolved(b,runtime,node,unknown);b.jump(unknown);
        b.mark(unavailable);release(b,gate);binding.authority().refused(b,runtime,node,unknown);b.literal(status,3);b.jump(done);
        b.mark(evidenceUnavailable);b.literal(status,3);b.jump(done);
        b.mark(lockedCapacity);release(b,gate);binding.authority().refused(b,runtime,node,unknown);b.jump(capacity);b.mark(capacity);
        if(binding.growth()==null){b.literal(status,3);b.jump(done);}else{
            Reg reply=binding.growth().grow(b,runtime,node,unknown);b.branchZero(reply,attempt);
            Label limit=b.label("address-growth-limit"),blocked=b.label("address-growth-blocked");b.branchZero(not(b,eq(b,reply,b.literal(1))),limit);
            b.branchZero(binary(b,"OR",eq(b,reply,b.literal(2)),binary(b,"OR",eq(b,reply,b.literal(3)),eq(b,reply,b.literal(5)))),unknown);b.jump(blocked);
            b.mark(limit);b.trap("RESOURCE_LIMIT",null);b.mark(blocked);b.literal(status,3);b.jump(done);
        }
        b.mark(done);return status;
    }
    private static IdentityCurrent current(R8WordBuilder b,Binding binding,Label invalid){
        IdentityCurrent actual=R8NativeActorLowering.currentIdentity(b,binding.managed().context(),invalid);
        equal(b,actual.actorId(),binding.runtime().actor(),invalid);equal(b,actual.actorScope(),binding.runtime().scope(),invalid);
        equal(b,actual.actorGeneration(),binding.actorGeneration(),invalid);nonzero(b,binding.sourceSite(),invalid);return actual;
    }
    private static void admitted(R8WordBuilder b,Binding binding,IdentityCurrent current,Admission proof,Label invalid){
        admitted(b,binding.sourceSite(),current,proof,invalid);
    }
    static void admitted(R8WordBuilder b,Reg sourceSite,IdentityCurrent current,Admission proof,Label invalid){
        List<Reg> found=List.of(proof.runtimeInstance(),proof.runLedger(),proof.ledgerGeneration(),proof.authority(),proof.actor(),proof.actorGeneration(),proof.scope(),proof.sourceSite(),proof.occurrenceSequence(),proof.admissionOrdinal());
        List<Reg> expected=List.of(current.runtimeInstance(),current.runLedgerIdentity(),current.ledgerGeneration(),current.authority(),current.actorId(),current.actorGeneration(),current.actorScope(),sourceSite,current.occurrenceSequence(),current.admissionOrdinal());
        for(int i=0;i<found.size();i++)equal(b,found.get(i),expected.get(i),invalid);nonzero(b,proof.authorizationEvidence(),invalid);
    }
    private static Reg identity(R8WordBuilder b,Reg directory,Reg index,String namespace,String exactName,Label invalid){
        Reg row=lookup(b,table(b,directory,"IdentityRecord",invalid),index,invalid);String k="IdentityRecord";
        expectedField(b,row,k,"namespace_kind",R8NativeSidecars.enumCode("ENUM_ID_NAMESPACE",namespace),invalid);
        if(exactName!=null)requireName(b,directory,row,exactName,invalid,invalid);
        return row;
    }
    private static void requireName(R8WordBuilder b,Reg directory,Reg row,String exactName,Label mismatch,Label invalid){
        byte[] ascii=exactName.getBytes(StandardCharsets.US_ASCII);if(!exactName.equals(new String(ascii,StandardCharsets.US_ASCII))||ascii.length==0)throw invalid("Exact protected declaration name required");
        Reg count=field(b,row,"IdentityRecord","byte_count");Table name=slice(b,directory,field(b,row,"IdentityRecord","exact_ascii_bytes"),"BYTE",invalid);
        equal(b,name.used(),count,invalid);constant(b,count,ascii.length,mismatch);
        for(int i=0;i<ascii.length;i++)constant(b,loadByte(b,name.base(),i),ascii[i]&255,mismatch);
    }
    private static void indices(R8WordBuilder b,Reg row,Reg module,Reg function,Reg block,Label invalid){
        if(module!=null)equal(b,field(b,row,"IdentityRecord","module_index"),module,invalid);
        if(function!=null)equal(b,field(b,row,"IdentityRecord","function_index"),function,invalid);
        if(block!=null)equal(b,field(b,row,"IdentityRecord","block_index"),block,invalid);
    }
    private static Selected selectLocal(R8WordBuilder b,Reg directory,Graph graph,Function function,Node local,Binding binding,Label unavailable,Label denied,Label invalid){
        IdentityCurrent current=current(b,binding,invalid);Local source=binding.authority().local(b,binding.runtime(),directory,current,function,local,unavailable,denied,invalid);admitted(b,binding,current,source.admission(),invalid);
        identity(b,directory,source.moduleIdentity(),"MODULE",graph.moduleId(),invalid);
        Reg functionRow=identity(b,directory,source.functionIdentity(),"FUNCTION",function.id(),invalid);indices(b,functionRow,source.moduleIdentity(),null,null,invalid);
        Reg blockRow=identity(b,directory,source.blockIdentity(),"BLOCK",local.blockId(),invalid);indices(b,blockRow,source.moduleIdentity(),source.functionIdentity(),null,invalid);
        Reg localRow=identity(b,directory,source.declarationIdentity(),"INSTRUCTION",local.id(),invalid);indices(b,localRow,source.moduleIdentity(),source.functionIdentity(),source.blockIdentity(),invalid);
        equal(b,source.frameDepth(),current.frameDepth(),denied);equal(b,source.frameSlot(),current.frameSlot(),denied);equal(b,source.frameScope(),current.actorScope(),denied);
        nonzero(b,source.allocationSite(),invalid);nonzero(b,source.allocationObservation(),invalid);
        Reference ref=reference(b,directory,source.descriptorId(),binding.managed().index(b,localReference(graph,local)),denied,invalid);
        String a="AllocationHeader",h="DescriptorHeader";equal(b,source.allocationId(),ref.allocationId(),denied);equal(b,source.generation(),ref.generation(),denied);
        expectedField(b,ref.allocation(),a,"kind",R8NativeSidecars.enumCode("ENUM_ALLOCATION_KIND","STACK"),denied);
        equal(b,field(b,ref.allocation(),a,"scope_id"),source.frameScope(),denied);equal(b,field(b,ref.allocation(),a,"owner_actor_id"),current.actorId(),denied);
        equal(b,field(b,ref.descriptor(),h,"scope_id"),source.frameScope(),denied);equal(b,field(b,ref.descriptor(),h,"owner_actor_id"),current.actorId(),denied);
        scope(b,directory,source.frameScope(),"FUNCTION_FRAME",current.actorId(),source.lifetime(),invalid);equal(b,source.lifetime(),ref.life(),denied);
        constant(b,ref.offset(),0,denied);constant(b,ref.lower(),0,denied);constant(b,ref.leaseId(),0,denied);
        equal(b,ref.upper(),source.extent(),denied);equal(b,field(b,ref.allocation(),a,"size_bytes"),source.extent(),invalid);
        Table path=referencePath(b,directory,ref,invalid);constant(b,path.used(),0,invalid);
        return new Selected(ref,field(b,ref.payload(),"ReferencePayload","logical_view_id"),source.declarationIdentity(),source.allocationObservation(),source.admission().authorizationEvidence());
    }
    static Selected selectGlobal(R8WordBuilder b,Reg directory,Node node,Decl declaration,Binding binding,Label unavailable,Label denied,Label invalid){
        var env=binding.managed();IdentityCurrent current=current(b,binding,invalid);
        Global source=binding.authority().global(b,binding.runtime(),directory,current,env.graph(),declaration,unavailable,denied,invalid);admitted(b,binding,current,source.admission(),invalid);
        return validateGlobal(b,directory,declaration,env,current,source,denied,invalid);
    }
    /** A projected nonowner is admissible for MOVE only when its actual storage registration is still a writable global. */
    static void admitGlobalMove(R8WordBuilder b,Reg directory,R8NativeOrdinaryDispatch.Binding binding,R8NativeMemoryTransaction.AccessPlan access,Global source,Label denied,Label invalid){
        var env=binding.managed();var runtime=binding.runtime();IdentityCurrent current=R8NativeActorLowering.currentIdentity(b,env.context(),invalid);
        equal(b,current.actorId(),runtime.actor(),invalid);equal(b,current.actorScope(),runtime.scope(),invalid);equal(b,current.actorGeneration(),binding.actorGeneration(),invalid);
        admitted(b,binding.sourceSite(),current,source.admission(),invalid);
        Reg name=identity(b,directory,source.globalIdentity(),"GLOBAL",null,invalid);
        Label done=b.label("global-move-registration-verified");
        for(Decl declaration:env.graph().globals().values()){
            if(access.write()&&!writable(declaration))continue;
            Label next=b.label("global-move-next-declaration");requireName(b,directory,name,declaration.id(),next,invalid);
            Selected registered=validateGlobal(b,directory,declaration,env,current,source,denied,invalid);
            Reference root=registered.reference(),ref=access.reference();
            equal(b,root.allocation(),ref.allocation(),denied);equal(b,root.allocationId(),ref.allocationId(),denied);equal(b,root.generation(),ref.generation(),denied);equal(b,root.life(),ref.life(),denied);
            atMost(b,root.lower(),ref.lower(),denied);atMost(b,ref.upper(),root.upper(),denied);equal(b,and(b,root.rights(),ref.rights()),ref.rights(),denied);
            if(access.write()){
                constant(b,root.rights(),3,denied);constant(b,ref.rights(),3,denied);constant(b,ref.leaseId(),0,denied);
                if(!"TLS".equals(R8TypedCore.text(declaration.syntax(),"storage")))equal(b,field(b,ref.allocation(),"AllocationHeader","owner_actor_id"),current.actorId(),denied);
            }
            Table actualPath=referencePath(b,directory,ref,invalid);Label nested=b.label("global-move-subobject-path");b.branchZero(eq(b,actualPath.used(),b.literal(0)),nested);
            equal(b,field(b,access.cell(),"TypedCellRecord","cell_id"),source.rootCellId(),denied);b.mark(nested);
            b.jump(done);b.mark(next);
        }
        b.jump(denied);b.mark(done);
    }
    static Selected validateGlobal(R8WordBuilder b,Reg directory,Decl declaration,Environment env,IdentityCurrent current,Global source,Label denied,Label invalid){
        return validateGlobal(b,directory,declaration,env,current.workerId(),current.workerGeneration(),current.workerScope(),current.workerLifetime(),source,denied,invalid);
    }
    /** Retained store receipt during known frame closure, when the original store occurrence is no longer current. */
    static void verifyStoredGlobalAtClose(R8WordBuilder b,Reg directory,Environment env,R8NativeActorLowering.ClosingIdentity current,Global source,Label denied,Label invalid){
        Reg name=identity(b,directory,source.globalIdentity(),"GLOBAL",null,invalid);Label done=b.label("stored-escape-global-registration-proven");
        for(Decl declaration:env.graph().globals().values())if(writable(declaration)){
            Label next=b.label("stored-escape-other-global");requireName(b,directory,name,declaration.id(),next,invalid);
            validateGlobal(b,directory,declaration,env,current.worker(),current.workerGeneration(),current.workerScope(),current.workerLifetime(),source,denied,invalid);
            constant(b,source.rights(),3,denied);b.jump(done);b.mark(next);
        }
        b.jump(denied);b.mark(done);
    }
    private static Selected validateGlobal(R8WordBuilder b,Reg directory,Decl declaration,Environment env,Reg worker,Reg workerGeneration,Reg workerScope,Reg workerLifetime,Global source,Label denied,Label invalid){
        identity(b,directory,source.moduleIdentity(),"MODULE",env.graph().moduleId(),invalid);
        Reg generation=identity(b,directory,source.moduleGeneration(),"MODULE_GENERATION",null,invalid);indices(b,generation,source.moduleIdentity(),null,null,invalid);
        Reg globalRow=identity(b,directory,source.globalIdentity(),"GLOBAL",declaration.id(),invalid);indices(b,globalRow,source.moduleIdentity(),b.literal(0),b.literal(0),invalid);
        for(Reg evidence:List.of(source.moduleBindingEvidence(),source.registrationEvidence(),source.initializationEvidence()))nonzero(b,evidence,invalid);
        String a="AllocationHeader",c="TypedCellRecord";Reg allocation=lookup(b,table(b,directory,a,invalid),source.allocationId(),denied),state=field(b,allocation,a,"state");
        require(b,not(b,eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","UNKNOWN")))),invalid);constant(b,state,R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","LIVE"),denied);
        equal(b,field(b,allocation,a,"generation"),source.generation(),denied);equal(b,field(b,allocation,a,"scope_id"),source.ownerScope(),invalid);
        boolean tls="TLS".equals(R8TypedCore.text(declaration.syntax(),"storage"));expectedField(b,allocation,a,"kind",R8NativeSidecars.enumCode("ENUM_ALLOCATION_KIND",tls?"TLS":"STATIC"),invalid);
        Reg owner=scope(b,directory,source.ownerScope(),tls?"THREAD":"MODULE",field(b,allocation,a,"owner_actor_id"),source.lifetime(),invalid);
        equal(b,field(b,owner,"OwnerScopeRecord","scope_identity"),source.scopeIdentity(),invalid);
        if(tls){equal(b,source.ownerWorker(),worker,denied);equal(b,source.workerGeneration(),workerGeneration,denied);equal(b,source.ownerScope(),workerScope,denied);equal(b,source.lifetime(),workerLifetime,denied);
            var actual=R8NativeActorLowering.nativeActorIdentity(b,env.context(),field(b,allocation,a,"owner_actor_id"),workerGeneration,invalid);
            equal(b,actual.scope(),source.ownerScope(),denied);equal(b,actual.ownerWorker(),source.ownerWorker(),denied);equal(b,actual.ownerWorkerGeneration(),source.workerGeneration(),denied);}
        else{constant(b,source.ownerWorker(),0,invalid);constant(b,source.workerGeneration(),0,invalid);}
        equal(b,field(b,allocation,a,"lifetime_id"),source.lifetime(),invalid);equal(b,field(b,allocation,a,"region_contract_id"),source.regionIdentity(),invalid);
        var layout=env.layouts().get(declaration.type().id());Reg type=env.index(b,declaration.type());equal(b,source.exactType(),type,invalid);constant(b,source.extent(),layout.size().longValueExact(),invalid);
        equal(b,field(b,allocation,a,"size_bytes"),source.extent(),invalid);equal(b,field(b,allocation,a,"physical_base"),source.physicalAddress(),invalid);
        BigInteger declared=R8CoreTypes.unsigned(declaration.syntax().field("alignment"),64);Reg actualAlignment=field(b,allocation,a,"alignment_bytes");
        equal(b,actualAlignment,source.alignment(),invalid);nonzero(b,actualAlignment,invalid);constant(b,and(b,actualAlignment,sub(b,actualAlignment,b.literal(1))),0,invalid);atMost(b,b.literal(declared),actualAlignment,invalid);
        if(layout.size().signum()!=0){pointer(b,source.physicalAddress(),1,invalid);checkedAdd(b,source.physicalAddress(),source.extent(),invalid);constant(b,and(b,source.physicalAddress(),sub(b,actualAlignment,b.literal(1))),0,invalid);}
        Reg maxRights=b.literal(writable(declaration)?3:1),rights=source.rights();equal(b,field(b,allocation,a,"rights_mask"),maxRights,invalid);
        require(b,binary(b,"OR",eq(b,rights,b.literal(1)),eq(b,rights,b.literal(3))),denied);equal(b,and(b,rights,maxRights),rights,denied);
        Reg root=lookup(b,table(b,directory,c,invalid),source.rootCellId(),invalid);
        equal(b,field(b,root,c,"allocation_id"),source.allocationId(),invalid);equal(b,field(b,root,c,"generation"),source.generation(),invalid);equal(b,field(b,root,c,"type_index"),type,invalid);
        constant(b,field(b,root,c,"lower"),0,invalid);equal(b,field(b,root,c,"upper"),source.extent(),invalid);equal(b,field(b,root,c,"path_slice"),source.rootPathId(),invalid);
        Table path=slice(b,directory,source.rootPathId(),"PATH_STEP",invalid);constant(b,path.used(),0,invalid);
        Table cellIds=slice(b,directory,field(b,allocation,a,"cell_table_ref"),"ID_WORD",invalid);contains(b,cellIds,source.rootCellId(),invalid);
        require(b,not(b,eq(b,field(b,root,c,"value_state"),b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","UNKNOWN")))),invalid);
        Reg zero=b.literal(0);Reference ref=new Reference(zero,allocation,zero,source.allocationId(),source.generation(),zero,zero,source.extent(),rights,zero,source.lifetime(),source.rootPathId());
        return new Selected(ref,zero,source.globalIdentity(),source.registrationEvidence(),source.admission().authorizationEvidence());
    }
    private static Selected selectExternal(R8WordBuilder b,Reg directory,ValueShape value,Binding binding,Label unavailable,Label denied,Label invalid){
        IdentityCurrent current=current(b,binding,invalid);Reg descriptor=value.single();nonzero(b,descriptor,denied);
        Reference ref=reference(b,directory,descriptor,binding.managed().index(b,value.type()),denied,invalid);
        External source=binding.authority().external(b,binding.runtime(),directory,current,descriptor,value.type(),unavailable,denied,invalid);admitted(b,binding,current,source.admission(),invalid);
        String a="AllocationHeader",h="DescriptorHeader";expectedField(b,ref.allocation(),a,"kind",R8NativeSidecars.enumCode("ENUM_ALLOCATION_KIND","EXTERN_REGION"),denied);
        equal(b,source.descriptorId(),descriptor,invalid);equal(b,source.allocationId(),ref.allocationId(),denied);equal(b,source.generation(),ref.generation(),denied);
        nonzero(b,source.regionContract(),invalid);nonzero(b,source.registrationEvidence(),invalid);nonzero(b,source.pinEvidence(),invalid);
        equal(b,field(b,ref.allocation(),a,"region_contract_id"),source.regionContract(),invalid);equal(b,field(b,ref.allocation(),a,"scope_id"),source.ownerScope(),invalid);equal(b,source.lifetime(),ref.life(),invalid);
        // A region may be registered to the actual current frame/actor scope or to its own external-region scope.
        scope(b,directory,source.ownerScope(),null,field(b,ref.allocation(),a,"owner_actor_id"),source.lifetime(),invalid);
        equal(b,field(b,ref.descriptor(),h,"owner_actor_id"),current.actorId(),denied);equal(b,field(b,ref.descriptor(),h,"scope_id"),current.actorScope(),denied);
        atMost(b,source.lower(),ref.lower(),denied);atMost(b,ref.upper(),source.upper(),denied);equal(b,and(b,ref.rights(),source.rights()),ref.rights(),denied);
        Label base=b.label("external-no-lease");b.branchZero(ref.leaseId(),base);Reg lease=lookup(b,table(b,directory,"LeaseRecord",invalid),ref.leaseId(),invalid);
        expectedField(b,lease,"LeaseRecord","state",R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE"),denied);
        equal(b,field(b,lease,"LeaseRecord","allocation_id"),ref.allocationId(),invalid);equal(b,field(b,lease,"LeaseRecord","generation"),ref.generation(),invalid);equal(b,field(b,lease,"LeaseRecord","holder_scope"),current.actorScope(),denied);
        atMost(b,field(b,lease,"LeaseRecord","lower"),ref.lower(),denied);atMost(b,ref.upper(),field(b,lease,"LeaseRecord","upper"),denied);b.mark(base);
        return new Selected(ref,field(b,ref.payload(),"ReferencePayload","logical_view_id"),source.regionContract(),source.registrationEvidence(),source.admission().authorizationEvidence());
    }
    private static Reg scope(R8WordBuilder b,Reg directory,Reg scope,String kind,Reg actor,Reg lifetime,Label invalid){
        Reg row=lookup(b,table(b,directory,"OwnerScopeRecord",invalid),scope,invalid);if(kind!=null)expectedField(b,row,"OwnerScopeRecord","scope_kind",R8NativeSidecars.enumCode("ENUM_SCOPE_KIND",kind),invalid);
        equal(b,field(b,row,"OwnerScopeRecord","actor_id"),actor,invalid);equal(b,field(b,row,"OwnerScopeRecord","lifetime_id"),lifetime,invalid);nonzero(b,lifetime,invalid);return row;
    }
    static void contains(R8WordBuilder b,Table ids,Reg wanted,Label invalid){
        Reg i=b.fresh(),found=b.fresh(),previous=b.fresh();for(Reg r:List.of(i,found,previous))b.literal(r,0);
        Label scan=b.label("address-root-cell-list"),next=b.label("address-root-cell-next"),done=b.label("address-root-cell-ready");b.mark(scan);b.branchZero(ult(b,i,ids.used()),done);
        Reg id=loadWord(b,row(b,ids,i,invalid),0);require(b,ult(b,previous,id),invalid);b.move(previous,id);b.branchZero(eq(b,id,wanted),next);b.literal(found,1);b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);nonzero(b,found,invalid);
    }
}
