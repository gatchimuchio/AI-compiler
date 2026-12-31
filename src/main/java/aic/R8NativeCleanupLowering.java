package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeActorLowering.IdentityCurrent;
import aic.R8NativeGuardLowering.Table;
import aic.R8NativeManagedLowering.Environment;
import aic.R8NativeManagedLowering.ValueShape;
import aic.R8NativeValueLowering.Slot;
import aic.R8TypedCore.*;
import aic.R8SymbolCodec.RecordValue;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.*;
import static aic.R8NativeGuardLowering.*;

/** DP09 cleanup entry producer, once-only guarded consumption and reusable scope-exit sequencing. */
final class R8NativeCleanupLowering {
    private static final String ENTRY="CleanupReservationRecord",RESOURCE="CleanupResourceRecord",CAPABILITY="CapabilityPayload",HEADER="DescriptorHeader";
    private static final String HANDLE=R8ResultTypes.helperId("CleanupEntryHandle",List.of());
    private static final Set<String> OPS=Set.of("cleanup.register","cleanup.disarm","cleanup.execute");
    private R8NativeCleanupLowering(){}
    static boolean supports(Node node){return node!=null&&OPS.contains(node.opId());}
    private static long enumCode(String type,String name){return R8NativeSidecars.enumCode(type,name);}
    private static long state(String name){return enumCode("ENUM_CLEANUP_STATE",name);}
    private static long owner(String name){return enumCode("ENUM_OWNER_STATE",name);}
    private static long control(String name){return enumCode("ENUM_CONTROL_STATE",name);}
    private static Reg get(R8WordBuilder b,Reg row,String name){return field(b,row,ENTRY,name);}
    private static void set(R8WordBuilder b,Reg row,String name,Reg value){setField(b,row,ENTRY,name,value);}
    private static Reg zero(R8WordBuilder b){return b.literal(0);}
    private static Reg or(R8WordBuilder b,Reg a,Reg c){return binary(b,"OR",a,c);}
    private static void same(Object expected,Object actual,String role){if(!Objects.equals(expected,actual))throw invalid(role+" differs");}
    private static long mask(R8CallRuntime.Cause cause){return switch(cause){case NORMAL_RETURN->1;case RETURN_ERROR->2;case TYPED_UNWIND->4;case TRAP_EXIT->8;default->throw invalid("No logical cleanup from unknown/blocked native exit");};}
    /** BLOCKED is an actual closed frame cause but is never an adopted callback condition. */
    private static long exitMask(R8CallRuntime.Cause cause){return cause==R8CallRuntime.Cause.BLOCKED?0:mask(cause);}
    private static String attrId(Node node,String key){var raw=R8TypedCore.record(node.attributes());var value=raw.field(key);return R8SymbolCodec.content(value) instanceof RecordValue row?R8TypedCore.text(row,"id"):R8TypedCore.text(raw,key);}
    private static Signature signature(Graph graph,Node node){
        Signature sig=graph.signatures().get(attrId(node,"signature"));if(sig==null||sig.parameters().size()!=1||!"DP09-PRIVATE-CALL".equals(sig.abi()))throw invalid("Exact admitted cleanup signature absent");return sig;
    }
    private static long pass(Signature sig){
        String mode=sig.parameters().get(0).passMode();return enumCode("ENUM_PASS_MODE",switch(mode){case "COPY"->"COPY";case "MOVE"->"MOVE";case "BORROW","SHARE_SYNC"->"BORROW";default->throw invalid("Unknown cleanup argument pass mode");});
    }
    private record Policy(String id,String handlerId){}
    private static Policy policy(Function function,String block){
        RecordValue attrs=R8TypedCore.record(function.syntax().field("attributes"));Map<String,RecordValue> scopes=R8TypedCore.index(attrs,"handler_scopes","E_TYPE");String selected=null;int depth=-1;
        for(var item:scopes.entrySet())if(R8TypedCore.set(item.getValue(),"protected_block_ids").contains(block)){
            int count=0;Set<String> seen=new HashSet<>();for(String id=item.getKey();id!=null;){if(!seen.add(id))throw invalid("Cleanup handler scope cycle");RecordValue scope=scopes.get(id);if(scope==null)throw invalid("Cleanup handler parent absent");count++;var p=R8TypedCore.option(scope.field("parent_scope_id"));id=p==null?null:R8TypedCore.text(p);}
            if(count==depth&&!Objects.equals(selected,item.getKey()))throw invalid("Ambiguous cleanup policy scope");
            if(count>depth){depth=count;selected=item.getKey();}
        }
        if(selected!=null)return new Policy(R8TypedCore.text(scopes.get(selected),"cleanup_policy_id"),selected);
        List<RecordValue> policies=R8TypedCore.records(attrs,"cleanup_policies").stream().filter(p->"FUNCTION_FRAME".equals(R8TypedCore.text(p,"scope_kind"))).toList();
        if(policies.size()!=1)throw invalid("Actual function-frame cleanup policy absent or ambiguous");return new Policy(R8TypedCore.text(policies.get(0),"id"),null);
    }
    static final class BoundProvider {
        final Graph graph;final Function function;final Node node;final ContentRef ref;final Signature signature;final Policy policy;final long conditions,pass;final boolean exit;
        private BoundProvider(Graph graph,Function function,Node node,ContentRef ref,Signature signature,Policy policy,long conditions,long pass,boolean exit){
            this.graph=graph;this.function=function;this.node=node;this.ref=ref;this.signature=signature;this.policy=policy;this.conditions=conditions;this.pass=pass;this.exit=exit;
        }
    }
    static BoundProvider bind(R8EvidenceStore store,R8SemanticValidation.Accepted accepted,Function function,Node node,ContentRef provider){
        if(!supports(node))throw invalid("Explicit cleanup provider requires an actual registered cleanup operation");
        return bindProvider(store,accepted,function,node,provider,false);
    }
    static BoundProvider bindExit(R8EvidenceStore store,R8SemanticValidation.Accepted accepted,Function function,Node node,ContentRef provider){
        return bindProvider(store,accepted,function,node,provider,true);
    }
    private static BoundProvider bindProvider(R8EvidenceStore store,R8SemanticValidation.Accepted accepted,Function function,Node node,ContentRef provider,boolean exit){
        Graph graph=accepted.graph();if(graph.functions().get(function.id())!=function||function.nodes().get(node.id())!=node)throw invalid("Cleanup provider source not exact accepted typed graph");
        store.verifyPresent(provider);store.verifyPresent(accepted.typedRef());store.verifyPresent(accepted.reportRef());Map<String,Object> proof=store.readJson(provider);
        same("NativeCleanupProvider/1",proof.get("kind"),"Cleanup provider kind");same(graph.target().id,proof.get("target"),"Cleanup target");
        same(accepted.typedRef().wire(),proof.get("typed_ir_ref"),"Actual accepted typed IR");same(accepted.reportRef().wire(),proof.get("validation_ref"),"Actual accepted validation");
        same(function.id(),proof.get("function_id"),"Cleanup source function");same(node.id(),proof.get("node_id"),"Cleanup source node");
        same(node.opId(),proof.get("opcode"),"Cleanup source opcode");same(Archive.sha256(R8Product.current().exactRowAsset("DP09_FinalCallFrameUnwindContract.jsonl","id","DP09-CLEANUP-OWNERSHIP")),proof.get("cleanup_contract_sha256"),"Exact cleanup contract");
        for(String field:List.of("guard_ref","frame_registry_ref","ownership_registry_ref","cleanup_capture_registry_ref","registration_sequence_ref","resource_reservation_ref","typed_call_plan_ref","actual_observation_ref","cleanup_result_plan_ref","provider_artifact_ref"))
            store.verifyPresent(ContentRef.read(proof.get(field)));
        Signature sig=null;Policy selected=null;long conditions=0,mode=0;
        if(!exit&&(node.opId().equals("cleanup.register")||node.opId().equals("cleanup.execute"))){
            sig=signature(graph,node);same(R8ForeignBinding.signatureRef(sig,store::checkpointGuarded),proof.get("signature_ref"),"Exact cleanup signature");mode=pass(sig);
        }
        if(!exit&&node.opId().equals("cleanup.register")){
            selected=policy(function,node.blockId());same(selected.id(),proof.get("policy_id"),"Enclosing cleanup policy");
            for(var item:R8TypedCore.seq(R8TypedCore.record(node.attributes().field("condition")).field("on_exit")))conditions|=mask(R8CallRuntime.Cause.valueOf(R8TypedCore.text(item)));
            if(conditions==0)throw invalid("Empty cleanup conditions");
            same(Long.toString(conditions),proof.get("condition_mask"),"Adopted cleanup conditions");
        }
        if(exit){store.verifyPresent(ContentRef.read(proof.get("scope_exit_plan_ref")));store.verifyPresent(ContentRef.read(proof.get("independence_after_failure_ref")));}
        return new BoundProvider(graph,function,node,provider,sig,selected,conditions,mode,exit);
    }
    record Request(Environment environment,Function function,Node node,List<Slot> operands,Slot result){
        Request{for(Object value:List.of(environment,function,node))Objects.requireNonNull(value);operands=List.copyOf(operands);}
    }
    record ExitRequest(Environment environment,Function function,Node node,R8CallRuntime.Cause cause,List<String> exitedPolicies){
        ExitRequest{for(Object value:List.of(environment,function,node,cause))Objects.requireNonNull(value);exitedPolicies=List.copyOf(exitedPolicies);}
    }
    record Frame(Reg actor,Reg actorGeneration,Reg frameSlot,Reg frameDepth,Reg frameScope,Reg frameLifetime,Reg occurrence,Reg reservation,Reg authority,Reg actualFrameProof){}
    record Resource(Map<String,Reg> fields,Reg actualOwnerProof){Resource{fields=Map.copyOf(fields);Objects.requireNonNull(actualOwnerProof);}}
    record Registration(Reg entry,Reg generation,Reg sequence,Reg reservation,Reg signatureProfile,Reg handlerScope,Reg charge,
                        Reg capturePlan,Reg calleeIdentity,Reg calleeGeneration,Reg observation,Reg controlDescriptor,Reg controlReservation,Resource resource){}
    record Key(Reg entry,Reg generation,Reg reservation,Reg frameScope){}
    record Token(Reg descriptor,Reg entry,Reg generation){}
    record Capture(Key key,Reg resource,Reg signatureProfile,Reg mode,Reg conditions,Reg handlerScope,Reg controlDescriptor,Reg immutableCapture,Reg callee,Reg calleeGeneration,Reg proof){}
    record PreparedDisarm(Reg preparation,Reg observation){}
    record CallbackCandidate(R8NativeHelperPlans.FunctionCall call,R8NativePrivateCalls.CallTarget target,Reg capturePlan,Reg callee,Reg moduleGeneration,
                             R8NativeFunctionTransport.IndirectIdentity owner){
        CallbackCandidate{Objects.requireNonNull(call);Objects.requireNonNull(target);Objects.requireNonNull(capturePlan);Objects.requireNonNull(callee);Objects.requireNonNull(moduleGeneration);Objects.requireNonNull(owner);}
    }
    record CallbackPopulation(List<CallbackCandidate> candidates,Reg evidence){
        CallbackPopulation{candidates=List.copyOf(candidates);Objects.requireNonNull(evidence);}
    }
    record PreparedCall(Reg preparation,Reg capturePlan,Reg memoryReservation,Reg argumentPlan,Reg cleanupPlan,Reg startObservation,
                        R8NativeFrameAdmission.Frames frames,R8NativeFrameAdmission.FrameTicket ticket,Reg planAddress,List<Slot> arguments){
        PreparedCall{Objects.requireNonNull(frames);Objects.requireNonNull(ticket);Objects.requireNonNull(planAddress);arguments=List.copyOf(arguments);}
    }
    record CommittedArguments(List<Slot> arguments,Reg observation){
        CommittedArguments{arguments=List.copyOf(arguments);Objects.requireNonNull(observation);}
    }
    /** tag 0/2/3/4/5 exact cleanup outcome; disposition 0 retained,1 retired,2 unknown. */
    record ActualCall(Key key,Reg preparation,Reg startObservation,Reg tag,Reg observation,Reg closure,Reg resourceDisposition,Reg resourceProof,Reg packet,Reg starts){}
    record Settlement(Reg preparation,Reg observation){}
    record Scope(String policyId,String handlerId,Reg handlerScope){}
    record ExitPlan(Frame frame,List<Scope> scopes,Reg registrationCeiling,Reg proof){ExitPlan{scopes=List.copyOf(scopes);}}
    record ExitResult(Reg status,Reg observation,Reg secondaryFailure){}
    interface Runtime {
        BoundProvider provider();
        Frame admit(R8WordBuilder b,Request request,IdentityCurrent current,Label rejected,Label unknown);
        Registration reserveRegistration(R8WordBuilder b,Request request,Frame frame,Label denied,Label unknown);
        /** Actual SSA/cell/handle owner, full captured path, borrow and exact registered callee; no external action under gate. */
        void checkRegistrationLocked(R8WordBuilder b,Request request,Frame frame,Registration actual,Reg directory,Label denied,Label unknown);
        /** Already prepared capture, control descriptor publication and exclusive reservation in the same protected transaction. */
        void commitRegistrationLocked(R8WordBuilder b,Request request,Frame frame,Registration actual,Reg directory);
        Capture captureLocked(R8WordBuilder b,Environment environment,Frame frame,Key key,Reg entryRow,Reg resourceRow,Label denied,Label unknown);
        void checkCapturedOwnerLocked(R8WordBuilder b,Environment env,Frame frame,Capture actual,Reg directory,Reg resourceRow,Label denied,Label unknown);
        PreparedDisarm prepareDisarmLocked(R8WordBuilder b,Environment env,Frame frame,Capture actual,String reason,Label denied,Label unknown);
        void commitDisarmLocked(R8WordBuilder b,Frame frame,Capture actual,PreparedDisarm prepared);
        /** Real finite call/stack/owner/borrow/callback resources reserved outside directory gate. */
        /** Actual finite registered callback population, with immutable capture-plan and code/generation resolution. */
        CallbackPopulation callbackPopulation(R8WordBuilder b,Environment env,Frame frame,Capture actual,Label denied,Label unknown);
        PreparedCall reserveCall(R8WordBuilder b,Environment env,Frame frame,Capture actual,CallbackCandidate selected,Label denied,Label unknown);
        void checkStartLocked(R8WordBuilder b,Environment env,Frame frame,Capture actual,PreparedCall prepared,Reg directory,Label denied,Label unknown);
        /** Activate exact registered transfer once, MOVE consumes original ownership, COPY/BORROW preserve it. */
        CommittedArguments commitStartLocked(R8WordBuilder b,Environment env,Frame frame,Capture actual,PreparedCall prepared,Label unknown);
        /** Exact already dispatched private callback terminal packet and disposition; this observer does not dispatch the callback. */
        ActualCall observeInvocation(R8WordBuilder b,Environment env,Frame frame,Capture actual,PreparedCall prepared,Reg physicalStatus,
                                     R8NativeHelperPlans.PacketChoice choice,R8NativeValueFrame.PacketHeader packet,Slot returned,Label unknown);
        /** Positively unstarted private callback's unused custody reservation only. Product releases its independently admitted frame backing. */
        Reg cancelPreparedCall(R8WordBuilder b,Environment env,Frame frame,Capture actual,PreparedCall prepared,Label unknown);
        Settlement prepareSettlementLocked(R8WordBuilder b,Environment env,Frame frame,Capture actual,PreparedCall prepared,ActualCall observed,Label unknown);
        void commitSettlementLocked(R8WordBuilder b,Environment env,Frame frame,Capture actual,ActualCall observed,Settlement settlement);
        /** Read actual typed CleanupOutcomeTyped from exact independently observed packet/TypeId, never fabricate a success payload. */
        Slot explicitOutcome(R8WordBuilder b,Request request,Frame frame,Capture actual,ActualCall observed,Settlement settlement,Label unknown);
        ExitPlan admitExit(R8WordBuilder b,ExitRequest request,IdentityCurrent current,Label denied,Label unknown);
        /** Actual safe independent remaining work authorization after known earlier secondary failure. */
        Reg independentAfterFailureLocked(R8WordBuilder b,ExitRequest request,Frame frame,Reg priorFailure,Capture next,Label denied,Label unknown);
        Reg recordAutomatic(R8WordBuilder b,ExitRequest request,Frame frame,Capture actual,Reg tag,Reg observation,Reg packet);
        Reg observeExitClosure(R8WordBuilder b,ExitRequest request,ExitPlan plan,Reg secondaryFailure,Label unknown);
        /** Actual unresolved owner, entry and guard state held, never a retry. */
        Reg unknown(R8WordBuilder b,Environment env,Frame frame,Reg entry,Reg generation,Reg observation);
        Reg notStarted(R8WordBuilder b,Environment env,Frame frame,Reg entry,Reg generation,Reg semanticRejected);
    }

    private static void checkFrame(R8WordBuilder b,Environment env,IdentityCurrent current,Frame frame,Reg directory,Label unknown){
        equal(b,frame.actor(),current.actorId(),unknown);equal(b,frame.actorGeneration(),current.actorGeneration(),unknown);equal(b,frame.actor(),env.actor(),unknown);
        equal(b,frame.frameSlot(),current.frameSlot(),unknown);equal(b,frame.frameDepth(),current.frameDepth(),unknown);equal(b,frame.occurrence(),current.occurrenceSequence(),unknown);
        for(Reg value:List.of(frame.frameScope(),frame.frameLifetime(),frame.reservation(),frame.authority(),frame.actualFrameProof()))nonzero(b,value,unknown);
        Reg owner=lookup(b,table(b,directory,"OwnerScopeRecord",unknown),frame.frameScope(),unknown);
        equal(b,field(b,owner,"OwnerScopeRecord","actor_id"),frame.actor(),unknown);equal(b,field(b,owner,"OwnerScopeRecord","lifetime_id"),frame.frameLifetime(),unknown);
        expectedField(b,owner,"OwnerScopeRecord","scope_kind",enumCode("ENUM_SCOPE_KIND","FUNCTION_FRAME"),unknown);
    }
    private static void identityText(R8WordBuilder b,Reg directory,Reg id,String namespace,String expected,Label unknown){
        Reg row=lookup(b,table(b,directory,"IdentityRecord",unknown),id,unknown);
        expectedField(b,row,"IdentityRecord","namespace_kind",enumCode("ENUM_ID_NAMESPACE",namespace),unknown);
        byte[] bytes=expected.getBytes(StandardCharsets.UTF_8);constant(b,field(b,row,"IdentityRecord","byte_count"),bytes.length,unknown);
        Table content=slice(b,directory,field(b,row,"IdentityRecord","exact_ascii_bytes"),"BYTE",unknown);constant(b,content.used(),bytes.length,unknown);
        for(int i=0;i<bytes.length;i++)constant(b,loadByte(b,content.base(),i),Byte.toUnsignedInt(bytes[i]),unknown);
    }
    private static void signatureProfile(R8WordBuilder b,Reg directory,Reg id,Signature signature,Label unknown){
        Reg row=lookup(b,table(b,directory,"ProfileRecord",unknown),id,unknown);
        identityText(b,directory,field(b,row,"ProfileRecord","id_index"),"CALL_SIGNATURE",signature.id(),unknown);
        byte[] hash=HexFormat.of().parseHex(R8ForeignBinding.signatureHash(signature,()->{}));ByteBuffer bits=ByteBuffer.wrap(hash).order(ByteOrder.LITTLE_ENDIAN);
        for(int i=0;i<4;i++)constant(b,field(b,row,"ProfileRecord","hash"+i),bits.getLong(),unknown);
    }
    private static Token token(R8WordBuilder b,Environment env,Reg directory,ValueShape actual,Frame frame,Label rejected,Label unknown){
        if(!actual.type().id().equals(HANDLE))throw invalid("Exact internal CleanupEntryHandle required");
        Reg id=actual.single(),d=valueDescriptor(b,directory,id,"capability_handle",env.index(b,actual.type()),rejected),p=fixedPayload(b,directory,d,"CAPABILITY_PAYLOAD",unknown);
        equal(b,field(b,d,HEADER,"owner_actor_id"),frame.actor(),rejected);equal(b,field(b,d,HEADER,"scope_id"),frame.frameScope(),rejected);
        equal(b,field(b,p,CAPABILITY,"owner_actor"),frame.actor(),rejected);equal(b,field(b,p,CAPABILITY,"scope"),frame.frameScope(),rejected);equal(b,field(b,p,CAPABILITY,"lifetime"),frame.frameLifetime(),rejected);
        Reg entry=field(b,p,CAPABILITY,"handle"),generation=field(b,p,CAPABILITY,"generation");nonzero(b,entry,unknown);nonzero(b,generation,unknown);return new Token(id,entry,generation);
    }
    private static Reg entry(R8WordBuilder b,Reg directory,Reg id,Reg generation,Reg frame,Label rejected,Label unknown){
        Table entries=table(b,directory,ENTRY,unknown);Reg i=b.fresh("cleanup-entry-index"),found=b.fresh("cleanup-entry-row");b.literal(i,0);b.literal(found,0);
        Label loop=b.label("cleanup-entry-scan"),next=b.label("cleanup-entry-next"),done=b.label("cleanup-entry-found");b.mark(loop);b.branchZero(ult(b,i,entries.used()),done);
        Reg row=row(b,entries,i,unknown);b.branchZero(eq(b,get(b,row,"entry_id"),id),next);b.branchZero(eq(b,get(b,row,"entry_generation"),generation),next);
        constant(b,found,0,unknown);equal(b,get(b,row,"frame_scope"),frame,rejected);b.move(found,row);
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(loop);b.mark(done);nonzero(b,found,rejected);return found;
    }
    private static Key key(R8WordBuilder b,Reg row){return new Key(get(b,row,"entry_id"),get(b,row,"entry_generation"),get(b,row,"reservation_id"),get(b,row,"frame_scope"));}
    private static void sameKey(R8WordBuilder b,Key expected,Key actual,Label unknown){
        equal(b,expected.entry(),actual.entry(),unknown);equal(b,expected.generation(),actual.generation(),unknown);equal(b,expected.reservation(),actual.reservation(),unknown);equal(b,expected.frameScope(),actual.frameScope(),unknown);
    }
    private static void armed(R8WordBuilder b,Reg row,Label rejected,Label unknown){
        Reg actual=get(b,row,"state");require(b,not(b,eq(b,actual,b.literal(state("UNKNOWN")))),unknown);constant(b,actual,state("REGISTERED"),rejected);
        constant(b,get(b,row,"control_token"),control("LIVE"),unknown);constant(b,get(b,row,"owner_state"),owner("LIVE"),unknown);
        for(String name:List.of("entry_id","entry_generation","reservation_id","resource_identity","registration_sequence","cleanup_signature","observation_id","charge_id"))nonzero(b,get(b,row,name),unknown);
    }
    private static Reg resource(R8WordBuilder b,Reg directory,Reg row,Label unknown){return lookup(b,table(b,directory,RESOURCE,unknown),get(b,row,"resource_identity"),unknown);}
    private static void capture(R8WordBuilder b,Frame frame,Reg row,Reg resource,Capture actual,Label unknown){
        sameKey(b,key(b,row),actual.key(),unknown);equal(b,key(b,row).frameScope(),frame.frameScope(),unknown);
        equal(b,actual.resource(),field(b,resource,RESOURCE,"resource_id"),unknown);equal(b,actual.signatureProfile(),get(b,row,"cleanup_signature"),unknown);
        equal(b,actual.mode(),get(b,row,"pass_mode"),unknown);equal(b,actual.conditions(),get(b,row,"conditions"),unknown);equal(b,actual.handlerScope(),get(b,row,"handler_scope"),unknown);
        for(Reg value:List.of(actual.immutableCapture(),actual.callee(),actual.calleeGeneration(),actual.proof(),actual.controlDescriptor()))nonzero(b,value,unknown);
    }
    private static Reg named(Reg row,R8WordBuilder b,String name){return field(b,row,RESOURCE,name);}
    private static void validateResource(R8WordBuilder b,Request request,Frame frame,Registration registration,Reg directory,Label denied,Label unknown){
        var fields=registration.resource().fields();var complete=new R8NativeMemoryTransaction.NewRecord(RESOURCE,fields);
        Environment env=request.environment();Slot source=request.operands().get(0);Type type=source.type();
        nonzero(b,registration.resource().actualOwnerProof(),unknown);nonzero(b,fields.get("resource_id"),unknown);
        equal(b,fields.get("type_index"),env.index(b,type),unknown);equal(b,fields.get("owner_scope"),frame.frameScope(),denied);
        Reg kind=fields.get("kind");Label cell=b.label("cleanup-resource-cell"),handle=b.label("cleanup-resource-handle"),done=b.label("cleanup-resource-identity");
        b.branchZero(eq(b,kind,b.literal(enumCode("ENUM_RESOURCE_KIND","SSA_OWNER"))),cell);
        ValueDef definition=request.function().value(source.id().id());
        if(definition==null)throw invalid("Actual cleanup original SSA owner declaration absent");
        identityText(b,directory,fields.get("entity_module"),"MODULE",env.graph().moduleId(),unknown);
        identityText(b,directory,fields.get("entity_function"),"FUNCTION",request.function().id(),unknown);
        if(definition.blockId()==null)constant(b,fields.get("entity_block"),0,unknown);else identityText(b,directory,fields.get("entity_block"),"BLOCK",definition.blockId(),unknown);
        constant(b,fields.get("entity_kind"),enumCode("ENUM_ENTITY_KIND",definition.kind().name()),unknown);identityText(b,directory,fields.get("entity_id"),definition.kind().name(),definition.id(),unknown);
        // SSA identity is authoritative, including a root aggregate without a single descriptor.
        for(String name:List.of("allocation_id","allocation_generation","cell_id","descriptor_id","descriptor_generation"))constant(b,fields.get(name),0,unknown);
        b.jump(done);
        b.mark(cell);b.branchZero(eq(b,kind,b.literal(enumCode("ENUM_RESOURCE_KIND","TYPED_CELL_OWNER"))),handle);
        Reg actual=lookup(b,table(b,directory,"TypedCellRecord",unknown),fields.get("cell_id"),denied);
        equal(b,field(b,actual,"TypedCellRecord","allocation_id"),fields.get("allocation_id"),unknown);equal(b,field(b,actual,"TypedCellRecord","generation"),fields.get("allocation_generation"),unknown);
        equal(b,field(b,actual,"TypedCellRecord","owner_scope"),fields.get("owner_scope"),denied);equal(b,field(b,actual,"TypedCellRecord","type_index"),fields.get("type_index"),unknown);
        equal(b,field(b,actual,"TypedCellRecord","path_slice"),fields.get("path_slice"),unknown);expectedField(b,actual,"TypedCellRecord","value_state",enumCode("ENUM_VALUE_STATE","VALID"),denied);
        for(String name:List.of("entity_module","entity_function","entity_block","entity_kind","entity_id","descriptor_id","descriptor_generation"))constant(b,fields.get(name),0,unknown);
        b.jump(done);
        b.mark(handle);constant(b,kind,enumCode("ENUM_RESOURCE_KIND","PROTECTED_HANDLE_OWNER"),unknown);
        if(source.registers().size()!=1){b.jump(denied);}else{
            Reg descriptor=fields.get("descriptor_id");equal(b,source.registers().get(0),descriptor,denied);nonzero(b,fields.get("descriptor_generation"),unknown);
            Reg d=valueDescriptor(b,directory,descriptor,type.kind().wire(),env.index(b,type),denied);equal(b,field(b,d,HEADER,"scope_id"),frame.frameScope(),denied);equal(b,field(b,d,HEADER,"owner_actor_id"),frame.actor(),denied);
            for(String name:List.of("entity_module","entity_function","entity_block","entity_kind","entity_id","allocation_id","allocation_generation","cell_id"))constant(b,fields.get(name),0,unknown);
        }
        b.mark(done);
        Reg path=fields.get("path_slice");Label root=b.label("cleanup-resource-root-path");b.branchZero(path,root);slice(b,directory,path,"PATH_STEP",unknown);b.mark(root);
    }
    /** Two actual owner paths overlap if their common prefix is equal; a root path covers all descendants. */
    private static Reg overlappingPaths(R8WordBuilder b,Reg directory,Reg first,Reg second,Label unknown){
        Reg result=b.fresh("cleanup-path-overlap");b.literal(result,1);Label done=b.label("cleanup-path-compared");
        b.branchZero(first,done);b.branchZero(second,done);Table a=slice(b,directory,first,"PATH_STEP",unknown),c=slice(b,directory,second,"PATH_STEP",unknown);
        Reg count=b.fresh("cleanup-path-common-count");b.move(count,c.used());Label selected=b.label("cleanup-path-count");b.branchZero(ult(b,a.used(),c.used()),selected);b.move(count,a.used());b.mark(selected);
        Reg i=b.fresh("cleanup-path-index");b.literal(i,0);Label loop=b.label("cleanup-path-prefix"),different=b.label("cleanup-path-different");
        b.mark(loop);b.branchZero(ult(b,i,count),done);Reg left=row(b,a,i,unknown),right=row(b,c,i,unknown);
        for(int word=0;word<a.stride();word+=8)b.branchZero(eq(b,loadWord(b,left,word),loadWord(b,right,word)),different);
        b.move(i,add(b,i,b.literal(1)));b.jump(loop);b.mark(different);b.literal(result,0);b.mark(done);return result;
    }
    private static Reg nonzeroEqual(R8WordBuilder b,Reg a,Reg c){return and(b,not(b,eq(b,a,zero(b))),eq(b,a,c));}
    private static void reservationConflicts(R8WordBuilder b,Reg directory,Frame frame,Registration registration,Label denied,Label unknown){
        Table entries=table(b,directory,ENTRY,unknown),resources=table(b,directory,RESOURCE,unknown);Map<String,Reg> fields=registration.resource().fields();
        Reg index=b.fresh("cleanup-existing-index");b.literal(index,0);Label loop=b.label("cleanup-existing-reservations"),next=b.label("cleanup-existing-next"),done=b.label("cleanup-existing-checked");
        b.mark(loop);b.branchZero(ult(b,index,entries.used()),done);Reg row=row(b,entries,index,unknown);
        require(b,not(b,eq(b,get(b,row,"entry_id"),registration.entry())),unknown);
        Label differentFrame=b.label("cleanup-other-frame");b.branchZero(eq(b,get(b,row,"frame_scope"),frame.frameScope()),differentFrame);
        require(b,ult(b,get(b,row,"registration_sequence"),registration.sequence()),unknown);b.mark(differentFrame);
        Reg state=get(b,row,"state");Reg active=or(b,or(b,eq(b,state,b.literal(state("REGISTERED"))),eq(b,state,b.literal(state("RUNNING")))),eq(b,state,b.literal(state("UNKNOWN"))));
        b.branchZero(active,next);Reg existing=lookup(b,resources,get(b,row,"resource_identity"),unknown);
        Reg sameDescriptor=nonzeroEqual(b,fields.get("descriptor_id"),named(existing,b,"descriptor_id")),sameCell=nonzeroEqual(b,fields.get("cell_id"),named(existing,b,"cell_id"));
        require(b,not(b,or(b,sameDescriptor,sameCell)),denied);
        Reg sameAllocation=and(b,nonzeroEqual(b,fields.get("allocation_id"),named(existing,b,"allocation_id")),eq(b,fields.get("allocation_generation"),named(existing,b,"allocation_generation")));
        Reg sameSsa=nonzeroEqual(b,fields.get("entity_id"),named(existing,b,"entity_id"));
        for(String key:List.of("entity_module","entity_function","entity_block","entity_kind","owner_scope"))sameSsa=and(b,sameSsa,eq(b,fields.get(key),named(existing,b,key)));
        Label independent=b.label("cleanup-resource-independent");b.branchZero(or(b,sameAllocation,sameSsa),independent);
        require(b,not(b,overlappingPaths(b,directory,fields.get("path_slice"),named(existing,b,"path_slice"),unknown)),denied);b.mark(independent);
        b.mark(next);b.move(index,add(b,index,b.literal(1)));b.jump(loop);b.mark(done);
    }
    private static R8NativeMemoryTransaction.NewRecord registrationRow(R8WordBuilder b,Frame frame,BoundProvider bound,Registration r){
        Map<String,Reg> values=new LinkedHashMap<>();
        values.put("entry_id",r.entry());values.put("entry_generation",r.generation());values.put("frame_scope",frame.frameScope());values.put("handler_scope",r.handlerScope());
        values.put("registration_sequence",r.sequence());values.put("reservation_id",r.reservation());values.put("resource_identity",r.resource().fields().get("resource_id"));
        values.put("cleanup_signature",r.signatureProfile());values.put("pass_mode",b.literal(bound.pass));values.put("conditions",b.literal(bound.conditions));
        values.put("state",b.literal(state("REGISTERED")));values.put("control_token",b.literal(control("LIVE")));values.put("owner_state",b.literal(owner("LIVE")));
        values.put("observation_id",r.observation());values.put("charge_id",r.charge());return new R8NativeMemoryTransaction.NewRecord(ENTRY,values);
    }
    /** The token descriptor remains bound to the actual scoped control entry; retirement is one native metadata transition. */
    private static Reg descriptor(R8WordBuilder b,Environment env,Frame frame,Reg directory,Capture capture,Label rejected,Label unknown){
        Type type=env.graph().type(HANDLE);if(type==null)throw invalid("CleanupEntryHandle TypeId absent");
        ValueShape shape=new ValueShape(type,List.of(new R8NativeManagedLowering.Piece(capture.controlDescriptor(),0,64)));
        Token actual=token(b,env,directory,shape,frame,rejected,unknown);
        equal(b,actual.entry(),capture.key().entry(),unknown);equal(b,actual.generation(),capture.key().generation(),unknown);
        return valueDescriptor(b,directory,actual.descriptor(),"capability_handle",env.index(b,type),rejected);
    }
    private static final class Flow {
        final R8WordBuilder b;final Runtime runtime;final R8NativeProtectedCalls privateCalls;final Environment env;final Frame frame;final Reg directory,gate,status,observation,entry,generation,semanticRejected;
        final Label lockedDenied,lockedUnknown,denied,unknown,done;
        Flow(R8WordBuilder b,Runtime runtime,R8NativeProtectedCalls privateCalls,Environment env,Frame frame,Reg directory,Reg gate,Label denied,Label unknown,Label done){
            this.b=b;this.runtime=runtime;this.privateCalls=privateCalls;this.env=env;this.frame=frame;this.directory=directory;this.gate=gate;this.denied=denied;this.unknown=unknown;this.done=done;
            lockedDenied=b.label("cleanup-directory-rejected");lockedUnknown=b.label("cleanup-directory-unknown");status=b.fresh("cleanup-operation-status");observation=b.fresh("cleanup-actual-observation");entry=b.fresh("cleanup-observed-entry");generation=b.fresh("cleanup-observed-entry-generation");semanticRejected=b.fresh("cleanup-semantic-rejected");
            for(Reg value:List.of(status,observation,entry,generation,semanticRejected))b.literal(value,0);
        }
        void remember(Key key){b.move(entry,key.entry());b.move(generation,key.generation());}
        void rememberObservation(Reg actual){b.move(observation,actual);}
        void finishKnown(int actual,Reg observed){nonzero(b,observed,lockedUnknown);rememberObservation(observed);release(b,gate);b.literal(status,actual);b.jump(done);}
        void emitLockedFailures(){
            b.mark(lockedDenied);release(b,gate);b.literal(semanticRejected,1);b.jump(denied);
            b.mark(lockedUnknown);
            // Only an actual still-open observed entry is quarantined. Never overwrite a known terminal fact.
            Label abandon=b.label("cleanup-unlocated-quarantine"),closed=b.label("cleanup-terminal-fact");
            b.branchZero(entry,abandon);Reg row=entry(b,directory,entry,generation,frame.frameScope(),abandon,abandon);
            Reg current=get(b,row,"state");Reg open=or(b,eq(b,current,b.literal(state("REGISTERED"))),eq(b,current,b.literal(state("RUNNING"))));b.branchZero(open,closed);
            set(b,row,"state",b.literal(state("UNKNOWN")));Reg tokenState=get(b,row,"control_token");Label consumed=b.label("cleanup-token-already-consumed");
            b.branchZero(not(b,eq(b,tokenState,b.literal(control("CONSUMED")))),consumed);set(b,row,"control_token",b.literal(control("UNKNOWN")));b.mark(consumed);
            Label noMove=b.label("cleanup-no-observed-move");b.branchZero(eq(b,get(b,row,"pass_mode"),b.literal(enumCode("ENUM_PASS_MODE","MOVE"))),noMove);
            set(b,row,"owner_state",b.literal(owner("UNKNOWN")));b.mark(noMove);b.mark(closed);b.mark(abandon);
            release(b,gate);b.jump(unknown);
        }
        Reg recordUnknown(){Reg actual=runtime.unknown(b,env,frame,entry,generation,observation);b.move(observation,actual);b.literal(status,2);return actual;}
    }
    private static void register(R8WordBuilder b,Runtime runtime,Request request,BoundProvider bound,IdentityCurrent current,Flow f){
        Frame frame=f.frame;Environment env=request.environment();Registration actual=runtime.reserveRegistration(b,request,frame,f.denied,f.unknown);
        for(Reg value:List.of(actual.entry(),actual.generation(),actual.sequence(),actual.reservation(),actual.signatureProfile(),actual.charge(),actual.capturePlan(),actual.calleeIdentity(),actual.calleeGeneration(),actual.observation(),actual.controlDescriptor(),actual.controlReservation()))nonzero(b,value,f.unknown);
        acquire(b,f.gate);checkFrame(b,env,current,frame,f.directory,f.lockedUnknown);
        if(bound.policy.handlerId()==null)constant(b,actual.handlerScope(),0,f.lockedUnknown);else identityText(b,f.directory,actual.handlerScope(),"SCOPE",bound.policy.handlerId(),f.lockedUnknown);
        signatureProfile(b,f.directory,actual.signatureProfile(),bound.signature,f.lockedUnknown);
        Slot function=request.operands().get(1);Reg d=valueDescriptor(b,f.directory,function.managed().single(),"function_ref",env.index(b,function.type()),f.lockedDenied);
        Reg payload=fixedPayload(b,f.directory,d,"FUNCTION_REF_PAYLOAD",f.lockedUnknown);equal(b,field(b,payload,"FunctionRefPayload","code_identity"),actual.calleeIdentity(),f.lockedDenied);equal(b,field(b,payload,"FunctionRefPayload","module_generation"),actual.calleeGeneration(),f.lockedDenied);
        validateResource(b,request,frame,actual,f.directory,f.lockedDenied,f.lockedUnknown);
        reservationConflicts(b,f.directory,frame,actual,f.lockedDenied,f.lockedUnknown);runtime.checkRegistrationLocked(b,request,frame,actual,f.directory,f.lockedDenied,f.lockedUnknown);
        var resourceInsert=R8NativeMemoryTransaction.prepareInsertion(b,table(b,f.directory,RESOURCE,f.lockedUnknown),List.of("resource_id"),List.of(new R8NativeMemoryTransaction.NewRecord(RESOURCE,actual.resource().fields())),f.lockedUnknown);
        var reservationInsert=R8NativeMemoryTransaction.prepareInsertion(b,table(b,f.directory,ENTRY,f.lockedUnknown),List.of("reservation_id"),List.of(registrationRow(b,frame,bound,actual)),f.lockedUnknown);
        R8NativeMemoryTransaction.applyInsertion(b,resourceInsert);R8NativeMemoryTransaction.applyInsertion(b,reservationInsert);runtime.commitRegistrationLocked(b,request,frame,actual,f.directory);
        Key key=new Key(actual.entry(),actual.generation(),actual.reservation(),frame.frameScope());f.remember(key);f.rememberObservation(actual.observation());
        Token issued=token(b,env,f.directory,new ValueShape(request.result().type(),List.of(new R8NativeManagedLowering.Piece(actual.controlDescriptor(),0,64))),frame,f.lockedUnknown,f.lockedUnknown);
        equal(b,issued.entry(),actual.entry(),f.lockedUnknown);equal(b,issued.generation(),actual.generation(),f.lockedUnknown);
        b.move(request.result().registers().get(0),actual.controlDescriptor());f.finishKnown(0,actual.observation());
    }
    private static Reg disarmLocked(R8WordBuilder b,Runtime runtime,Environment env,Frame frame,Reg row,Capture actual,Flow f,String reason){
        Reg control=descriptor(b,env,frame,f.directory,actual,f.lockedDenied,f.lockedUnknown);
        PreparedDisarm disarm=runtime.prepareDisarmLocked(b,env,frame,actual,reason,f.lockedDenied,f.lockedUnknown);
        nonzero(b,disarm.preparation(),f.lockedUnknown);nonzero(b,disarm.observation(),f.lockedUnknown);
        f.remember(actual.key());f.rememberObservation(disarm.observation());set(b,row,"state",b.literal(state("DISARMED")));set(b,row,"control_token",b.literal(control("CONSUMED")));set(b,row,"observation_id",disarm.observation());
        setField(b,control,HEADER,"state",b.literal(enumCode("ENUM_VALUE_STATE","CLOSED")));runtime.commitDisarmLocked(b,frame,actual,disarm);return disarm.observation();
    }
    /** No effect before exact RUNNING/consumed transition. Call occurs outside the metadata gate. */
    private static CommittedArguments startLocked(R8WordBuilder b,Runtime runtime,Environment env,Frame frame,Reg row,Capture actual,PreparedCall prepared,Flow f,
                                                  R8NativeCallBorrow.ArgumentReceipt receipt,Label denied,Label unknown){
        armed(b,row,denied,unknown);Reg descriptor=descriptor(b,env,frame,f.directory,actual,denied,unknown);
        equal(b,prepared.capturePlan(),actual.immutableCapture(),unknown);for(Reg proof:List.of(prepared.preparation(),prepared.memoryReservation(),prepared.argumentPlan(),prepared.cleanupPlan(),prepared.startObservation()))nonzero(b,proof,unknown);
        runtime.checkStartLocked(b,env,frame,actual,prepared,f.directory,denied,unknown);
        // The cleanup token/owner mutation and the private argument custody START have one actual common gate.
        f.remember(actual.key());f.rememberObservation(prepared.startObservation());
        receipt.observe(b,f.directory,f.gate,true,prepared.startObservation(),unknown);
        set(b,row,"state",b.literal(state("RUNNING")));set(b,row,"control_token",b.literal(control("CONSUMED")));set(b,row,"observation_id",prepared.startObservation());
        Label notMove=b.label("cleanup-borrow-or-copy");b.branchZero(eq(b,actual.mode(),b.literal(enumCode("ENUM_PASS_MODE","MOVE"))),notMove);set(b,row,"owner_state",b.literal(owner("MOVED")));b.mark(notMove);
        setField(b,descriptor,HEADER,"state",b.literal(enumCode("ENUM_VALUE_STATE","CLOSED")));CommittedArguments committed=Objects.requireNonNull(runtime.commitStartLocked(b,env,frame,actual,prepared,unknown));
        nonzero(b,committed.observation(),unknown);receipt.observe(b,f.directory,f.gate,false,committed.observation(),unknown);return committed;
    }
    private static void receipt(R8WordBuilder b,Capture actual,PreparedCall prepared,ActualCall receipt,Label unknown){
        sameKey(b,actual.key(),receipt.key(),unknown);equal(b,prepared.preparation(),receipt.preparation(),unknown);equal(b,prepared.startObservation(),receipt.startObservation(),unknown);
        nonzero(b,receipt.observation(),unknown);nonzero(b,receipt.resourceProof(),unknown);nonzero(b,receipt.closure(),unknown);nonzero(b,receipt.packet(),unknown);
        atMost(b,receipt.resourceDisposition(),b.literal(2),unknown);atMost(b,receipt.tag(),b.literal(5),unknown);require(b,not(b,eq(b,receipt.tag(),b.literal(1))),unknown);
        atMost(b,receipt.starts(),b.literal(1),unknown);Label known=b.label("cleanup-receipt-known");b.branchZero(eq(b,receipt.tag(),b.literal(5)),known);
        Label ready=b.label("cleanup-receipt-ready");b.jump(ready);b.mark(known);constant(b,receipt.starts(),1,unknown);require(b,not(b,eq(b,receipt.resourceDisposition(),b.literal(2))),unknown);b.mark(ready);
    }
    private static Settlement settleLocked(R8WordBuilder b,Runtime runtime,Environment env,Frame frame,Reg row,Capture actual,PreparedCall prepared,ActualCall receipt,Flow f,Label unknown){
        constant(b,get(b,row,"state"),state("RUNNING"),unknown);constant(b,get(b,row,"control_token"),control("CONSUMED"),unknown);
        equal(b,get(b,row,"observation_id"),prepared.startObservation(),unknown);sameKey(b,key(b,row),receipt.key(),unknown);
        Settlement settled=runtime.prepareSettlementLocked(b,env,frame,actual,prepared,receipt,unknown);nonzero(b,settled.preparation(),unknown);nonzero(b,settled.observation(),unknown);
        Reg nextState=b.fresh("cleanup-terminal-state");b.literal(nextState,state("FAILED"));Label failed=b.label("cleanup-not-normal");b.branchZero(eq(b,receipt.tag(),zero(b)),failed);b.literal(nextState,state("COMPLETED"));b.mark(failed);
        Reg nextOwner=b.fresh("cleanup-resource-terminal-state");b.literal(nextOwner,owner("LIVE"));
        Label notMoved=b.label("cleanup-owner-retained-by-original"),notRetired=b.label("cleanup-owner-disposition");
        b.branchZero(eq(b,actual.mode(),b.literal(enumCode("ENUM_PASS_MODE","MOVE"))),notMoved);b.literal(nextOwner,owner("MOVED"));b.mark(notMoved);
        b.branchZero(eq(b,receipt.resourceDisposition(),b.literal(1)),notRetired);b.literal(nextOwner,owner("CLOSED"));b.mark(notRetired);
        Label knownTerminal=b.label("cleanup-observed-known-terminal");b.branchZero(eq(b,receipt.tag(),b.literal(5)),knownTerminal);b.literal(nextState,state("UNKNOWN"));b.mark(knownTerminal);Label ownerKnown=b.label("cleanup-observed-owner-known");b.branchZero(eq(b,receipt.resourceDisposition(),b.literal(2)),ownerKnown);b.literal(nextOwner,owner("UNKNOWN"));b.mark(ownerKnown);set(b,row,"state",nextState);set(b,row,"owner_state",nextOwner);set(b,row,"observation_id",settled.observation());runtime.commitSettlementLocked(b,env,frame,actual,receipt,settled);return settled;
    }
    private static void copyOutcome(R8WordBuilder b,Slot from,Slot to,Reg expectedTag,Label unknown){
        if(from==null||to==null||from.type()!=to.type())throw invalid("Exact typed CleanupOutcomeTyped required");
        Slot actual=R8NativeValueFrame.rebind(from,to.id(),to.type(),to.pieces());
        Reg tag=null;for(int i=0;i<actual.pieces().size();i++){var p=actual.pieces().get(i);if(p.path().size()==1&&p.path().get(0).kind().equals("VARIANT_TAG")&&p.bitWidth()==8){if(tag!=null)throw invalid("Ambiguous cleanup result tag");tag=actual.registers().get(i);}}
        if(tag==null)throw invalid("CleanupOutcomeTyped discriminator absent");equal(b,tag,expectedTag,unknown);
        R8NativeValueLowering.copy(b,to.registers(),actual.registers());
    }
    @FunctionalInterface private interface CompletedCallback {
        void emit(PreparedCall prepared,ActualCall observed,Settlement settled,R8NativeProtectedCalls.Reservation reservation,int physicalStatus,Label unknown);
    }
    /** One actual selected cleanup callee, after the immutable capture resolves to exactly one registered code/generation. */
    private static void invokeRegistered(R8WordBuilder b,Flow f,Capture captured,CompletedCallback completion){
        Runtime runtime=f.runtime;Environment env=f.env;Frame frame=f.frame;R8NativeProtectedCalls calls=f.privateCalls;
        CallbackPopulation population=Objects.requireNonNull(runtime.callbackPopulation(b,env,frame,captured,f.denied,f.unknown));nonzero(b,population.evidence(),f.unknown);
        if(population.candidates().isEmpty()){b.jump(f.unknown);return;}
        Set<R8EvidenceStore.ContentRef> unique=new HashSet<>();List<Reg> matches=new ArrayList<>();Reg count=b.literal(0);
        for(CallbackCandidate candidate:population.candidates()){
            if(!unique.add(candidate.call().ref()))throw invalid("Duplicate actual cleanup CallPlan candidate");
            calls.verifyRegisteredCleanup(candidate.call());
            Reg matchesCapture=and(b,eq(b,captured.immutableCapture(),candidate.capturePlan()),and(b,eq(b,captured.callee(),candidate.callee()),eq(b,captured.calleeGeneration(),candidate.moduleGeneration())));
            matches.add(matchesCapture);b.move(count,checkedAdd(b,count,matchesCapture,f.unknown));
        }
        constant(b,count,1,f.denied);List<Label> selected=new ArrayList<>();for(Reg match:matches){Label label=b.label("cleanup-registered-callback");selected.add(label);b.branchZero(not(b,match),label);}b.jump(f.denied);
        for(int i=0;i<selected.size();i++){b.mark(selected.get(i));invokeSelected(b,f,captured,population.candidates().get(i),completion);}
    }
    private static void invokeSelected(R8WordBuilder b,Flow f,Capture captured,CallbackCandidate candidate,CompletedCallback completion){
        Runtime runtime=f.runtime;Environment env=f.env;Frame frame=f.frame;R8NativeProtectedCalls calls=f.privateCalls;var entry=candidate.call().entry();
        PreparedCall prepared=Objects.requireNonNull(runtime.reserveCall(b,env,frame,captured,candidate,f.denied,f.unknown));
        equal(b,prepared.capturePlan(),captured.immutableCapture(),f.unknown);equal(b,prepared.ticket().parentScope(),frame.frameScope(),f.unknown);
        var root=calls.root(b,env.context().context(),f.unknown);equal(b,root.actor(),frame.actor(),f.unknown);equal(b,root.actorGeneration(),frame.actorGeneration(),f.unknown);
        var reservation=calls.reserveCallback(b,env.context(),root,candidate.call(),prepared.frames(),prepared.ticket(),prepared.planAddress(),
                R8NativePrivateReceipts.SourceKind.ADMITTED_CLEANUP_CALL,captured.proof(),candidate.owner(),prepared.arguments(),f.unknown);
        Label deniedLocked=b.label("cleanup-call-unstarted-locked"),unknownLocked=b.label("cleanup-call-unknown-locked"),unknown=b.label("cleanup-call-held");
        var receipt=calls.argumentReceipt(b,env.context(),reservation,unknown);acquire(b,f.gate);
        Reg row=entry(b,f.directory,captured.key().entry(),captured.key().generation(),frame.frameScope(),deniedLocked,unknownLocked),resource=resource(b,f.directory,row,unknownLocked);
        capture(b,frame,row,resource,captured,unknownLocked);runtime.checkCapturedOwnerLocked(b,env,frame,captured,f.directory,resource,deniedLocked,unknownLocked);
        signatureProfile(b,f.directory,captured.signatureProfile(),entry.function().signature(),deniedLocked);
        equal(b,captured.immutableCapture(),candidate.capturePlan(),unknownLocked);equal(b,captured.callee(),candidate.callee(),unknownLocked);equal(b,captured.calleeGeneration(),candidate.moduleGeneration(),unknownLocked);
        calls.verifyCallbackOwnerLocked(b,f.directory,candidate.call(),candidate.owner(),captured.callee(),captured.calleeGeneration(),unknownLocked);
        CommittedArguments committed=startLocked(b,runtime,env,frame,row,captured,prepared,f,receipt,deniedLocked,unknownLocked);release(b,f.gate);
        R8NativeValueFrame.validateRegisters(b,entry.graph(),entry.args(),committed.arguments(),unknown);
        for(int j=0;j<committed.arguments().size();j++)R8NativeFunctionTransport.preserveBits(b,entry.graph(),prepared.arguments().get(j),committed.arguments().get(j),unknown);
        calls.verifyAdapterArguments(b,reservation,prepared.startObservation(),committed.observation(),unknown);
        var frames=reservation.frames();R8NativeValueFrame.storeFrame(b,entry.graph(),frames.arguments(),committed.arguments(),unknown);
        calls.argumentPacketReady(b,env.context(),reservation,committed.arguments(),entry.graph(),unknown);calls.invocationIntent(b,env.context(),reservation,unknown);
        dispatchCallback(b,f,captured,candidate,prepared,reservation,completion,unknownLocked,unknown);
        b.mark(deniedLocked);release(b,f.gate);calls.beginAdapterUnstarted(b,env.context(),reservation,unknown);
        Reg cancelled=runtime.cancelPreparedCall(b,env,frame,captured,prepared,unknown);nonzero(b,cancelled,unknown);
        calls.settleAdapterUnstarted(b,env.context(),reservation,cancelled,unknown);b.literal(f.semanticRejected,1);b.jump(f.denied);
        b.mark(unknownLocked);release(b,f.gate);b.jump(unknown);
        b.mark(unknown);calls.holdAdapter(b,env.context(),reservation,f.unknown);acquire(b,f.gate);b.jump(f.lockedUnknown);
    }
    private static void dispatchCallback(R8WordBuilder b,Flow f,Capture captured,CallbackCandidate candidate,PreparedCall prepared,R8NativeProtectedCalls.Reservation reservation,
                                        CompletedCallback completion,Label unknownLocked,Label unknown){
        R8NativeProtectedCalls calls=f.privateCalls;Environment env=f.env;var frames=reservation.frames();var entry=candidate.call().entry();
        Label normal=b.label("cleanup-private-completed"),trap=b.label("cleanup-private-trapped"),blocked=b.label("cleanup-private-refused"),unresolved=b.label("cleanup-private-unknown");
        Reg status=R8NativePrivateCalls.emit(b,calls.adapterTarget(b,candidate.call(),candidate.target(),unknown),
                new R8NativePrivateCalls.Pointers(reservation.context().context(),reservation.context().plan(),frames.arguments().base(),frames.result().base()),()->b.label("cleanup-private-call-fixup").labelId());
        R8NativePrivateCalls.dispatchStatus(b,status,new R8NativePrivateCalls.StatusEdges(normal,trap,unresolved,blocked));
        b.mark(trap);calls.beginFailedReturn(b,env.context(),reservation,status,1,unknown);completeCallback(b,f,captured,prepared,reservation,entry,status,1,null,null,null,completion,unknownLocked,unknown);
        b.mark(blocked);calls.beginFailedReturn(b,env.context(),reservation,status,3,unknown);completeCallback(b,f,captured,prepared,reservation,entry,status,3,null,null,null,completion,unknownLocked,unknown);
        b.mark(unresolved);calls.beginFailedReturn(b,env.context(),reservation,status,2,unknown);completeCallback(b,f,captured,prepared,reservation,entry,status,2,null,null,null,completion,unknownLocked,unknown);
        b.mark(normal);calls.claimReturned(b,env.context(),reservation,status,0,unknown);
        var result=R8NativeValueFrame.bindFrame(b,entry.result(),frames.result().base(),frames.instance(),frames.result().frameSpace(),frames.result().bitmapSpace(),unknown);
        equal(b,result.bitmap(),frames.result().bitmap(),unknown);R8NativeValueFrame.disjoint(b,frames.arguments(),result,unknown);
        var packet=R8NativeValueFrame.readPacketHeader(b,result,unknown);calls.verifyClaimedPacket(b,reservation,packet.origin(),unknown);
        for(var choice:entry.result().packet().choices()){
            Label other=b.label("cleanup-other-packet");b.branchZero(and(b,eq(b,packet.kind(),b.literal(choice.code())),eq(b,packet.typeIndex(),b.literal(choice.typeIndex()))),other);
            Slot returned=R8NativeValueFrame.loadPacketChoice(b,entry.graph(),result,packet,choice,unknown);
            completeCallback(b,f,captured,prepared,reservation,entry,status,0,choice,packet,returned,completion,unknownLocked,unknown);b.mark(other);
        }
        b.jump(unknown);
    }
    private static Reg cleanupNormalTag(R8WordBuilder b,R8NativeHelperPlans.FunctionEntry entry,Slot returned){
        var unwind=R8TypedCore.record(entry.function().signature().syntax().field("unwind_policy"));var policy=R8TypedCore.record(unwind.field("return_error"));
        if(!"TYPED_RESULT_VARIANT".equals(R8TypedCore.text(policy,"kind")))return b.literal(0);
        if(returned==null||returned.type().kind()!=TypeKind.VARIANT)throw invalid("Actual cleanup return error policy requires declared typed result variant");
        int width=entry.graph().type(returned.type().field("tag_type")).width();long offset=entry.layouts().get(returned.type().id()).variant().tagOffset().longValueExact();
        BigInteger error=new BigInteger(R8TypedCore.text(policy,"error_tag")).mod(BigInteger.ONE.shiftLeft(width));Reg match=b.literal(1);int bits=0;
        for(int i=0;i<returned.pieces().size();i++){
            var p=returned.pieces().get(i);if(p.path().size()!=1||!p.path().get(0).kind().equals("VARIANT_TAG"))continue;
            int shift=Math.toIntExact(Math.multiplyExact(Math.subtractExact(p.byteOffset(),offset),8));BigInteger value=error.shiftRight(shift).and(BigInteger.ONE.shiftLeft(p.bitWidth()).subtract(BigInteger.ONE));
            match=and(b,match,eq(b,returned.registers().get(i),b.literal(value)));bits+=p.bitWidth();
        }
        if(bits!=width)throw invalid("Actual cleanup result discriminator geometry differs");return b.binary("SHL",match,b.literal(1));
    }
    private static void completeCallback(R8WordBuilder b,Flow f,Capture captured,PreparedCall prepared,R8NativeProtectedCalls.Reservation reservation,R8NativeHelperPlans.FunctionEntry entry,
                                         Reg status,int classification,R8NativeHelperPlans.PacketChoice choice,R8NativeValueFrame.PacketHeader packet,Slot returned,
                                         CompletedCallback completion,Label unknownLocked,Label unknown){
        Runtime runtime=f.runtime;Environment env=f.env;Frame frame=f.frame;
        if(classification==2){
            var current=R8NativeActorLowering.privateFrameRows(b,env.context(),unknown);equal(b,current.activeScope(),frame.frameScope(),unknown);
            equal(b,field(b,current.depthRow(),"FrameDepthRecord","current_depth"),frame.frameDepth(),unknown);
        }
        ActualCall observed=Objects.requireNonNull(runtime.observeInvocation(b,env,frame,captured,prepared,status,choice,packet,returned,unknown));
        f.rememberObservation(observed.observation());receipt(b,captured,prepared,observed,unknown);
        if(classification==2)constant(b,observed.tag(),5,unknown);
        else if(classification==1||classification==3)constant(b,observed.tag(),4,unknown);
        else if(choice.exception())constant(b,observed.tag(),3,unknown);
        else equal(b,observed.tag(),cleanupNormalTag(b,entry,returned),unknown);
        acquire(b,f.gate);Reg row=entry(b,f.directory,captured.key().entry(),captured.key().generation(),frame.frameScope(),unknownLocked,unknownLocked);
        Settlement settled=settleLocked(b,runtime,env,frame,row,captured,prepared,observed,f,unknownLocked);f.rememberObservation(settled.observation());release(b,f.gate);
        completion.emit(prepared,observed,settled,reservation,classification,unknown);
    }
    private static void releaseCallback(R8WordBuilder b,Flow f,R8NativeProtectedCalls.Reservation reservation,Settlement settled,int physicalStatus,Label unknown){
        if(physicalStatus==0)f.privateCalls.settleReturned(b,f.env.context(),reservation,settled.observation(),unknown);
        else if(physicalStatus!=2)f.privateCalls.failedReturn(b,f.env.context(),reservation,settled.observation(),physicalStatus,unknown);
    }

    private static void request(Request request,BoundProvider bound){
        if(bound.exit||request.environment().graph()!=bound.graph||request.function()!=bound.function||request.node()!=bound.node||!supports(request.node()))throw invalid("Actual cleanup request/provider occurrence differs");
        int count=request.node().opId().equals("cleanup.register")?2:1;if(request.operands().size()!=count)throw invalid("Exact cleanup ordered operands required");
        for(int i=0;i<count;i++){
            Slot actual=request.operands().get(i);String value=R8TypedCore.text(R8TypedCore.record(request.node().operands().get(i)),"id");ValueDef expected=request.function().value(value);
            if(expected==null||!actual.type().equals(expected.type())||!actual.id().equals(new R8LegalIR.LogicalId(request.function().id(),"VALUE",value)))throw invalid("Actual cleanup operand source differs");
        }
        same(request.node().resultType(),request.result()==null?null:request.result().type(),"Exact cleanup result TypeId");
        if(request.node().opId().equals("cleanup.register")){
            same(HANDLE,request.result().type().id(),"Internal cleanup control token");
            same(bound.signature.parameters().get(0).type(),request.operands().get(0).type(),"Cleanup resource type");
            same(TypeKind.FUNCTION_REF,request.operands().get(1).type().kind(),"Cleanup function reference");
        }else same(HANDLE,request.operands().get(0).type().id(),"Actual cleanup control token operand");
    }
    private static void explicit(R8WordBuilder b,Runtime runtime,Request request,BoundProvider bound,Frame frame,IdentityCurrent current,Flow f){
        Environment env=request.environment();acquire(b,f.gate);checkFrame(b,env,current,frame,f.directory,f.lockedUnknown);
        Token input=token(b,env,f.directory,request.operands().get(0).managed(),frame,f.lockedDenied,f.lockedUnknown);
        Reg row=entry(b,f.directory,input.entry(),input.generation(),frame.frameScope(),f.lockedDenied,f.lockedUnknown);armed(b,row,f.lockedDenied,f.lockedUnknown);
        Reg resource=resource(b,f.directory,row,f.lockedUnknown);Key key=key(b,row);Capture captured=runtime.captureLocked(b,env,frame,key,row,resource,f.lockedDenied,f.lockedUnknown);
        capture(b,frame,row,resource,captured,f.lockedUnknown);equal(b,captured.controlDescriptor(),input.descriptor(),f.lockedDenied);
        runtime.checkCapturedOwnerLocked(b,env,frame,captured,f.directory,resource,f.lockedDenied,f.lockedUnknown);
        if(request.node().opId().equals("cleanup.disarm")){
            String reason=attrId(request.node(),"reason");Reg observation=disarmLocked(b,runtime,env,frame,row,captured,f,reason);
            f.finishKnown(0,observation);return;
        }
        signatureProfile(b,f.directory,captured.signatureProfile(),bound.signature,f.lockedDenied);constant(b,captured.mode(),bound.pass,f.lockedUnknown);
        release(b,f.gate);
        invokeRegistered(b,f,captured,(prepared,observed,settled,reservation,status,unknown)->{
            Slot typed=runtime.explicitOutcome(b,request,frame,captured,observed,settled,unknown);
            copyOutcome(b,typed,request.result(),observed.tag(),unknown);releaseCallback(b,f,reservation,settled,status,unknown);
            b.literal(f.status,0);b.jump(f.done);
        });
    }
    static Reg emit(R8WordBuilder b,Runtime runtime,R8NativeProtectedCalls calls,Request request,Label callerUnknown){
        BoundProvider bound=Objects.requireNonNull(runtime.provider());request(request,bound);
        Environment env=request.environment();Label preDenied=b.label("cleanup-admission-denied"),preUnknown=b.label("cleanup-admission-unresolved"),denied=b.label("cleanup-proved-unstarted"),unknown=b.label("cleanup-actual-effect-unresolved"),done=b.label("cleanup-result");
        IdentityCurrent current=R8NativeActorLowering.currentIdentity(b,env.context(),preUnknown);
        Frame frame=runtime.admit(b,request,current,preDenied,preUnknown);
        Reg directory=directory(b,env.context(),preUnknown),gate=directoryLock(b,directory);Flow f=new Flow(b,runtime,calls,env,frame,directory,gate,denied,unknown,done);
        if(request.node().opId().equals("cleanup.register"))register(b,runtime,request,bound,current,f);
        else explicit(b,runtime,request,bound,frame,current,f);
        f.emitLockedFailures();
        b.mark(denied);Reg stopped=runtime.notStarted(b,env,frame,f.entry,f.generation,f.semanticRejected);nonzero(b,stopped,unknown);
        Label blocked=b.label("cleanup-admitted-resource-blocked");b.branchZero(f.semanticRejected,blocked);b.trap(request.node().opId().equals("cleanup.register")?"REFERENCE_OWNERSHIP_FAILURE":"INVALID_TOKEN",null);b.mark(blocked);b.literal(f.status,3);b.jump(done);
        b.mark(unknown);f.recordUnknown();b.jump(done);
        b.mark(preDenied);b.literal(f.status,3);b.jump(done);b.mark(preUnknown);b.jump(callerUnknown);b.mark(done);return f.status;
    }

    private static void exitRequest(ExitRequest request,BoundProvider provider,ExitPlan plan){
        if(!provider.exit||request.environment().graph()!=provider.graph||request.function()!=provider.function||request.node()!=provider.node)throw invalid("Cleanup exit source differs from actual typed occurrence");
        validateExitShape(request,plan.scopes().stream().map(scope->new Policy(scope.policyId(),scope.handlerId())).toList());
    }
    private static void validateExitShape(ExitRequest request,List<Policy> selected){
        boolean valid=switch(request.cause()){
            case NORMAL_RETURN->request.node().opId().equals("ret");
            case RETURN_ERROR->Set.of("ret","error.return").contains(request.node().opId());
            case TYPED_UNWIND->Set.of("exception.raise","resume","call.direct","call.indirect","invoke").contains(request.node().opId());
            case TRAP_EXIT,BLOCKED->true;
            case UNKNOWN->false;
        };
        if(!valid)throw invalid("Cleanup exit cause is not relevant to the actual typed source occurrence");
        if(request.exitedPolicies().size()!=selected.size()||new HashSet<>(request.exitedPolicies()).size()!=request.exitedPolicies().size())throw invalid("Exact ordered scope-exit policy population differs");
        var attributes=R8TypedCore.record(request.function().syntax().field("attributes"));Map<String,RecordValue> policies=R8TypedCore.index(attributes,"cleanup_policies","E_TYPE"),handlers=R8TypedCore.index(attributes,"handler_scopes","E_TYPE");
        String earlier=null;boolean frameSeen=false;
        for(int i=0;i<selected.size();i++){
            Policy scope=selected.get(i);same(request.exitedPolicies().get(i),scope.id(),"Actual ordered exit policy");
            RecordValue policy=policies.get(scope.id());if(policy==null||frameSeen)throw invalid("Unknown or unordered cleanup exit policy");
            if(scope.handlerId()==null){same("FUNCTION_FRAME",R8TypedCore.text(policy,"scope_kind"),"Function frame cleanup");frameSeen=true;}
            else{
                RecordValue handler=handlers.get(scope.handlerId());if(handler==null)throw invalid("Actual cleanup exit handler absent");
                same(scope.id(),R8TypedCore.text(handler,"cleanup_policy_id"),"Exact handler cleanup policy");
                if(earlier!=null){
                    boolean outer=false;Set<String> seen=new HashSet<>();
                    for(String id=earlier;id!=null;){if(!seen.add(id))throw invalid("Cleanup exit handler cycle");var p=R8TypedCore.option(handlers.get(id).field("parent_scope_id"));id=p==null?null:R8TypedCore.text(p);if(scope.handlerId().equals(id)){outer=true;break;}}
                    if(!outer)throw invalid("Cleanup scope exit must be inner to outer");
                }
                earlier=scope.handlerId();
            }
        }
        exitMask(request.cause());
    }

    static boolean supportsInstalledExit(Function function){return function.nodes().values().stream().noneMatch(R8NativeCleanupLowering::supports);}

    /** The installed empty-cleanup path checks the complete actual frame inventory under the directory gate.
     * This is a real closure observation; the existing callback-enabled path remains required for any function
     * that can register or operate on cleanup entries. No root, capture or invocation receipt is manufactured. */
    static ExitResult emitInstalledExit(R8WordBuilder b,ExitRequest request,R8NativeActorLowering actors,R8LegalIR.Operation operation,Label unknown){
        Environment env=request.environment();Function function=request.function();
        if(actors.catalog().entry(operation).legal().graph()!=env.graph()||env.graph().functions().get(function.id())!=function||function.nodes().get(request.node().id())!=request.node()||operation.node()!=request.node()||!supportsInstalledExit(function))throw invalid("Actual no-cleanup source/function ownership differs");
        var attributes=R8TypedCore.record(function.syntax().field("attributes"));Map<String,RecordValue> policies=R8TypedCore.index(attributes,"cleanup_policies","E_MEMORY");
        List<Policy> selected=new ArrayList<>();for(String id:request.exitedPolicies()){
            RecordValue policy=policies.get(id);if(policy==null)throw invalid("Actual cleanup exit policy absent");
            var handler=R8TypedCore.option(policy.field("handler_scope_id"));selected.add(new Policy(id,handler==null?null:R8TypedCore.text(handler)));
        }
        validateExitShape(request,selected);
        var context=env.context();var current=R8NativeActorLowering.cleanupIdentity(b,context,unknown);equal(b,current.actorId(),env.actor(),unknown);equal(b,current.actorScope(),env.scope(),unknown);
        Reg occurrence=R8NativeActorLowering.privateFrameOccurrence(b,context,current.frameDepth(),unknown),site=field(b,occurrence,"StepOccurrenceRecord","semantic_site");constant(b,site,actors.catalog().site(operation),unknown);
        equal(b,field(b,occurrence,"StepOccurrenceRecord","observed_admission_ordinal"),current.admissionOrdinal(),unknown);equal(b,field(b,occurrence,"StepOccurrenceRecord","slot_id"),current.frameSlot(),unknown);
        Reg arena=R8NativeOperationGuardRoot.validatedArenaDirectory(b,context,unknown);var runtime=new R8NativeArenaAllocator.Runtime(context,arena,current.actorId(),current.actorScope());R8NativeArenaAllocator.validatedDirectory(b,runtime,unknown);
        Label unavailable=b.label("installed-cleanup-exit-capacity"),bad=b.label("installed-cleanup-inventory-invalid"),receiptBad=b.label("installed-cleanup-receipt-unknown"),done=b.label("installed-cleanup-exit-observed");
        Reg status=b.fresh(),observation=b.fresh(),secondary=b.literal(0);b.literal(status,3);b.literal(observation,0);
        var event=R8NativeOperationEvents.reserveMemory(b,runtime,R8NativeOperationEvents.roots(b,context,unknown),current,site,1,unavailable,unknown);
        Reg directory=directory(b,context,unknown),gate=directoryLock(b,directory);acquire(b,gate);
        Reg ownerRow=lookup(b,table(b,directory,"OwnerScopeRecord",bad),current.actorScope(),bad),functionIdentity=field(b,ownerRow,"OwnerScopeRecord","scope_identity"),lifetime=field(b,ownerRow,"OwnerScopeRecord","lifetime_id");
        equal(b,field(b,ownerRow,"OwnerScopeRecord","actor_id"),current.actorId(),bad);expectedField(b,ownerRow,"OwnerScopeRecord","scope_kind",enumCode("ENUM_SCOPE_KIND","FUNCTION_FRAME"),bad);
        nonzero(b,lifetime,bad);identityText(b,directory,functionIdentity,"FUNCTION",function.id(),bad);Reg functionRow=lookup(b,table(b,directory,"IdentityRecord",bad),functionIdentity,bad);
        identityText(b,directory,field(b,functionRow,"IdentityRecord","module_index"),"MODULE",env.graph().moduleId(),bad);
        // No selected scope may hide an entry. A resource row owned by this frame without a reservation is equally unresolved.
        verifyNoCleanupRows(b,directory,current.actorScope(),ENTRY,"frame_scope",bad);verifyNoCleanupRows(b,directory,current.actorScope(),RESOURCE,"owner_scope",bad);
        Reg eventRow=R8NativeOperationEvents.memoryRow(b,event,bad),observed=loadWord(b,eventRow,96);nonzero(b,observed,bad);
        ByteBuffer digest=ByteBuffer.wrap(HexFormat.of().parseHex(Archive.sha256(Json.bytes(request.exitedPolicies())))).order(ByteOrder.LITTLE_ENDIAN);
        R8NativeOperationEvents.publishMemory(b,event,eventRow,R8NativeOperationEvents.CLEANUP_EXIT,List.of(current.actorScope(),functionIdentity,lifetime,b.literal(exitMask(request.cause())),b.literal(selected.size()),b.literal(digest.getLong()),b.literal(digest.getLong()),b.literal(digest.getLong()),b.literal(digest.getLong())),bad);
        b.move(observation,observed);b.literal(status,0);release(b,gate);b.jump(done);
        b.mark(bad);R8NativeOperationEvents.unknownMemory(b,event,receiptBad);b.mark(receiptBad);release(b,gate);b.jump(unknown);
        b.mark(unavailable);b.mark(done);return new ExitResult(status,observation,secondary);
    }
    private static void verifyNoCleanupRows(R8WordBuilder b,Reg directory,Reg scope,String kind,String ownerField,Label bad){
        Table entries=table(b,directory,kind,bad);Reg index=b.fresh();b.literal(index,0);Label scan=b.label("installed-cleanup-inventory-scan"),done=b.label("installed-cleanup-inventory-empty");
        b.mark(scan);b.branchZero(ult(b,index,entries.used()),done);Reg row=row(b,entries,index,bad);constant(b,eq(b,field(b,row,kind,ownerField),scope),0,bad);b.move(index,add(b,index,b.literal(1)));b.jump(scan);b.mark(done);
    }
    /** Scan exactly the still-authorized frame, rejecting a newly inserted entry beyond its sealed exit ceiling. */
    private static Reg nextExitEntry(R8WordBuilder b,Reg directory,Frame frame,Scope scope,Reg ceiling,Reg cursor,Label unknown){
        Table entries=table(b,directory,ENTRY,unknown);Reg index=b.fresh("cleanup-exit-index"),best=b.fresh("cleanup-exit-selected"),sequence=b.fresh("cleanup-exit-sequence");
        for(Reg reg:List.of(index,best,sequence))b.literal(reg,0);
        Label loop=b.label("cleanup-exit-scan"),next=b.label("cleanup-exit-next"),done=b.label("cleanup-exit-selected-row");
        b.mark(loop);b.branchZero(ult(b,index,entries.used()),done);Reg row=row(b,entries,index,unknown);
        b.branchZero(eq(b,get(b,row,"frame_scope"),frame.frameScope()),next);
        Reg ordinal=get(b,row,"registration_sequence");nonzero(b,ordinal,unknown);atMost(b,ordinal,ceiling,unknown);
        b.branchZero(eq(b,get(b,row,"handler_scope"),scope.handlerScope()),next);b.branchZero(not(b,ult(b,cursor,ordinal)),next);
        require(b,not(b,eq(b,sequence,ordinal)),unknown);
        b.branchZero(ult(b,sequence,ordinal),next);b.move(sequence,ordinal);b.move(best,row);
        b.mark(next);b.move(index,add(b,index,b.literal(1)));b.jump(loop);b.mark(done);return best;
    }
    private static void executeScope(R8WordBuilder b,InternalExit x,Scope scope){
        Runtime runtime=x.runtime;ExitRequest request=x.request;Flow f=x.flow;Frame frame=f.frame;Environment env=request.environment();
        Reg cursor=b.fresh("cleanup-exit-cursor");b.move(cursor,x.plan.registrationCeiling());
        Label loop=b.label("cleanup-exit-next-entry"),scopeDone=b.label("cleanup-exit-scope-settled");b.mark(loop);
        b.literal(f.entry,0);b.literal(f.generation,0);acquire(b,f.gate);
        if(scope.handlerId()==null)constant(b,scope.handlerScope(),0,f.lockedUnknown);else identityText(b,f.directory,scope.handlerScope(),"SCOPE",scope.handlerId(),f.lockedUnknown);
        Reg row=nextExitEntry(b,f.directory,frame,scope,x.plan.registrationCeiling(),cursor,f.lockedUnknown);
        Label noEntry=b.label("cleanup-exit-no-entry"),closed=b.label("cleanup-exit-closed-entry"),failed=b.label("cleanup-exit-known-failure"),registered=b.label("cleanup-exit-registered");
        b.branchZero(row,noEntry);Reg ordinal=get(b,row,"registration_sequence");b.move(cursor,sub(b,ordinal,b.literal(1)));
        Reg state=get(b,row,"state");Key key=key(b,row);
        b.branchZero(eq(b,state,b.literal(state("REGISTERED"))),closed);b.jump(registered);
        b.mark(closed);b.branchZero(eq(b,state,b.literal(state("FAILED"))),failed);
        Reg knownFailure=get(b,row,"observation_id");nonzero(b,knownFailure,f.lockedUnknown);b.move(x.secondary,knownFailure);release(b,f.gate);b.jump(loop);
        b.mark(failed);Label safe=b.label("cleanup-exit-already-terminal");
        b.branchZero(not(b,or(b,eq(b,state,b.literal(state("COMPLETED"))),eq(b,state,b.literal(state("DISARMED"))))),safe);
        f.remember(key);b.jump(f.lockedUnknown);b.mark(safe);release(b,f.gate);b.jump(loop);
        b.mark(registered);armed(b,row,f.lockedDenied,f.lockedUnknown);
        Reg resource=resource(b,f.directory,row,f.lockedUnknown);Capture captured=runtime.captureLocked(b,env,frame,key,row,resource,f.lockedDenied,f.lockedUnknown);
        capture(b,frame,row,resource,captured,f.lockedUnknown);runtime.checkCapturedOwnerLocked(b,env,frame,captured,f.directory,resource,f.lockedDenied,f.lockedUnknown);
        // A known earlier cleanup failure only permits actual independent, authorized remaining work.
        Label independent=b.label("cleanup-exit-no-prior-failure");b.branchZero(x.secondary,independent);
        nonzero(b,runtime.independentAfterFailureLocked(b,request,frame,x.secondary,captured,f.lockedDenied,f.lockedUnknown),f.lockedUnknown);b.mark(independent);
        require(b,not(b,eq(b,captured.conditions(),zero(b))),f.lockedUnknown);constant(b,and(b,captured.conditions(),b.literal(~15L)),0,f.lockedUnknown);
        Label matching=b.label("cleanup-exit-applicable");b.branchZero(eq(b,and(b,captured.conditions(),b.literal(exitMask(request.cause()))),zero(b)),matching);
        Reg disarmed=disarmLocked(b,runtime,env,frame,row,captured,f,"exit-condition-not-selected/"+request.cause().name());
        f.rememberObservation(disarmed);release(b,f.gate);nonzero(b,runtime.recordAutomatic(b,request,frame,captured,b.literal(1),disarmed,zero(b)),f.unknown);b.jump(loop);
        b.mark(matching);release(b,f.gate);
        invokeRegistered(b,f,captured,(prepared,observed,settled,reservation,status,unknown)->{
            Reg retained=runtime.recordAutomatic(b,request,frame,captured,observed.tag(),settled.observation(),observed.packet());nonzero(b,retained,unknown);
            releaseCallback(b,f,reservation,settled,status,unknown);
            Label known=b.label("cleanup-exit-known-return");b.branchZero(eq(b,observed.tag(),b.literal(5)),known);b.jump(f.unknown);b.mark(known);
            Label normal=b.label("cleanup-exit-normal-return");b.branchZero(observed.tag(),normal);b.move(x.secondary,retained);b.mark(normal);b.jump(loop);
        });
        b.mark(noEntry);release(b,f.gate);b.jump(scopeDone);b.mark(scopeDone);
    }
    private record InternalExit(Runtime runtime,ExitRequest request,ExitPlan plan,Flow flow,Reg secondary){}
    /** The function-exit consumer supplies the actual semantic primary cause and already resolved exited handler scopes. */
    static ExitResult emitExit(R8WordBuilder b,Runtime runtime,R8NativeProtectedCalls calls,ExitRequest request,Label callerUnknown){
        BoundProvider provider=Objects.requireNonNull(runtime.provider());Environment env=request.environment();
        Label preBlocked=b.label("cleanup-exit-preblocked"),preUnknown=b.label("cleanup-exit-preunknown"),denied=b.label("cleanup-exit-unstarted"),unknown=b.label("cleanup-exit-unknown"),done=b.label("cleanup-exit-result");
        IdentityCurrent current=R8NativeActorLowering.cleanupIdentity(b,env.context(),preUnknown);ExitPlan plan=runtime.admitExit(b,request,current,preBlocked,preUnknown);
        exitRequest(request,provider,plan);Frame frame=plan.frame();nonzero(b,plan.proof(),preUnknown);
        Reg directory=directory(b,env.context(),preUnknown),gate=directoryLock(b,directory);Flow f=new Flow(b,runtime,calls,env,frame,directory,gate,denied,unknown,done);
        Reg secondary=b.fresh("cleanup-exit-secondary-failure");b.literal(secondary,0);acquire(b,gate);checkFrame(b,env,current,frame,directory,f.lockedUnknown);release(b,gate);
        InternalExit x=new InternalExit(runtime,request,plan,f,secondary);
        for(Scope scope:plan.scopes()){
            if(env.graph().type(HANDLE)!=null)executeScope(b,x,scope);
            else{acquire(b,gate);if(scope.handlerId()==null)constant(b,scope.handlerScope(),0,f.lockedUnknown);else identityText(b,directory,scope.handlerScope(),"SCOPE",scope.handlerId(),f.lockedUnknown);constant(b,nextExitEntry(b,directory,frame,scope,plan.registrationCeiling(),plan.registrationCeiling(),f.lockedUnknown),0,f.lockedUnknown);release(b,gate);}
        }
        Reg closure=runtime.observeExitClosure(b,request,plan,secondary,unknown);nonzero(b,closure,unknown);f.rememberObservation(closure);
        Reg knownFailure=not(b,eq(b,secondary,zero(b)));b.move(f.status,knownFailure);b.jump(done);
        f.emitLockedFailures();b.mark(denied);Reg stopped=runtime.notStarted(b,env,frame,f.entry,f.generation,f.semanticRejected);nonzero(b,stopped,unknown);f.rememberObservation(stopped);b.literal(f.status,3);b.jump(done);
        b.mark(unknown);f.recordUnknown();b.jump(done);
        b.mark(preBlocked);b.literal(f.status,3);b.literal(f.observation,0);b.literal(secondary,0);b.jump(done);
        b.mark(preUnknown);b.jump(callerUnknown);b.mark(done);return new ExitResult(f.status,f.observation,secondary);
    }
}
