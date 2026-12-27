package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8ResultTypes.BoundaryBinding;
import aic.R8ResultTypes.Context;
import aic.R8SemanticValidation.Check;
import aic.R8SemanticValidation.DomainArtifact;
import aic.R8SymbolCodec.RecordValue;
import aic.R8SymbolCodec.Value;
import aic.R8TypedCore.*;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/** Exact D09 call, callable identity, return, cleanup and foreign-boundary validation. */
final class R8AbiDomain implements R8SemanticValidation.DomainVerifier,R8ResultTypes.BoundaryResolver {
    private static final String ROWS="DP09_FinalOpcodeContractDelta.jsonl",CONTRACT="DP09_FinalCallFrameUnwindContract.jsonl";
    private static final Set<String> CALLS=Set.of("call.direct","call.indirect","call.foreign","invoke");
    private static final Set<String> KNOWN=Set.of("call.direct","call.foreign","call.indirect","cleanup.disarm","cleanup.execute","cleanup.register",
            "error.return","exception.landing_pad","exception.raise","function.address","function.declare","invoke","param.bind","resume","ret");
    private final R8EvidenceStore store;
    private final String prefix;
    private final R8ForeignBinding foreigners;
    private final R8SemanticValidation.DomainVerifier remaining;
    private final R8ResultTypes.BoundaryResolver remainingResults;
    private final Map<String,ContentRef> contracts=new LinkedHashMap<>();
    private final Map<List<String>,R8ForeignBinding.Verified> calls=new LinkedHashMap<>();
    private final Map<String,R8ForeignBinding.Verified> imports=new LinkedHashMap<>();
    private final Set<List<String>> verifiedNodes=new LinkedHashSet<>();
    private static final class Registry {
        final Map<String,Map<String,Object>> rows=new LinkedHashMap<>();
        Registry(){
            for(Map<String,Object> row:R8Product.current().linesAsset(ROWS))if(rows.putIfAbsent(Json.text(row.get("op_id")),row)!=null)
                throw invalid("Duplicate adopted D09 row");
            if(!rows.keySet().equals(KNOWN))throw invalid("Adopted D09 row population differs");
        }
    }
    private static final class Holder{static final Registry REGISTRY=new Registry();}
    R8AbiDomain(R8EvidenceStore store,String prefix,R8ForeignBinding.Authority foreignAuthority,R8SemanticValidation.DomainVerifier remaining,
                R8ResultTypes.BoundaryResolver remainingResults){
        this.store=Objects.requireNonNull(store);this.prefix=Objects.requireNonNull(prefix);
        this.foreigners=new R8ForeignBinding(store,foreignAuthority,store::checkpointGuarded);this.remaining=remaining;this.remainingResults=remainingResults;
    }
    private static AicException invalid(String message){return new AicException("E_ABI",message);}
    private static AicException blocked(String message){return new AicException("E_ENFORCEMENT_UNAVAILABLE",message);}
    private static void require(boolean condition,String message){if(!condition)throw invalid(message);}
    private static RecordValue attr(Node n,String name){return R8TypedCore.record(n.attributes().field(name));}
    private static String attrId(Node n,String name){
        Value actual=R8SymbolCodec.content(n.attributes().field(name));
        if(actual instanceof RecordValue record)return R8TypedCore.text(record,"id");
        return R8TypedCore.text(actual);
    }
    private static String refId(Value input){return R8TypedCore.text(R8TypedCore.record(input),"id");}
    private static Type operand(Function function,Node node,int slot){
        ValueDef value=function.value(refId(node.operands().get(slot)));if(value==null)throw invalid("Actual call operand lacks resolved SSA identity");
        return value.type();
    }
    private static Signature signature(Graph graph,Node node,String attribute,R8SymbolJson.Checkpoint checkpoint){
        Signature signature=graph.signatures().get(attrId(node,attribute));if(signature==null)throw invalid("Exact SignatureId is absent");
        Value raw=node.attributes().field(attribute);
        R8ForeignBinding.checkSignatureRef(signature,R8NumericDomain.wireValue(raw),checkpoint);return signature;
    }
    private static Signature callee(Graph graph,Function function,Node node){
        RecordValue ref=R8TypedCore.record(node.operands().get(0));String kind=R8TypedCore.text(ref,"kind"),id=R8TypedCore.text(ref,"id");
        return switch(kind){
            case "FUNCTION","IMPORT"->R8ForeignBinding.internalSignature(graph,id);
            case "VALUE"->{Type type=operand(function,node,0);yield type.kind()==TypeKind.FUNCTION_REF&&"DP09-PRIVATE-CALL".equals(type.field("abi"))?graph.signatures().get(type.field("signature")):null;}
            default->null;
        };
    }
    private static RecordValue unwind(Signature signature){return R8TypedCore.record(signature.syntax().field("unwind_policy"));}
    private static boolean voidResult(Signature signature){return signature.resultType()==null||signature.resultType().isVoid();}
    private static void equivalent(Signature expected,Signature actual,R8SymbolJson.Checkpoint checkpoint){
        require(actual!=null&&expected.id().equals(actual.id())&&R8ForeignBinding.signatureHash(expected,checkpoint).equals(R8ForeignBinding.signatureHash(actual,checkpoint)),"Exact callable signature declaration differs");
    }
    private static boolean internal(Signature signature){return "DP09-PRIVATE-CALL".equals(signature.abi())&&signature.abi().equals(signature.callingConvention());}
    private static void validateFunctionAddress(Graph graph,Node node,R8SymbolJson.Checkpoint checkpoint){
        Signature signature=signature(graph,node,"signature",checkpoint);Signature addressed=R8ForeignBinding.internalSignature(graph,attrId(node,"function_id"));
        equivalent(signature,addressed,checkpoint);require(internal(signature),"function.address requires private AIC-compatible code identity");
        Type result=node.resultType();require(result!=null&&result.kind()==TypeKind.FUNCTION_REF&&result.field("signature").equals(signature.id())&&
                result.field("abi").equals(signature.abi())&&attrId(node,"abi").equals(signature.abi()),"Function address exact nominal signature/ABI differs");
    }
    private void validateCall(Graph graph,Function function,Node node,R8SymbolJson.Checkpoint checkpoint){
        String op=node.opId();
        if(op.equals("call.foreign")){
            R8ForeignBinding.Request request=R8ForeignBinding.request(graph,function,node,checkpoint);
            R8CoreControl.validateArguments(request.signature(),R8TypedCore.seq(node.operands().get(1)),function.values(),node);
            validatePromotions(graph,request.signature(),checkpoint);
            R8ForeignBinding.Verified actual=foreigners.resolve(request);
            R8ForeignBinding.Verified previous=imports.putIfAbsent(request.imported().id(),actual);
            if(previous!=null&&!previous.ref().equals(actual.ref()))throw invalid("Conflicting or repeated foreign binding registration for exact import");
            calls.put(List.of(function.id(),node.id()),actual);return;
        }
        Signature expected=signature(graph,node,op.equals("call.indirect")?"expected_signature":"signature",checkpoint);
        Signature actual=callee(graph,function,node);equivalent(expected,actual,checkpoint);
        require(internal(expected),"Private call/invoke requires AIC-compatible private ABI");
        R8CoreControl.validateArguments(expected,R8TypedCore.seq(node.operands().get(1)),function.values(),node);
        if(!op.equals("invoke")){
            require(function.signature().effects().containsAll(expected.effects())&&function.effects().containsAll(expected.effects())&&
                    R8TypedCore.set(node.attributes(),"effects").equals(expected.effects()),"Private call effect set differs from declared callee or caller");
            validateOrdinaryEscape(function,node,expected);
            require(voidResult(expected)?node.resultType()==null:expected.resultType().equals(node.resultType()),"Call result exact Signature TypeId differs");
        }else{
            require(node.resultType()==null&&function.effects().containsAll(expected.effects())&&function.signature().effects().containsAll(expected.effects()),"invoke exact effect/edge contract differs");
        }
    }
    private static void validateOrdinaryEscape(Function caller,Node node,Signature callee){
        Set<String> escaping=R8TypedCore.set(unwind(callee),"escaping_exception_types");
        if(escaping.isEmpty())return;
        require(R8TypedCore.set(unwind(caller.signature()),"escaping_exception_types").containsAll(escaping),"Direct/indirect call has undeclared escaping exception");
        RecordValue attributes=R8TypedCore.record(caller.syntax().field("attributes"));
        for(RecordValue scope:R8TypedCore.records(attributes,"handler_scopes")){
            if(!R8TypedCore.set(scope,"protected_block_ids").contains(node.blockId()))continue;
            for(RecordValue handler:R8TypedCore.records(scope,"handlers"))
                if(escaping.contains(R8TypedCore.text(handler,"exception_type")))throw invalid("Call requiring an actual local handler edge must use invoke");
        }
    }
    private static void validatePromotions(Graph graph,Signature signature,R8SymbolJson.Checkpoint checkpoint){
        RecordValue policy=R8TypedCore.record(signature.syntax().field("variadic_policy"));
        String mode=R8TypedCore.text(policy,"kind");if(mode.equals("FIXED"))return;
        Set<String> extras=R8TypedCore.set(policy,"extra_types");
        if(mode.equals("C_ABI_VARIADIC")){
            Map<String,RecordValue> rules=new LinkedHashMap<>();
            for(RecordValue rule:R8TypedCore.records(policy,"default_promotion_rules")){
                checkpoint.check();String source=R8TypedCore.text(rule,"source_type"),target=R8TypedCore.text(rule,"promoted_type");
                Type from=graph.type(source),to=graph.type(target);
                require(extras.contains(source)&&from!=null&&to!=null&&rules.putIfAbsent(source,rule)==null,"Variadic promotion source/type absent or repeated");
                String conversion=R8TypedCore.text(rule,"conversion");
                boolean compatible=switch(conversion){
                    case "FLOAT_WIDEN"->from.kind()==TypeKind.FLOAT&&to.kind()==TypeKind.FLOAT&&from.width()==32&&to.width()==64;
                    case "SIGN_EXTEND"->from.kind()==TypeKind.INT&&from.signed()&&to.kind()==TypeKind.INT&&to.signed()&&to.width()>from.width();
                    case "ZERO_EXTEND"->(from.kind()==TypeKind.BOOL||from.kind()==TypeKind.INT&&!from.signed())&&to.kind()==TypeKind.INT&&to.width()> (from.kind()==TypeKind.BOOL?1:from.width());
                    case "INTEGER_VALUE_PRESERVING"->from.kind()==TypeKind.BOOL&&to.kind()==TypeKind.INT||
                            from.kind()==TypeKind.INT&&to.kind()==TypeKind.INT&&((from.signed()==to.signed()&&to.width()>=from.width())||(!from.signed()&&to.signed()&&to.width()>from.width()));
                    default->false;
                };
                require(compatible,"Declared native variadic promotion is not value preserving");
            }
            for(String id:extras){
                Type type=graph.type(id);require(type!=null&&!type.isVoid(),"Unknown variadic extra TypeRef");
                String expected=type.kind()==TypeKind.BOOL||type.kind()==TypeKind.INT&&type.width()<32?"i32":type.kind()==TypeKind.FLOAT&&type.width()==32?"f64":null;
                if(expected!=null){
                    RecordValue rule=rules.get(id);
                    require(rule!=null&&expected.equals(R8TypedCore.text(rule,"promoted_type")),"Required C default promotion must be declared explicitly");
                }
            }
        }
        RecordValue binding=R8TypedCore.record(policy.field("callee_binding"));
        if(!R8TypedCore.text(binding,"kind").equals("IMPORT_ONLY")){
            Type element=graph.type(R8TypedCore.text(binding,"element_variant_type")),pack=graph.type(R8TypedCore.text(binding,"pack_type"));
            require(element!=null&&element.kind()==TypeKind.VARIANT&&pack!=null&&!pack.isVoid(),"Variadic callee has no exact typed pack and element carrier");
            Set<String> allowed=new LinkedHashSet<>(extras);
            if(mode.equals("C_ABI_VARIADIC"))for(RecordValue rule:R8TypedCore.records(policy,"default_promotion_rules")){
                allowed.remove(R8TypedCore.text(rule,"source_type"));allowed.add(R8TypedCore.text(rule,"promoted_type"));
            }
            Set<String> carriers=new LinkedHashSet<>();for(Component component:element.components())if(component.typeId()!=null)carriers.add(component.typeId());
            require(carriers.containsAll(allowed),"Variadic element carrier lacks an allowed exact type");
        }
    }
    private static String cleanupToken(){return R8ResultTypes.helperId("CleanupEntryHandle",List.of());}
    private static Signature cleanupSignature(Graph graph,Node node,R8SymbolJson.Checkpoint checkpoint){
        Signature signature=signature(graph,node,"signature",checkpoint);
        require(internal(signature)&&signature.parameters().size()==1&&"FIXED".equals(R8TypedCore.text(R8TypedCore.record(signature.syntax().field("variadic_policy")),"kind")),
                "Cleanup requires exact private fixed signature with one resource argument");
        Type result=signature.resultType();
        if(result!=null&&result.linear()){
            RecordValue retError=R8TypedCore.record(unwind(signature).field("return_error"));
            if("NONE".equals(R8TypedCore.text(retError,"kind")))throw invalid("Cleanup would discard a linear normal return");
            BigInteger errorTag=new BigInteger(R8TypedCore.text(retError,"error_tag"));
            for(Component component:result.components())if(!errorTag.equals(component.tag())&&component.typeId()!=null)
                require(!graph.type(component.typeId()).linear(),"Cleanup would discard a linear normal variant result");
        }
        return signature;
    }
    private static void validateCleanup(Graph graph,Function function,Node node,R8SymbolJson.Checkpoint checkpoint){
        switch(node.opId()){
            case "cleanup.register"->{
                Signature signature=cleanupSignature(graph,node,checkpoint);Type resource=operand(function,node,0),callee=operand(function,node,1);
                require(resource.equals(signature.parameters().get(0).type())&&callee.kind()==TypeKind.FUNCTION_REF&&
                        signature.id().equals(callee.field("signature"))&&signature.abi().equals(callee.field("abi")),"Cleanup resource/callee exact type differs");
                require(function.effects().containsAll(signature.effects())&&function.signature().effects().containsAll(signature.effects()),"Cleanup effects exceed enclosing function");
                require(node.resultType()!=null&&cleanupToken().equals(node.resultType().id()),"Cleanup registration result lacks exact scoped token TypeId");
            }
            case "cleanup.disarm"->require(cleanupToken().equals(operand(function,node,0).id())&&node.resultType()==null,"Cleanup disarm requires exact entry token");
            case "cleanup.execute"->{
                Signature signature=cleanupSignature(graph,node,checkpoint);
                require(cleanupToken().equals(operand(function,node,0).id()),"Cleanup execute requires exact entry token");
                require(function.effects().containsAll(signature.effects())&&function.signature().effects().containsAll(signature.effects()),"Cleanup effects exceed enclosing function");
                List<String> arguments=cleanupOutcome(graph,signature);String id=R8ResultTypes.helperId("CleanupOutcomeTyped",arguments);
                require(node.resultType()!=null&&id.equals(node.resultType().id()),"Cleanup result exact typed outcome differs");
            }
            default->throw invalid("Unknown cleanup operation");
        }
    }
    private static List<String> cleanupOutcome(Graph graph,Signature signature){
        RecordValue policy=unwind(signature),returnError=R8TypedCore.record(policy.field("return_error"));
        String e="NONE".equals(R8TypedCore.text(returnError,"kind"))?"NONE":R8TypedCore.text(returnError,"payload_type");
        Set<String> exceptions=R8TypedCore.set(policy,"escaping_exception_types");String x="NONE";
        if(exceptions.size()==1)x=exceptions.iterator().next();
        else if(exceptions.size()>1){
            RecordValue delivery=R8TypedCore.record(policy.field("invoke_error_payload"));
            require("TAGGED_OUTCOME".equals(R8TypedCore.text(delivery,"kind")),"Multiple cleanup exception types need exact declared variant carrier");
            x=R8TypedCore.text(delivery,"carrier_variant_type");Type carrier=graph.type(x);
            require(carrier!=null&&carrier.kind()==TypeKind.VARIANT,"Cleanup multi-exception carrier is undeclared");
            Set<String> mapped=new LinkedHashSet<>();for(RecordValue item:R8TypedCore.records(delivery,"cases"))if("TYPED_EXCEPTION".equals(R8TypedCore.text(item,"cause")))mapped.add(R8TypedCore.text(item,"payload_type"));
            require(mapped.equals(exceptions),"Cleanup multi-exception carrier differs from signature");
        }
        return List.of(e,x);
    }
    private static void validateUnwind(Graph graph,Signature signature){
        RecordValue policy=unwind(signature),delivery=R8TypedCore.record(policy.field("invoke_error_payload")),error=R8TypedCore.record(policy.field("return_error"));
        String kind=R8TypedCore.text(delivery,"kind");Set<String> escaping=R8TypedCore.set(policy,"escaping_exception_types");
        boolean returnErrorEdge=!"NONE".equals(R8TypedCore.text(error,"kind"))&&"ERROR_EDGE".equals(R8TypedCore.text(error,"invoke_delivery"));
        switch(kind){
            case "NONE"->{}
            case "RETURN_ERROR"->require(returnErrorEdge&&escaping.isEmpty()&&R8TypedCore.text(error,"payload_type").equals(R8TypedCore.text(delivery,"payload_type")),
                    "ReturnError invoke delivery differs from declared payload or escaping exceptions");
            case "TYPED_EXCEPTION"->require(!returnErrorEdge&&escaping.equals(Set.of(R8TypedCore.text(delivery,"payload_type"))),"Typed exception invoke delivery differs from declared escaping exception set");
            case "TAGGED_OUTCOME"->{
                Type carrier=graph.type(R8TypedCore.text(delivery,"carrier_variant_type"));
                require(carrier!=null&&carrier.kind()==TypeKind.VARIANT,"Invoke error carrier must be exact declared variant");
                Set<BigInteger> tags=new LinkedHashSet<>();Set<String> exceptions=new LinkedHashSet<>();int returns=0;
                for(RecordValue item:R8TypedCore.records(delivery,"cases")){
                    BigInteger tag=new BigInteger(R8TypedCore.text(item,"tag"));String payload=R8TypedCore.text(item,"payload_type");
                    require(tags.add(tag)&&carrier.components().stream().anyMatch(c->tag.equals(c.tag())&&payload.equals(c.typeId())),"Invoke error variant tag/payload not exact declared alternative");
                    if("RETURN_ERROR".equals(R8TypedCore.text(item,"cause"))){
                        returns++;require(returnErrorEdge&&R8TypedCore.text(error,"payload_type").equals(payload),"Unexpected tagged ReturnError payload");
                    }else require(escaping.contains(payload)&&exceptions.add(payload),"Unexpected or duplicate tagged exception type");
                }
                require(exceptions.equals(escaping)&&returns==(returnErrorEdge?1:0),"Invoke tagged cause coverage differs");
            }
            default->throw invalid("Unknown invoke error delivery");
        }
    }
    private static void validateExit(Graph graph,Function function,Node node){
        Signature signature=function.signature();RecordValue policy=unwind(signature);
        switch(node.opId()){
            case "ret"->{
                Value raw=R8TypedCore.option(node.operands().get(0));Type result=signature.resultType();
                require(voidResult(signature)==(raw==null),"Return operand presence differs from declared signature");
                RecordValue attributes=R8TypedCore.record(function.syntax().field("attributes")),resultPolicy=R8TypedCore.record(attributes.field("result_policy"));
                String kind=R8TypedCore.text(resultPolicy,"kind");
                if(raw==null){require(kind.equals("VOID"),"Void return policy differs");return;}
                ValueDef actual=function.value(refId(raw));require(actual!=null&&result.equals(actual.type()),"Return exact declared TypeId differs");
                switch(kind){
                    case "COPY"->require(result.copyable(),"Return COPY type is not copyable");
                    case "MOVE"->require(result.movable(),"Return MOVE type is not movable");
                    case "RETURN_BORROW","RETURN_SYNC_REFERENCE"->{
                        require(result.kind()==TypeKind.REFERENCE,"Returned borrow/sync policy requires exact reference type");
                        String source=R8TypedCore.text(resultPolicy,"source_id");
                        switch(R8TypedCore.text(resultPolicy,"source_kind")){
                            case "PARAMETER"->require(signature.parameters().stream().anyMatch(p->p.id().equals(source)),"Returned reference parameter source absent");
                            case "GLOBAL"->require(graph.globals().containsKey(source),"Returned reference global source absent");
                            case "REGISTERED_REGION"->{/* Actual region lifetime and capability verified before transfer. */}
                            default->throw invalid("Unknown return borrow source");
                        }
                    }
                    default->throw invalid("Nonvoid return requires declared ownership policy");
                }
            }
            case "error.return"->{
                RecordValue retError=R8TypedCore.record(policy.field("return_error"));
                require(!"NONE".equals(R8TypedCore.text(retError,"kind"))&&signature.resultType()!=null&&signature.resultType().id().equals(attrId(node,"result_type"))&&
                        operand(function,node,0).id().equals(R8TypedCore.text(retError,"payload_type")),"ReturnError signature/result/payload differs");
            }
            case "exception.landing_pad"->{
                List<String> incoming=function.predecessors().get(node.blockId());require(node.ordinal()==0&&incoming.size()==1,"Landing pad lacks unique actual exception edge");
                Edge edge=function.edges().get(incoming.get(0));
                require(edge!=null&&edge.payloadKind()==PayloadKind.EXCEPTION&&edge.payloadType()!=null&&edge.payloadType().equals(node.resultType())&&
                        edge.payloadType().id().equals(attrId(node,"handler_type")),"Landing pad exact exception packet type differs");
            }
            case "exception.raise"->require(operand(function,node,0).id().equals(attrId(node,"exception_type")),"Raised exception exact TypeId differs");
            case "resume"->require(operand(function,node,0)!=null,"Resume lacks exact declared active exception payload type");
            default->throw invalid("Unknown D09 control transfer");
        }
    }
    private void validate(Graph graph,Function function,R8OpcodeValidator.BoundNode bound,R8SymbolJson.Checkpoint checkpoint){
        Node node=bound.node();String op=node.opId();if(!Holder.REGISTRY.rows.containsKey(op))throw invalid("Unknown adopted D09 operation "+op);
        try{
            if(CALLS.contains(op)){validateCall(graph,function,node,checkpoint);return;}
            if(op.equals("function.address")){validateFunctionAddress(graph,node,checkpoint);return;}
            if(op.startsWith("cleanup.")){validateCleanup(graph,function,node,checkpoint);return;}
            if(Set.of("ret","error.return","exception.raise","resume","exception.landing_pad").contains(op)){validateExit(graph,function,node);return;}
            if(op.equals("param.bind")||op.equals("function.declare")){validateUnwind(graph,function.signature());return;}
            throw invalid("Unbound D09 static operation "+op);
        }catch(AicException failure){throw R8TypedCore.error(failure.code(),"ABI_DOMAIN",node,node.syntax(),failure.getMessage());}
    }
    private ContentRef contract(String id){
        ContentRef ref=contracts.get(id);
        if(ref==null){ref=store.putBytes(prefix+"-abi-contract-"+contracts.size(),"application/json",R8Product.current().exactRowAsset(CONTRACT,"id",id));contracts.put(id,ref);}
        return ref;
    }
    private Map<String,Object> guard(Graph graph,Function function,R8OpcodeValidator.BoundNode bound,String id,String domain,String precedes,String outcome){
        Node node=bound.node();return Json.obj("node",R8SemanticValidation.entity(graph.moduleId(),function.id(),node.blockId(),node.phi()?"PHI":node.terminator()?"TERMINATOR":"INSTRUCTION",node.id()),
                "validator_id",bound.validatorId(),"transition_id",bound.transitionId(),"guard_id","G.abi."+id,"contract_ref",contract(id).wire(),"domain",domain,"precedes",precedes,"failure_class",outcome);
    }
    @Override public Check verify(Graph graph,Function function,R8OpcodeValidator.BoundNode node,R8OpcodeValidator.DomainRequirement requirement,R8SymbolJson.Checkpoint checkpoint){
        List<Map<String,Object>> guards=new ArrayList<>();String op=node.node().opId();
        if(requirement.owners().contains("DP09")&&verifiedNodes.add(List.of(function.id(),node.node().id()))){
            validate(graph,function,node,checkpoint);
            if(CALLS.contains(op)){
                boolean foreign=op.equals("call.foreign");guards.add(guard(graph,function,node,foreign?"DP09-FOREIGN-BRIDGE":"DP09-PRIVATE-CALL","ABI",foreign?"BEFORE_EXTERNAL_START":"BEFORE_SEMANTIC_OPERATION",foreign?"BLOCKED_OR_DENIED":"TYPED_TRAP"));
                guards.add(guard(graph,function,node,"DP09-RECURSION-TAILCALL","RESOURCE","BEFORE_SEMANTIC_OPERATION","LIMIT_OR_TIMEOUT"));
            }else if(op.startsWith("cleanup."))guards.add(guard(graph,function,node,"DP09-CLEANUP-OWNERSHIP","OWNERSHIP","BEFORE_OWNERSHIP_COMMIT","TYPED_TRAP"));
            else if(Set.of("ret","error.return","exception.raise","resume","exception.landing_pad").contains(op))guards.add(guard(graph,function,node,"DP09-CALL-RESULTS","CONTROL","BEFORE_SEMANTIC_OPERATION","TYPED_TRAP"));
        }
        if(requirement.owners().stream().anyMatch(id->!Set.of("DP05","DP06","DP07","DP08","DP09").contains(id))){
            if(remaining==null)throw blocked("Actual other static domain verifier unavailable");
            Check other=remaining.verify(graph,function,node,requirement,checkpoint);
            if(other==null||!other.artifacts().isEmpty())throw blocked("Actual other static domain guard occurrence unavailable");
            guards.addAll(other.guards());return new Check(guards,List.of(),other.failure());
        }
        return new Check(guards);
    }
    @Override public Check verifyConstant(Graph graph,ConstantGraph constant,R8OpcodeValidator.BoundNode node,R8OpcodeValidator.DomainRequirement requirement,R8SymbolJson.Checkpoint checkpoint){
        if(requirement.owners().contains("DP09"))throw R8TypedCore.error("E_TYPE","IMPURE_CALL_CONSTANT",node.node(),node.node().syntax(),"Private/foreign runtime operations cannot execute inside pure constant expression");
        if(remaining==null)throw blocked("Actual remaining constant-domain verifier unavailable");
        return remaining.verifyConstant(graph,constant,node,requirement,checkpoint);
    }
    @Override public Check verifyDeclarations(Graph graph,R8OpcodeValidator.BoundGraph bound,List<R8NumericDomain.Binding> numeric,
                                               R8FormatCodec.Structural candidate,Map<String,Object> target,ContentRef resource,R8Budget budget,R8SymbolJson.Checkpoint checkpoint){
        if(bound.graph()!=graph)throw invalid("ABI declaration graph differs from actual bound graph");
        for(Signature signature:graph.signatures().values()){
            checkpoint.check();validateUnwind(graph,signature);validatePromotions(graph,signature,checkpoint);
        }
        for(var function:bound.functions())for(var node:function.nodes()){
            checkpoint.check();
            if(Json.array(node.row().get("consumer_domain_owners")).contains("DP09")&&!verifiedNodes.contains(List.of(function.function().id(),node.node().id())))
                throw blocked("Actual D09 static verification occurrence absent: "+node.node().id());
        }
        List<DomainArtifact> artifacts=new ArrayList<>();
        for(var entry:imports.entrySet()){
            R8ForeignBinding.Verified binding=entry.getValue();
            require(target.equals(binding.document().get("target_profile_ref")),"Foreign binding does not match exact selected target profile");
            Set<ContentRef> parents=new LinkedHashSet<>(binding.evidence());
            calls.values().stream().filter(c->entry.getKey().equals(c.request().imported().id())).forEach(c->parents.addAll(c.evidence()));
            parents.remove(binding.ref());
            R8ForeignBinding.verifyEvidenceParents(binding.document(),List.copyOf(parents));
            artifacts.add(new DomainArtifact("FOREIGN_BINDING",entry.getKey(),binding.ref(),List.copyOf(parents)));
        }
        if(remaining==null)throw blocked("Actual module/effect/concurrency declaration verifier unavailable");
        Check other=remaining.verifyDeclarations(graph,bound,numeric,candidate,target,resource,budget,checkpoint);
        if(other==null)throw blocked("Actual remaining declaration check absent");
        artifacts.addAll(other.artifacts());return new Check(other.guards(),artifacts,other.failure());
    }
    @Override public Check verifyFlow(Graph graph,R8OpcodeValidator.BoundGraph bound,R8SymbolJson.Checkpoint checkpoint){
        if(remaining==null)throw blocked("Actual module/concurrency flow verifier unavailable");
        return remaining.verifyFlow(graph,bound,checkpoint);
    }
    @Override public Set<String> effectClosure(Graph graph,Function function,R8OpcodeValidator.BoundNode node,R8SymbolJson.Checkpoint checkpoint){
        if(remaining==null)throw blocked("Actual service effect closure verifier unavailable");
        return remaining.effectClosure(graph,function,node,checkpoint);
    }
    R8ForeignBinding.Verified foreignBinding(R8SemanticValidation.Accepted accepted,String function,String node){
        R8ForeignBinding.Verified binding=calls.get(List.of(function,node));
        if(binding==null||binding.request().graph()!=accepted.graph())throw invalid("Actual accepted foreign binding unavailable");
        return binding;
    }
    @Override public BoundaryBinding resolve(Context actual,String kind,Map<String,Object> rule){
        Graph graph=actual.graph();Function function=actual.function();Node node=actual.node().node();
        if(kind.equals("EffectOutcome")&&node.opId().equals("call.foreign")){
            R8ForeignBinding.Verified binding=calls.get(List.of(function.id(),node.id()));
            if(binding==null||binding.request().graph()!=graph)throw blocked("Actual foreign resolved result binding unavailable");
            String t=binding.resultType(),e=R8ResultTypes.helperId("ForeignError",List.of()),p=binding.partialType(),d=binding.effectDomain();
            Map<String,String> parameters=Map.of("T",t,"E",e,"P",p,"D",d);String result=R8ResultTypes.helperId("EffectOutcome",List.of(t,e,p,d));
            if(remainingResults==null)throw blocked("Actual D10 foreign service binding unavailable");
            BoundaryBinding service=remainingResults.resolve(actual,kind,rule);
            if(service==null||!service.parameters().equals(parameters)||!service.typeId().equals(result))throw invalid("D09 foreign binding and actual D10 service result differ");
            return service;
        }
        if(kind.equals("CleanupOutcomeTyped")&&node.opId().equals("cleanup.execute")){
            Signature signature=cleanupSignature(graph,node,store::checkpointGuarded);List<String> args=cleanupOutcome(graph,signature);
            return new BoundaryBinding(R8ResultTypes.helperId(kind,args),Map.of("E",args.get(0),"X",args.get(1)),"DP09-CLEANUP-OWNERSHIP");
        }
        if(kind.equals("exception_payload")&&node.opId().equals("exception.landing_pad")){
            validateExit(graph,function,node);Edge edge=function.edges().get(function.predecessors().get(node.blockId()).get(0));
            return new BoundaryBinding(edge.payloadType().id(),Map.of(),"DP09-CALL-RESULTS");
        }
        if(remainingResults==null)throw blocked("Actual other result boundary verifier unavailable");
        return remainingResults.resolve(actual,kind,rule);
    }
}
