package aic;

import aic.R8SymbolCodec.*;
import aic.R8SymbolJson.Checkpoint;
import aic.R8TypedCore.*;
import static aic.R8TypedCore.*;
import java.math.BigInteger;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Actual scoped SSA, edge identities, checked predecessor domains and dominance. */
final class R8CoreControl {
    private R8CoreControl(){}
    static Function build(RecordValue source,String moduleId,Signature signature,Map<String,Type> types,Map<String,Signature> signatures,Map<String,Signature> functionSignatures,
                          Map<String,Decl> imports,Map<String,Decl> constants,Map<String,Decl> globals,Map<String,Decl> dependencies,Checkpoint checkpoint){
        String id=text(source,"id"),entry=text(source,"entry");Map<String,ValueDef> values=new LinkedHashMap<>();Map<String,Node> nodes=new LinkedHashMap<>();Map<String,Block> blocks=new LinkedHashMap<>();
        parameters(source,signature,types,values,checkpoint);
        for(RecordValue b:index(source,"blocks","E_DOMINANCE").values()){
            checkpoint.check();String block=text(b,"id");List<Node> phis=new ArrayList<>(),instructions=new ArrayList<>();
            for(RecordValue p:records(b,"phis")){Node n=new Node(text(p,"id"),"phi",mustType(types,p.field("result_type"),false),p,List.of(p.field("incomings")),null,block,-1,false);register(n,nodes,values);phis.add(n);}
            for(RecordValue p:records(b,"instructions")){Node n=instruction(p,types,block,instructions.size(),false);register(n,nodes,values);instructions.add(n);}
            Node terminator=instruction(record(b.field("terminator")),types,block,instructions.size(),true);register(terminator,nodes,values);
            blocks.put(block,new Block(block,phis,instructions,terminator,b));
        }
        if(!blocks.containsKey(entry))throw error("E_DOMINANCE","UNKNOWN_ENTRY",source.field("entry"),"Function entry block is absent");
        Map<String,Edge> edges=new LinkedHashMap<>();Map<String,List<String>> predecessors=new LinkedHashMap<>(),successors=new LinkedHashMap<>();
        for(String block:blocks.keySet()){predecessors.put(block,new ArrayList<>());successors.put(block,new ArrayList<>());}
        Map<String,RecordValue> handlers=validateHandlerScopes(source,types,blocks,checkpoint);
        for(Block block:blocks.values()){
            checkpoint.check();Node term=block.terminator();Map<String,EdgeSpec> expected=edgeSpecs(term,source,signature,types,signatures,functionSignatures,imports,values,handlers);
            bindEdges(term,expected,blocks,edges,predecessors,successors);
        }
        if(!predecessors.get(entry).isEmpty()||!blocks.get(entry).phis().isEmpty())throw error("E_DOMINANCE","ENTRY_PREDECESSOR",blocks.get(entry).syntax(),"Function entry may have neither a predecessor nor Phi");
        Dominance dominance=Dominance.build(entry,blocks,edges,predecessors,successors,checkpoint);
        Set<String> effects=set(source,"effects");if(!signature.effects().containsAll(effects))throw error("E_TYPE","FUNCTION_EFFECT_SIGNATURE",source.field("effects"),"Function declared effects exceed signature effects");
        Function function=new Function(id,signature,entry,effects,values,nodes,blocks,edges,predecessors,successors,dominance,source);
        validateUses(function,moduleId,types,signatures,functionSignatures,imports,constants,globals,dependencies,checkpoint);return function;
    }
    private static Node instruction(RecordValue syntax,Map<String,Type> types,String block,int ordinal,boolean terminator){
        String op=text(syntax,"op");R8CodecRegistry.Operation row=R8CodecRegistry.current().operation(op);
        if(!row.recordKind().equals(terminator?"TERMINATOR":"INSTRUCTION"))throw error("E_SCHEMA","OPCODE_RECORD_SURFACE",syntax,"Opcode is not allowed on this exact record surface");
        Value result=terminator?null:option(syntax.field("result_type"));Type resultType=result==null?null:mustType(types,result,false);
        return new Node(text(syntax,"id"),op,resultType,syntax,seq(syntax.field("operands")),record(syntax.field("attrs")),block,ordinal,terminator);
    }
    private static void register(Node node,Map<String,Node> nodes,Map<String,ValueDef> values){
        Node prior=nodes.putIfAbsent(node.id(),node);if(prior!=null)throw new Fault("E_DOMINANCE","DUPLICATE_NODE_ID","Duplicate function node ID "+node.id(),node.syntax().field("id").span(),prior.syntax().field("id").span(),node.id());
        if(node.resultType()!=null)registerValue(values,new ValueDef(node.id(),node.resultType(),node.phi()?ValueKind.PHI:ValueKind.INSTRUCTION,node.blockId(),node.ordinal(),node.syntax()));
    }
    private static void registerValue(Map<String,ValueDef> values,ValueDef value){ValueDef prior=values.putIfAbsent(value.id(),value);if(prior!=null)throw new Fault("E_DOMINANCE","DUPLICATE_VALUE_ID","Duplicate function VALUE ID "+value.id(),value.span(),prior.span(),null);}
    private record EdgeSpec(String role,PayloadKind payloadKind,Type payloadType,String target){}
    private static void bindEdges(Node term,Map<String,EdgeSpec> expected,Map<String,Block> blocks,Map<String,Edge> edges,Map<String,List<String>> predecessors,Map<String,List<String>> successors){
        Set<String> used=new HashSet<>();for(RecordValue raw:records(term.syntax(),"edges")){
            String edgeId=text(raw,"id"),target=text(raw,"target");EdgeSpec spec=expected.get(edgeId);
            if(spec==null||!used.add(edgeId)||!blocks.containsKey(target))throw error("E_DOMINANCE","EDGE_IDENTITY",term,raw,"Edge is extra, duplicated, or targets an absent block");
            if(spec.target()!=null&&!spec.target().equals(target))throw error("E_DOMINANCE","HANDLER_TARGET",term,raw,"Exceptional edge target differs from selected handler");
            Edge edge=new Edge(edgeId,term.blockId(),target,spec.role(),spec.payloadKind(),spec.payloadType(),raw);Edge prior=edges.putIfAbsent(edgeId,edge);
            if(prior!=null)throw new Fault("E_DOMINANCE","DUPLICATE_EDGE_ID","Duplicate function EdgeId "+edgeId,raw.field("id").span(),prior.syntax().field("id").span(),term.id());
            predecessors.get(target).add(edgeId);successors.get(term.blockId()).add(edgeId);
        }if(!used.equals(expected.keySet()))throw error("E_DOMINANCE","EDGE_REFERENCE_SET",term,term.syntax(),"Terminator edges differ from exact referenced edge set");
    }
    private static void parameters(RecordValue function,Signature signature,Map<String,Type> types,Map<String,ValueDef> values,Checkpoint checkpoint){
        List<RecordValue> params=records(function,"params");List<ParamSpec> fixed=signature.parameters();if(params.size()<fixed.size())throw error("E_ABI","PARAMETER_ARITY",function.field("params"),"Function parameters omit fixed signature declarations");
        for(int i=0;i<fixed.size();i++){
            checkpoint.check();RecordValue param=params.get(i);ParamSpec spec=fixed.get(i);Type type=mustType(types,param.field("type"),false);RecordValue attrs=record(param.field("attributes")),binding=record(attrs.field("binding"));
            if(!text(binding,"kind").equals("FIXED")||!text(binding,"signature_param_id").equals(spec.id())||!type.id().equals(spec.type().id()))throw error("E_ABI","PARAMETER_SIGNATURE",param,"Fixed parameter must bind exact signature ID, order and TypeId");
            registerParameter(param,type,values);
        }
        RecordValue variadic=record(signature.syntax().field("variadic_policy"));String variable=text(variadic,"kind");
        if(variable.equals("FIXED")){if(params.size()!=fixed.size())throw error("E_ABI","PARAMETER_ARITY",function.field("params"),"FIXED signature has surplus parameters");return;}
        RecordValue callee=record(variadic.field("callee_binding"));String binding=text(callee,"kind");if(binding.equals("IMPORT_ONLY"))throw error("E_ABI","VARIADIC_CALLEE",function,"IMPORT_ONLY variadic policy cannot define a function body");
        Set<String> extras=new LinkedHashSet<>();extras.add(text(callee,"pack_param_id"));if(binding.equals("NATIVE_CURSOR_ADAPTER"))for(String field:List.of("count_param_id","type_sequence_param_id")){
            Value id=option(callee.field(field));if(id!=null&&!extras.add(text(id)))throw error("E_ABI","DUPLICATE_VARIADIC_PARAMETER",id,"Duplicate variadic adapter parameter ID");}
        RecordValue plan=record(callee.field(binding.equals("TYPED_PACK")?"binding_plan_ref":"cursor_plan_ref"));
        for(int i=fixed.size();i<params.size();i++){
            checkpoint.check();RecordValue param=params.get(i),attrs=record(param.field("attributes")),bound=record(attrs.field("binding"));String id=text(param,"id");Type t=mustType(types,param.field("type"),false);
            if(!extras.remove(id)||!text(bound,"kind").equals("VARIADIC_PACK")||!sameProfile(plan,record(bound.field("binding_plan_ref"))))throw error("E_ABI","VARIADIC_PARAMETER",param,"Unexpected or unbound variadic parameter");
            if(id.equals(text(callee,"pack_param_id"))&&!t.id().equals(text(callee,"pack_type")))throw error("E_ABI","VARIADIC_PACK_TYPE",param,"Variadic pack parameter TypeId differs");registerParameter(param,t,values);
        }if(!extras.isEmpty())throw error("E_ABI","VARIADIC_PARAMETER",function.field("params"),"Declared variadic binding is missing actual parameters");
    }
    private static boolean sameProfile(RecordValue a,RecordValue b){return text(a,"id").equals(text(b,"id"))&&text(a,"version").equals(text(b,"version"))&&text(a,"sha256").equals(text(b,"sha256"));}
    private static void registerParameter(RecordValue p,Type t,Map<String,ValueDef> values){
        RecordValue attrs=record(p.field("attributes"));Value align=option(attrs.field("required_alignment"));if(align!=null)R8CoreTypes.alignment(align);
        registerValue(values,new ValueDef(text(p,"id"),t,ValueKind.PARAMETER,null,-1,p));
    }
    private static Map<String,RecordValue> validateHandlerScopes(RecordValue function,Map<String,Type> types,Map<String,Block> blocks,Checkpoint checkpoint){
        RecordValue attributes=record(function.field("attributes"));Map<String,RecordValue> scopes=index(attributes,"handler_scopes","E_TYPE"),cleanup=index(attributes,"cleanup_policies","E_MEMORY");
        for(RecordValue policy:cleanup.values()){checkpoint.check();
            Value scope=option(policy.field("handler_scope_id"));boolean frame=text(policy,"scope_kind").equals("FUNCTION_FRAME");
            if(frame&&scope!=null||!frame&&(scope==null||!scopes.containsKey(text(scope))))throw error("E_MEMORY","CLEANUP_SCOPE",policy,"Cleanup policy does not resolve exact frame or handler scope");
        }
        Map<String,Set<String>> protectedBlocks=new HashMap<>();for(var e:scopes.entrySet()){checkpoint.check();
            String id=e.getKey();RecordValue scope=e.getValue();Set<String> protectedSet=set(scope,"protected_block_ids");
            if(!blocks.keySet().containsAll(protectedSet))throw error("E_DOMINANCE","HANDLER_PROTECTED_BLOCK",scope,"Handler scope refers to absent protected block");protectedBlocks.put(id,protectedSet);
            Set<String> typesSeen=new HashSet<>();for(RecordValue handler:records(scope,"handlers")){
                Type type=mustType(types,handler.field("exception_type"),false);if(!typesSeen.add(type.id())||!blocks.containsKey(text(handler,"handler_block_id")))throw error("E_DOMINANCE","HANDLER_TYPE_TARGET",handler,"Duplicate handler TypeId or absent handler block");
            }
            RecordValue policy=cleanup.get(text(scope,"cleanup_policy_id"));if(policy==null||!text(policy,"scope_kind").equals("HANDLER_SCOPE")||!id.equals(text(option(policy.field("handler_scope_id")))))throw error("E_MEMORY","HANDLER_CLEANUP_POLICY",scope,"Handler scope lacks its exact cleanup policy");
            Value parent=option(scope.field("parent_scope_id"));if(parent!=null&&!scopes.containsKey(text(parent)))throw error("E_DOMINANCE","UNKNOWN_HANDLER_PARENT",parent,"Handler parent scope is absent");
        }
        Map<String,Integer> depth=new HashMap<>();for(String id:scopes.keySet()){
            Set<String> seen=new HashSet<>();List<String> path=new ArrayList<>();String current=id;
            while(current!=null&&!depth.containsKey(current)){checkpoint.check();if(!seen.add(current))throw error("E_DOMINANCE","HANDLER_SCOPE_CYCLE",scopes.get(id),"Handler scope parent cycle");path.add(current);current=parentScope(scopes.get(current));}
            int d=current==null?-1:depth.get(current);for(int i=path.size()-1;i>=0;i--)depth.put(path.get(i),++d);
            String parent=parentScope(scopes.get(id));if(parent!=null&&!protectedBlocks.get(parent).containsAll(protectedBlocks.get(id)))throw error("E_DOMINANCE","HANDLER_SCOPE_NESTING",scopes.get(id),"Child protected set extends outside declared parent");
        }
        Map<String,String> deepest=new HashMap<>();for(var e:protectedBlocks.entrySet())for(String block:e.getValue()){checkpoint.check();deepest.merge(block,e.getKey(),(a,b)->depth.get(a)>=depth.get(b)?a:b);}
        for(var e:protectedBlocks.entrySet())for(String block:e.getValue()){checkpoint.check();if(!ancestorScope(scopes,e.getKey(),deepest.get(block)))throw error("E_DOMINANCE","HANDLER_SCOPE_OVERLAP",scopes.get(e.getKey()),"Overlapping protected blocks are not nested scopes");}
        return scopes;
    }
    private static String parentScope(RecordValue scope){Value p=option(scope.field("parent_scope_id"));return p==null?null:text(p);}
    private static boolean ancestorScope(Map<String,RecordValue> scopes,String ancestor,String descendant){for(String current=descendant;current!=null;current=parentScope(scopes.get(current)))if(current.equals(ancestor))return true;return false;}
    private static Map<String,EdgeSpec> edgeSpecs(Node term,RecordValue function,Signature signature,Map<String,Type> types,Map<String,Signature> signatures,
                                                   Map<String,Signature> functions,Map<String,Decl> imports,Map<String,ValueDef> values,Map<String,RecordValue> handlers){
        Map<String,EdgeSpec> expected=new LinkedHashMap<>();RecordValue attrs=term.attributes();List<Value> ops=term.operands();
        switch(term.opId()){
            case "br"->edge(expected,attrs.field("edge"),"BR",PayloadKind.NONE,null,null,term);
            case "cond_br"->{Type condition=valueType(values,ops.get(0));if(!condition.id().equals("bool"))throw error("E_TYPE","CONDITION_TYPE",term,ops.get(0),"Conditional branch requires exact bool");
                edge(expected,attrs.field("true_edge"),"TRUE",PayloadKind.NONE,null,null,term);edge(expected,attrs.field("false_edge"),"FALSE",PayloadKind.NONE,null,null,term);}
            case "switch"->switchEdges(expected,term,types,values);
            case "ret"->{Value ret=option(ops.get(0));if((ret==null)!=(signature.resultType()==null)||ret!=null&&!valueType(values,ret).id().equals(signature.resultType().id()))throw error("E_TYPE","RETURN_TYPE",term,ops.get(0),"Return absence/TypeId differs from exact signature");}
            case "error.return"->{RecordValue policy=record(record(signature.syntax().field("unwind_policy")).field("return_error"));if(text(policy,"kind").equals("NONE")||!valueType(values,ops.get(0)).id().equals(text(policy,"payload_type"))||!text(attrs,"result_type").equals(text(policy,"result_variant_type")))throw error("E_TYPE","RETURN_ERROR_TYPE",term,term.syntax(),"error.return payload or result variant differs from exact unwind policy");
                if(!index(record(function.field("attributes")),"cleanup_policies","E_MEMORY").containsKey(text(attrs,"cleanup_policy")))throw error("E_MEMORY","UNKNOWN_CLEANUP_POLICY",term,attrs,"error.return lacks actual cleanup policy");}
            case "invoke"->invokeEdges(expected,term,types,signatures,functions,imports,values);
            case "exception.raise","resume"->exceptionEdges(expected,term,function,types,signature,values,handlers);
            case "trap"->{ }
            default->throw error("E_SCHEMA","UNKNOWN_TERMINATOR",term,term.syntax(),"Unregistered exact terminator");
        }return expected;
    }
    private static void edge(Map<String,EdgeSpec> edges,Value id,String role,PayloadKind kind,Type type,String target,Node node){
        if(edges.putIfAbsent(text(id),new EdgeSpec(role,kind,type,target))!=null)throw error("E_DOMINANCE","DUPLICATE_EDGE_REFERENCE",node,id,"Terminator references the same EdgeId more than once");
    }
    private static Type valueType(Map<String,ValueDef> values,Value raw){RecordValue ref=record(raw);ValueDef def=values.get(text(ref,"id"));if(!text(ref,"kind").equals("VALUE")||def==null)throw error("E_DOMINANCE","UNKNOWN_VALUE_REFERENCE",ref,"SSA reference is absent");return def.type();}
    private static void switchEdges(Map<String,EdgeSpec> expected,Node term,Map<String,Type> types,Map<String,ValueDef> values){
        Type condition=valueType(values,term.operands().get(0));if(condition.kind()!=TypeKind.BOOL&&condition.kind()!=TypeKind.INT)throw error("E_TYPE","SWITCH_TYPE",term,term.operands().get(0),"Switch selector must be exact integer or bool");
        Set<Object> valuesSeen=new HashSet<>();for(RecordValue c:records(term.attributes(),"cases")){
            Type t=mustType(types,c.field("type"),false);if(!condition.id().equals(t.id()))throw error("E_TYPE","SWITCH_CASE_TYPE",term,c,"Switch case TypeId differs from selector");
            Value raw=c.field("value");ScalarValue scalar=(ScalarValue)R8SymbolCodec.content(raw);Object typed;
            if(t.kind()==TypeKind.BOOL){if(scalar.kind()!=ScalarKind.BOOLEAN)throw error("E_TYPE","SWITCH_CASE_TYPE",term,raw,"Bool switch requires bool case");typed=scalar.bool();}
            else{if(scalar.kind()==ScalarKind.BOOLEAN)throw error("E_TYPE","SWITCH_CASE_TYPE",term,raw,"Integer switch requires exact decimal case");typed=R8CoreTypes.integerFor(raw,t.width(),t.signed());}
            if(!valuesSeen.add(typed))throw error("E_DOMINANCE","DUPLICATE_SWITCH_CASE",term,raw,"Duplicate typed switch case");edge(expected,c.field("edge_id"),"CASE",PayloadKind.NONE,null,null,term);
        }edge(expected,term.attributes().field("default_edge"),"DEFAULT",PayloadKind.NONE,null,null,term);
    }
    private static void invokeEdges(Map<String,EdgeSpec> expected,Node term,Map<String,Type> types,Map<String,Signature> signatures,Map<String,Signature> functions,Map<String,Decl> imports,Map<String,ValueDef> values){
        RecordValue callee=record(term.operands().get(0));String kind=text(callee,"kind"),id=text(callee,"id");Signature called=switch(kind){
            case "FUNCTION"->functions.get(id);case "IMPORT"->{Decl d=imports.get(id);yield d!=null&&text(d.syntax(),"kind").equals("FUNCTION")?d.signature():null;}
            case "VALUE"->{Type t=valueType(values,callee);yield t.kind()==TypeKind.FUNCTION_REF?signatures.get(t.field("signature")):null;}default->null;};
        if(called==null||!called.id().equals(text(term.attributes(),"signature"))||!called.abi().equals("DP09-PRIVATE-CALL"))throw error("E_ABI","INVOKE_SIGNATURE",term,callee,"invoke callee must resolve declared AIC-compatible exact private signature");
        List<Value> args=seq(term.operands().get(1));validateArguments(called,args,values,term);
        RecordValue errorPolicy=record(record(called.syntax().field("unwind_policy")).field("invoke_error_payload"));String policy=text(errorPolicy,"kind");
        PayloadKind payload=switch(policy){case "RETURN_ERROR"->PayloadKind.RETURN_ERROR;case "TYPED_EXCEPTION"->PayloadKind.EXCEPTION;case "TAGGED_OUTCOME"->PayloadKind.ERROR_OUTCOME;default->throw error("E_TYPE","INVOKE_NO_ERROR",term,errorPolicy,"invoke requires actual declared error outcome");};
        Type errorType=mustType(types,errorPolicy.field(policy.equals("TAGGED_OUTCOME")?"carrier_variant_type":"payload_type"),false);
        edge(expected,term.attributes().field("success_edge"),"INVOKE_SUCCESS",called.resultType()==null?PayloadKind.NONE:PayloadKind.NORMAL,called.resultType(),null,term);
        edge(expected,term.attributes().field("error_edge"),"INVOKE_ERROR",payload,errorType,null,term);
    }
    static void validateArguments(Signature sig,List<Value> args,Map<String,ValueDef> values,Node node){
        if(args.size()<sig.parameters().size())throw error("E_ABI","CALL_ARITY",node,node.syntax(),"Call omits fixed signature arguments");
        for(int i=0;i<sig.parameters().size();i++)if(!valueType(values,args.get(i)).id().equals(sig.parameters().get(i).type().id()))throw error("E_TYPE","CALL_ARGUMENT_TYPE",node,args.get(i),"Call fixed operand differs from exact parameter TypeId");
        RecordValue variadic=record(sig.syntax().field("variadic_policy"));String kind=text(variadic,"kind");int extras=args.size()-sig.parameters().size();
        if(kind.equals("FIXED")){if(extras!=0)throw error("E_ABI","CALL_ARITY",node,node.syntax(),"FIXED signature has surplus arguments");return;}
        Value maximum=option(variadic.field("max_extra_args"));if(maximum!=null&&R8CoreTypes.unsigned(maximum,64).compareTo(BigInteger.valueOf(extras))<0)throw error("E_ABI","VARIADIC_ARITY",node,node.syntax(),"Variadic argument count exceeds declared bound");
        Set<String> allowed=set(variadic,"extra_types");for(int i=sig.parameters().size();i<args.size();i++)if(!allowed.contains(valueType(values,args.get(i)).id()))throw error("E_TYPE","VARIADIC_ARGUMENT_TYPE",node,args.get(i),"Variadic argument is outside exact registered type set");
    }
    private static void exceptionEdges(Map<String,EdgeSpec> expected,Node term,RecordValue function,Map<String,Type> types,Signature signature,Map<String,ValueDef> values,Map<String,RecordValue> scopes){
        boolean raise=term.opId().equals("exception.raise");Type payload=valueType(values,term.operands().get(0));RecordValue attrs=term.attributes();String scope=text(attrs,raise?"handler_scope":"unwind_scope");
        if(raise&&!payload.id().equals(mustType(types,attrs.field("exception_type"),false).id()))throw error("E_TYPE","EXCEPTION_TYPE",term,attrs,"Raised payload differs from exact declared exception TypeId");
        String current=scope;
        if(raise){
            String innermost=null;for(var e:scopes.entrySet())if(set(e.getValue(),"protected_block_ids").contains(term.blockId())&&(innermost==null||ancestorScope(scopes,innermost,e.getKey())))innermost=e.getKey();
            if(innermost==null){RecordValue policy=index(record(function.field("attributes")),"cleanup_policies","E_MEMORY").get(scope);if(policy==null||!text(policy,"scope_kind").equals("FUNCTION_FRAME"))throw error("E_DOMINANCE","EXCEPTION_SCOPE",term,attrs,"No enclosing handler; exact frame cleanup policy identity required");current=null;}
            else if(!innermost.equals(scope))throw error("E_DOMINANCE","EXCEPTION_SCOPE",term,attrs,"Raise must identify exact innermost protected scope");
        }else{if(!scopes.containsKey(scope))throw error("E_DOMINANCE","RESUME_SCOPE",term,attrs,"Resume must identify actual unwound handler scope");current=parentScope(scopes.get(scope));}
        String target=null;for(String id=current;id!=null&&target==null;id=parentScope(scopes.get(id)))for(RecordValue handler:records(scopes.get(id),"handlers"))if(text(handler,"exception_type").equals(payload.id()))target=text(handler,"handler_block_id");
        Value handlerEdge=option(attrs.field("handler_edge"));if((target==null)!=(handlerEdge==null))throw error("E_DOMINANCE","HANDLER_EDGE_SELECTION",term,attrs,"Explicit handler edge presence differs from exact static handler resolution");
        if(handlerEdge!=null)edge(expected,handlerEdge,raise?"RAISE_HANDLER":"RESUME_HANDLER",PayloadKind.EXCEPTION,payload,target,term);
    }
    private static void validateUses(Function f,String moduleId,Map<String,Type> types,Map<String,Signature> signatures,Map<String,Signature> functions,Map<String,Decl> imports,
                                     Map<String,Decl> constants,Map<String,Decl> globals,Map<String,Decl> dependencies,Checkpoint checkpoint){
        for(Block block:f.blocks().values()){
            Map<String,Set<String>> linearByEdge=new HashMap<>();for(Node phi:block.phis()){
                checkpoint.check();Set<String> incomingIds=new HashSet<>();List<String> expected=f.predecessors().get(block.id());
                for(RecordValue incoming:records(phi.syntax(),"incomings")){
                    String edgeId=text(incoming,"edge_id");Edge edge=f.edges().get(edgeId);if(edge==null||!edge.targetBlock().equals(block.id())||!incomingIds.add(edgeId))throw error("E_DOMINANCE","PHI_EDGE_ID",phi,incoming,"Phi incoming edge is absent, duplicated, or not a predecessor");
                    RecordValue source=record(incoming.field("value"));Type type;String linearId;
                    if(text(source,"kind").equals("EDGE_PAYLOAD")){type=payloadType(edge,source,phi);linearId="EDGE_PAYLOAD/"+edge.id();}
                    else{ValueDef def=requireAvailable(f,source,edge.sourceBlock(),f.blocks().get(edge.sourceBlock()).terminator().ordinal(),phi);type=def.type();linearId="VALUE/"+def.id();}
                    if(!phi.resultType().id().equals(type.id()))throw error("E_TYPE","PHI_TYPE",phi,source,"Phi incoming TypeId differs from declared result");
                    boolean packet=linearId.startsWith("EDGE_PAYLOAD/")&&Set.of(PayloadKind.EXCEPTION,PayloadKind.ERROR_OUTCOME).contains(edge.payloadKind());
                    if((type.linear()||packet)&&!linearByEdge.computeIfAbsent(edgeId,k->new HashSet<>()).add(linearId))throw error("E_MEMORY","DUPLICATE_PHI_LINEAR_SOURCE",phi,source,"Selected edge would duplicate one linear owner or payload");
                }
                if(expected.isEmpty()||incomingIds.size()!=expected.size()||!incomingIds.containsAll(expected))throw error("E_DOMINANCE","PHI_PREDECESSOR_SET",phi,phi.syntax(),"Phi needs one incoming for every actual predecessor EdgeId");
            }
            for(Node n:block.instructions()){
                checkpoint.check();validateNodeRefs(f,moduleId,n,types,signatures,functions,imports,constants,globals,dependencies,linearByEdge,checkpoint);
            }
            checkpoint.check();validateNodeRefs(f,moduleId,block.terminator(),types,signatures,functions,imports,constants,globals,dependencies,linearByEdge,checkpoint);
        }
    }
    private static ValueDef requireAvailable(Function f,RecordValue source,String block,int ordinal,Node use){
        ValueDef def=f.values().get(text(source,"id"));if(def==null||!text(source,"kind").equals("VALUE"))throw error("E_DOMINANCE","UNKNOWN_SSA_VALUE",use,source,"SSA value is absent in this function");
        if(!f.dominance().available(def,block,ordinal))throw error("E_DOMINANCE","SSA_DOMINANCE",use,source,"SSA definition does not dominate actual use in predecessor/block domain");return def;
    }
    private static Type payloadType(Edge edge,RecordValue source,Node use){
        if(edge.payloadType()==null||edge.payloadKind()==PayloadKind.NONE||!edge.id().equals(text(source,"edge_id"))||!edge.payloadKind().name().equals(text(source,"payload_kind"))||!edge.payloadType().id().equals(text(source,"type")))throw error("E_DOMINANCE","EDGE_PAYLOAD_TYPE",use,source,"Payload reference differs from exact selected edge kind and TypeId");
        return edge.payloadType();
    }
    private static void validateNodeRefs(Function f,String moduleId,Node node,Map<String,Type> types,Map<String,Signature> signatures,Map<String,Signature> functions,
                                         Map<String,Decl> imports,Map<String,Decl> constants,Map<String,Decl> globals,Map<String,Decl> dependencies,Map<String,Set<String>> linearByEdge,Checkpoint checkpoint){
        ArrayDeque<Value> pending=new ArrayDeque<>();for(Value operand:node.operands())pending.addLast(operand);if(node.attributes()!=null)pending.addLast(node.attributes());
        while(!pending.isEmpty()){
            checkpoint.check();Value value=pending.removeFirst();if(value instanceof RefValue ref){if(ref.definition().equals("TypeRef"))mustType(types,ref,true);pending.addLast(ref.value());continue;}
            if(value instanceof VariantValue variant){pending.addLast(variant.value());continue;}if(value instanceof SequenceValue seq){pending.addAll(seq.values());continue;}
            if(!(value instanceof RecordValue rec))continue;String definition=rec.definition();
            if(definition.equals("EdgePayloadRef")){
                List<String> predecessors=f.predecessors().get(node.blockId());if(!node.opId().equals("exception.landing_pad")||node.ordinal()!=0||predecessors.size()!=1)throw error("E_DOMINANCE","EDGE_PAYLOAD_USE",node,rec,"Edge payload outside exact first landing-pad or Phi use");
                Edge edge=f.edges().get(predecessors.get(0));Type type=payloadType(edge,rec,node);
                if(edge.payloadKind()!=PayloadKind.EXCEPTION||node.resultType()==null||!node.resultType().id().equals(type.id())||!text(node.attributes(),"handler_type").equals(type.id())||!linearByEdge.computeIfAbsent(edge.id(),k->new HashSet<>()).add("EDGE_PAYLOAD/"+edge.id()))throw error("E_TYPE","LANDING_PAD_PAYLOAD",node,rec,"Landing pad must receive its unique actual exception packet and exact result type");continue;
            }
            if(definition.equals("Ref_VALUE")){requireAvailable(f,rec,node.blockId(),node.ordinal(),node);continue;}
            if(definition.startsWith("Ref_")){
                String id=text(rec,"id");boolean exists=switch(definition){case "Ref_CONSTANT"->constants.containsKey(id);case "Ref_GLOBAL"->globals.containsKey(id);case "Ref_FUNCTION"->functions.containsKey(id)||node.opId().equals("call.direct")&&R8ForeignBinding.internalImport(imports,dependencies,id);case "Ref_IMPORT"->imports.containsKey(id);case "Ref_DEPENDENCY"->dependencies.containsKey(id);case "Ref_SIGNATURE"->signatures.containsKey(id);case "Ref_TYPE"->types.containsKey(id);
                    case "Ref_TLS"->globals.containsKey(id)&&text(globals.get(id).syntax(),"storage").equals("TLS");case "Ref_SYMBOL"->(globals.containsKey(id)?1:0)+(functions.containsKey(id)?1:0)+(imports.containsKey(id)?1:0)==1;
                    case "Ref_SERVICE"->serviceIds().contains(id);case "Ref_MODULE"->id.equals(moduleId)||dependencies.values().stream().anyMatch(d->{RecordValue identity=record(d.syntax().field("identity"));return text(identity,"kind").equals("AIC_MODULE")&&text(identity,"module_id").equals(id);});
                    case "Ref_FIELD","Ref_POSITION"->true;default->throw error("E_TYPE","UNKNOWN_REFERENCE_KIND",node,rec,"Unknown frozen reference definition "+definition);};
                if(!exists)throw error("E_TYPE","UNRESOLVED_TYPED_REFERENCE",node,rec,"Absent or ambiguous exact "+definition+" identity "+id);continue;
            }
            for(FieldValue field:rec.fields())pending.addLast(field.value());
        }
        if(node.opId().equals("trap")&&!f.nodes().containsKey(text(node.attributes(),"node_id")))throw error("E_DOMINANCE","TRAP_SOURCE_NODE",node,node.attributes(),"Trap source must identify an actual function node");
    }
    private static final class Services {static final Set<String> IDS=Set.copyOf(R8Product.current().linesAsset("DP10_FinalServiceRegistry.jsonl").stream().map(r->Json.text(r.get("service_id"))).toList());}
    private static Set<String> serviceIds(){return Services.IDS;}
    record ConstantPopulation(Map<String,ConstantGraph> graphs,List<String> order){ConstantPopulation{graphs=ordered(graphs);order=List.copyOf(order);}}
    static ConstantPopulation buildConstants(Map<String,Decl> constants,Map<String,Type> types,Checkpoint checkpoint){
        Map<String,ConstantGraph> graphs=new LinkedHashMap<>();Map<String,Set<String>> dependencies=new LinkedHashMap<>();
        for(Decl constant:constants.values()){
            checkpoint.check();Set<String> required=new LinkedHashSet<>();dependencies.put(constant.id(),required);RecordValue value=record(constant.syntax().field("value"));if(!text(value,"kind").equals("PURE_EXPR"))continue;
            RecordValue expression=record(value.field("expr"));Map<String,Node> nodes=new LinkedHashMap<>();Map<String,ValueDef> values=new LinkedHashMap<>();
            for(RecordValue syntax:records(expression,"nodes")){
                checkpoint.check();Node node=instruction(syntax,types,constant.id(),nodes.size(),false);
                if(node.resultType()==null&&!(node.opId().equals("variant.extract")&&text(node.attributes(),"transfer").equals("COPY")))throw error("E_TYPE","PURE_CONSTANT_RESULT",syntax,"Pure expression node requires actual result TypeId except exact no-payload COPY extraction");
                register(node,nodes,values);
            }
            String result=text(expression,"result_node");ValueDef resultDef=values.get(result);if(resultDef==null||!resultDef.type().id().equals(constant.type().id()))throw error("E_TYPE","CONSTANT_RESULT_TYPE",expression.field("result_node"),"Pure expression result must resolve exact constant TypeId");
            Map<String,Set<String>> localDependencies=new LinkedHashMap<>();for(Node node:nodes.values()){
                checkpoint.check();Set<String> local=new LinkedHashSet<>();localDependencies.put(node.id(),local);collectConstRefs(node,types,values,constants,local,required,checkpoint);
            }
            List<String> order=topological(localDependencies,expression,"CONSTANT_EXPRESSION_CYCLE",checkpoint);graphs.put(constant.id(),new ConstantGraph(constant.id(),nodes,values,order,result));
        }
        List<String> order=topological(dependencies,constants.isEmpty()?null:constants.values().iterator().next().syntax(),"CONSTANT_DECLARATION_CYCLE",checkpoint);return new ConstantPopulation(graphs,order);
    }
    private static void collectConstRefs(Node node,Map<String,Type> types,Map<String,ValueDef> values,Map<String,Decl> constants,Set<String> local,Set<String> required,Checkpoint checkpoint){
        ArrayDeque<Value> pending=new ArrayDeque<>(node.operands());pending.add(node.attributes());while(!pending.isEmpty()){
            checkpoint.check();Value item=pending.removeFirst();if(item instanceof RefValue ref){if(ref.definition().equals("TypeRef"))mustType(types,ref,true);pending.add(ref.value());continue;}
            if(item instanceof VariantValue v){pending.add(v.value());continue;}if(item instanceof SequenceValue s){pending.addAll(s.values());continue;}if(!(item instanceof RecordValue rec))continue;
            switch(rec.definition()){
                case "Ref_VALUE"->{String id=text(rec,"id");ValueDef def=values.get(id);if(def==null||def.ordinal()>=node.ordinal())throw error("E_DOMINANCE","CONSTANT_NODE_REFERENCE",node,rec,"Pure expression requires an actual preceding local value definition");local.add(id);}
                case "Ref_CONSTANT"->{String id=text(rec,"id");if(!constants.containsKey(id))throw error("E_TYPE","CONSTANT_REFERENCE",node,rec,"Pure expression references absent declared constant");required.add(id);}
                case "Ref_FIELD","Ref_POSITION"->{ }
                default->{if(rec.definition().startsWith("Ref_"))throw error("E_TYPE","IMPURE_CONSTANT_REFERENCE",node,rec,"Nonconstant reference in pure expression");for(FieldValue f:rec.fields())pending.add(f.value());}
            }
        }
    }
    static List<String> topological(Map<String,Set<String>> dependencies,Value context,String reason,Checkpoint checkpoint){
        Map<String,Set<String>> pending=new LinkedHashMap<>();Map<String,List<String>> reverse=new HashMap<>();for(var item:dependencies.entrySet()){
            pending.put(item.getKey(),new LinkedHashSet<>(item.getValue()));for(String dep:item.getValue())reverse.computeIfAbsent(dep,k->new ArrayList<>()).add(item.getKey());
        }
        Map<String,Integer> rank=new HashMap<>();for(String id:dependencies.keySet())rank.put(id,rank.size());java.util.PriorityQueue<String> ready=new java.util.PriorityQueue<>(java.util.Comparator.comparingInt(rank::get));
        pending.forEach((id,required)->{if(required.isEmpty())ready.add(id);});List<String> order=new ArrayList<>();
        while(!ready.isEmpty()){checkpoint.check();String id=ready.remove();order.add(id);for(String user:reverse.getOrDefault(id,List.of()))if(pending.get(user).remove(id)&&pending.get(user).isEmpty())ready.add(user);}
        if(order.size()!=pending.size())throw error("E_TYPE",reason,context,"Actual declaration/expression dependency cycle");return List.copyOf(order);
    }
    static final class Dominance {
        private final Map<String,Integer> index;private final int[] domain,pre,post;private final Set<String> roots;
        private Dominance(Map<String,Integer> index,int[] domain,int[] pre,int[] post,Set<String> roots){this.index=Map.copyOf(index);this.domain=domain.clone();this.pre=pre.clone();this.post=post.clone();this.roots=Set.copyOf(roots);}
        Set<String> verificationRoots(){return roots;}
        boolean reachable(String block){return domain[index.get(block)]==0;}
        boolean dominates(String definition,String use){Integer a=index.get(definition),b=index.get(use);return a!=null&&b!=null&&domain[a]==domain[b]&&pre[a]<=pre[b]&&post[b]<=post[a];}
        boolean available(ValueDef def,String block,int ordinal){
            if(def.kind()==ValueKind.PARAMETER)return true;if(def.blockId().equals(block))return def.kind()==ValueKind.PHI||def.ordinal()<ordinal;
            return dominates(def.blockId(),block);
        }
        static Dominance build(String entry,Map<String,Block> blocks,Map<String,Edge> edges,Map<String,List<String>> predecessors,Map<String,List<String>> successors,Checkpoint checkpoint){
            Map<String,Integer> ids=new LinkedHashMap<>();for(String id:blocks.keySet())ids.put(id,ids.size());int n=ids.size(),virtual=n;
            List<List<Integer>> succ=new ArrayList<>(),pred=new ArrayList<>();for(String id:ids.keySet()){
                checkpoint.check();succ.add(successors.get(id).stream().map(edges::get).map(Edge::targetBlock).map(ids::get).distinct().toList());
                pred.add(predecessors.get(id).stream().map(edges::get).map(Edge::sourceBlock).map(ids::get).distinct().toList());
            }
            boolean[] all=new boolean[n];Arrays.fill(all,true);List<Integer> reachablePost=postorder(List.of(ids.get(entry)),succ,all,checkpoint);
            boolean[] reachable=new boolean[n],unreachable=new boolean[n];for(int v:reachablePost)reachable[v]=true;
            int[] domains=new int[n],pre=new int[n+1],post=new int[n+1];Arrays.fill(domains,1);List<Integer> unreachableNodes=new ArrayList<>();
            for(int i=0;i<n;i++){if(reachable[i])domains[i]=0;else{unreachable[i]=true;unreachableNodes.add(i);}}
            Set<String> verificationRoots=new LinkedHashSet<>();verificationRoots.add(entry);solve(ids.get(entry),reverse(reachablePost),pred,reachable,Set.of(),pre,post,checkpoint);
            if(!unreachableNodes.isEmpty()){
                Set<Integer> roots=sourceSccRoots(unreachableNodes,unreachable,succ,pred,checkpoint);List<Integer> rpo=reverse(postorder(new ArrayList<>(roots),succ,unreachable,checkpoint));
                for(var e:ids.entrySet())if(roots.contains(e.getValue()))verificationRoots.add(e.getKey());
                if(rpo.size()!=unreachableNodes.size())throw new IllegalStateException("Unreachable SCC roots fail to cover actual domain");
                rpo.add(0,virtual);solve(virtual,rpo,pred,unreachable,roots,pre,post,checkpoint);
            }return new Dominance(ids,domains,pre,post,verificationRoots);
        }
        private static List<Integer> reverse(List<Integer> values){List<Integer> out=new ArrayList<>(values);Collections.reverse(out);return out;}
        private static List<Integer> postorder(List<Integer> roots,List<List<Integer>> graph,boolean[] allowed,Checkpoint checkpoint){
            int n=graph.size();boolean[] seen=new boolean[n];int[] cursor=new int[n];ArrayDeque<Integer> stack=new ArrayDeque<>();List<Integer> out=new ArrayList<>();
            for(int root:roots){if(!allowed[root]||seen[root])continue;seen[root]=true;stack.push(root);
                while(!stack.isEmpty()){
                    checkpoint.check();int v=stack.peek();List<Integer> adjacent=graph.get(v);if(cursor[v]>=adjacent.size()){out.add(stack.pop());continue;}
                    int to=adjacent.get(cursor[v]++);if(allowed[to]&&!seen[to]){seen[to]=true;stack.push(to);}
                }
            }return out;
        }
        private static Set<Integer> sourceSccRoots(List<Integer> nodes,boolean[] allowed,List<List<Integer>> succ,List<List<Integer>> pred,Checkpoint checkpoint){
            int[] component=new int[allowed.length];Arrays.fill(component,-1);int count=0;ArrayDeque<Integer> stack=new ArrayDeque<>();
            for(int root:reverse(postorder(nodes,succ,allowed,checkpoint))){
                checkpoint.check();if(component[root]!=-1)continue;component[root]=count;stack.push(root);
                while(!stack.isEmpty()){checkpoint.check();int v=stack.pop();for(int p:pred.get(v))if(allowed[p]&&component[p]==-1){component[p]=count;stack.push(p);}}count++;
            }
            boolean[] source=new boolean[count];Arrays.fill(source,true);for(int from:nodes)for(int to:succ.get(from))if(allowed[to]&&component[from]!=component[to])source[component[to]]=false;
            Set<Integer> roots=new LinkedHashSet<>();for(int node:nodes)if(source[component[node]])roots.add(node);return roots;
        }
        private static void solve(int root,List<Integer> rpo,List<List<Integer>> pred,boolean[] allowed,Set<Integer> virtualRoots,int[] pre,int[] post,Checkpoint checkpoint){
            int n=allowed.length;int[] rank=new int[n+1],idom=new int[n+1];Arrays.fill(rank,-1);Arrays.fill(idom,-1);for(int i=0;i<rpo.size();i++)rank[rpo.get(i)]=i;idom[root]=root;
            boolean changed=true;while(changed){changed=false;for(int i=1;i<rpo.size();i++){
                checkpoint.check();int v=rpo.get(i),next=virtualRoots.contains(v)?root:-1;
                for(int p:pred.get(v))if(allowed[p]&&idom[p]!=-1)next=next==-1?p:intersect(next,p,idom,rank,checkpoint);
                if(next!=-1&&idom[v]!=next){idom[v]=next;changed=true;}
            }}
            List<List<Integer>> tree=new ArrayList<>();for(int i=0;i<=n;i++)tree.add(new ArrayList<>());for(int v:rpo)if(v!=root){if(idom[v]<0)throw new IllegalStateException("Dominator missing from actual domain");tree.get(idom[v]).add(v);}
            int[] cursor=new int[n+1];ArrayDeque<Integer> stack=new ArrayDeque<>();int time=0;stack.push(root);pre[root]=time++;
            while(!stack.isEmpty()){checkpoint.check();int v=stack.peek();if(cursor[v]>=tree.get(v).size())post[stack.pop()]=time++;else{int child=tree.get(v).get(cursor[v]++);pre[child]=time++;stack.push(child);}}
        }
        private static int intersect(int a,int b,int[] idom,int[] rank,Checkpoint checkpoint){while(a!=b){checkpoint.check();while(rank[a]>rank[b])a=idom[a];while(rank[b]>rank[a])b=idom[b];}return a;}
    }
}
