package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8TypedCore.*;
import java.util.*;

/** Deterministic shared protected type/function identity population of the actually resolved D10 graph. */
final class R8NativeResolvedIndices {
    private R8NativeResolvedIndices(){}
    record Local(Map<String,Long> types,Map<String,Long> functions,Map<String,Long> importCodes){Local{types=Map.copyOf(types);functions=Map.copyOf(functions);importCodes=Map.copyOf(importCodes);}}
    record Resolved(Local local,ContentRef proof){}
    private record TypeKey(String id,String closure)implements Comparable<TypeKey>{@Override public int compareTo(TypeKey other){int idOrder=id.compareTo(other.id);return idOrder==0?closure.compareTo(other.closure):idOrder;}}
    private record FunctionKey(R8ModuleResolver.ModuleKey module,String function)implements Comparable<FunctionKey>{
        @Override public int compareTo(FunctionKey other){int compared=module.moduleId().compareTo(other.module.moduleId());if(compared!=0)return compared;compared=module.moduleVersion().compareTo(other.module.moduleVersion());if(compared!=0)return compared;compared=module.semanticVersion().compareTo(other.module.semanticVersion());if(compared!=0)return compared;compared=module.sourceSha256().compareTo(other.module.sourceSha256());return compared!=0?compared:function.compareTo(other.function);}
    }
    static Resolved build(R8EvidenceStore store,R8ModuleResolver.ResolvedGraph actual,Graph selected,R8Budget.Profile budget,String artifactId,R8SymbolJson.Checkpoint check){
        check.check();store.verifyPresent(actual.graphRef());List<R8ModuleResolver.Module> modules=actual.resolution().modules();require(!modules.isEmpty()&&modules.stream().anyMatch(m->m.graph()==selected)&&modules.stream().allMatch(m->m.graph().target()==selected.target()),"Actual common native registry graph/target differs");
        TreeSet<TypeKey> typeKeys=new TreeSet<>();TreeSet<FunctionKey> functionKeys=new TreeSet<>();Map<R8ModuleResolver.ModuleKey,Map<String,TypeKey>> moduleTypes=new LinkedHashMap<>();
        for(var module:modules){check.check();Graph graph=module.graph();Map<String,TypeKey> own=new TreeMap<>();for(String id:graph.types().keySet()){
                check.check();TypeKey key=new TypeKey(id,closure(graph,id,budget,check));require(own.putIfAbsent(id,key)==null,"Duplicate exact local native type identity");typeKeys.add(key);
            }require(moduleTypes.putIfAbsent(module.key(),Map.copyOf(own))==null,"Duplicate exact resolved module key");for(String id:graph.functions().keySet())require(functionKeys.add(new FunctionKey(module.key(),id)),"Duplicate exact resolved function identity");}
        Map<TypeKey,Long> types=new TreeMap<>();Map<FunctionKey,Long> functions=new TreeMap<>();long ordinal=1;for(TypeKey key:typeKeys)types.put(key,ordinal++);ordinal=1;for(FunctionKey key:functionKeys)functions.put(key,ordinal++);
        Map<Graph,R8ModuleResolver.ModuleKey> moduleKeys=new IdentityHashMap<>();for(var module:modules)moduleKeys.put(module.graph(),module.key());Map<FunctionKey,R8ModuleResolver.Import> imports=new TreeMap<>();for(var imported:actual.resolution().imports())if(imported.module()!=null&&imported.function()!=null){check.check();FunctionKey alias=new FunctionKey(Objects.requireNonNull(moduleKeys.get(imported.owner())),imported.declaration().id());require(imports.putIfAbsent(alias,imported)==null,"Duplicate exact resolved function import code identity");store.verifyPresent(imported.evidence());}
        Map<FunctionKey,Long> importCodes=new TreeMap<>();for(var alias:imports.keySet()){check.check();importCodes.put(alias,ordinal++);}
        List<Map<String,Object>> moduleRows=new ArrayList<>();Local local=null;
        for(var module:modules.stream().sorted(Comparator.comparing((R8ModuleResolver.Module m)->m.key().moduleId()).thenComparing(m->m.key().moduleVersion()).thenComparing(m->m.key().semanticVersion()).thenComparing(m->m.key().sourceSha256())).toList()){
            check.check();Map<String,Long> t=new TreeMap<>(),f=new TreeMap<>(),a=new TreeMap<>();for(var entry:moduleTypes.get(module.key()).entrySet())t.put(entry.getKey(),types.get(entry.getValue()));for(String id:module.graph().functions().keySet())f.put(id,functions.get(new FunctionKey(module.key(),id)));for(var alias:importCodes.entrySet())if(alias.getKey().module().equals(module.key()))a.put(alias.getKey().function(),alias.getValue());Local own=new Local(t,f,a);if(module.graph()==selected){require(local==null,"Selected native registry module appears twice");local=own;}
            moduleRows.add(Json.obj("module",module.key().wire(),"type_indices",decimal(t),"function_indices",decimal(f),"import_code_indices",decimal(a)));
        }
        require(local!=null,"Actual selected local native registry projection unavailable");
        List<Map<String,Object>> typeRows=types.entrySet().stream().map(e->Json.obj("type_id",e.getKey().id(),"semantic_closure_sha256",e.getKey().closure(),"index",Long.toString(e.getValue()))).toList();
        List<Map<String,Object>> functionRows=functions.entrySet().stream().map(e->Json.obj("module",e.getKey().module().wire(),"function_id",e.getKey().function(),"index",Long.toString(e.getValue()))).toList();
        List<Map<String,Object>> importRows=new ArrayList<>();for(var entry:imports.entrySet()){var imported=entry.getValue();Long owner=functions.get(new FunctionKey(imported.module().key(),imported.function().id()));require(owner!=null,"Actual resolved import code identity has no owning function registry entry");importRows.add(Json.obj("module",entry.getKey().module().wire(),"import_id",entry.getKey().function(),"code_index",Long.toString(importCodes.get(entry.getKey())),"owning_module",imported.module().key().wire(),"owning_function_id",imported.function().id(),"owning_function_index",Long.toString(owner),"actual_resolution_ref",imported.evidence().wire()));}
        byte[] canonical=Json.canonicalBytes(Json.obj("kind","NATIVE_RESOLVED_PROTECTED_IDENTITY_POPULATION","state","COMPILE_PLAN","resolved_graph_ref",actual.graphRef().wire(),"target",selected.target().id,"type_identity_rows",typeRows,"function_identity_rows",functionRows,"import_code_identity_rows",importRows,"module_projections",moduleRows,"runtime_registration","NOT_RUN"),budget.cap("per_file_bytes"),Math.toIntExact(budget.cap("parse_depth")),check::check);
        String sha=Archive.sha256(canonical);List<ContentRef> existing=store.references().stream().filter(ref->ref.present()&&"application/json".equals(ref.mediaType())&&ref.sha256().equals(sha)&&ref.sizeBytes()==canonical.length).toList();ContentRef proof;
        if(existing.isEmpty())proof=store.putBytes(artifactId,"application/json",canonical);else{require(existing.size()==1&&Arrays.equals(store.readVerified(existing.get(0)),canonical),"Actual resolved identity population evidence ambiguous");proof=existing.get(0);}
        return new Resolved(local,proof);
    }
    private static Map<String,Object> decimal(Map<String,Long> values){Map<String,Object> out=new TreeMap<>();values.forEach((key,value)->out.put(key,Long.toString(value)));return out;}
    /** Include the exact transitive nominal definition/signature dependencies; recursive references terminate by exact TypeId. */
    private static String closure(Graph graph,String root,R8Budget.Profile budget,R8SymbolJson.Checkpoint check){
        Set<String> visited=new HashSet<>();Deque<String> pending=new ArrayDeque<>();pending.add(root);Map<String,Object> typeRows=new TreeMap<>(),signatures=new TreeMap<>();
        while(!pending.isEmpty()){
            check.check();String id=pending.removeFirst();if(!visited.add(id)||id.equals("void")&&!root.equals("void"))continue;Type type=graph.types().get(id);require(type!=null,"Actual native type closure references another absent TypeId "+id);
            typeRows.put(id,Json.obj("syntax",R8NumericDomain.wireValue(type.syntax()),"definition",R8NumericDomain.wireValue(type.definition()),"kind",type.kind().wire(),"copyable",type.copyable(),"movable",type.movable(),"comparable",type.comparable(),"linear",type.linear(),"nominal_state",type.nominalState().name(),"components",type.components().stream().map(c->Json.obj("id",c.id(),"type_id",c.typeId(),"tag",c.tag()==null?null:c.tag().toString())).toList()));
            for(Component member:type.components())if(member.typeId()!=null)pending.add(member.typeId());
            switch(type.kind()){
                case ARRAY,VECTOR,DYNAMIC_ARRAY->pending.add(type.elementTypeId());case REFERENCE,RAW_PTR->pending.add(type.referentTypeId());case TASK,THREAD->pending.add(type.field("result_type"));case VARIANT->pending.add(type.field("tag_type"));
                case FUNCTION_REF->{Signature signature=graph.signatures().get(type.field("signature"));require(signature!=null,"Actual native function reference signature unavailable");signatures.put(signature.id(),R8NumericDomain.wireValue(signature.syntax()));for(ParamSpec param:signature.parameters())pending.add(param.type().id());if(signature.resultType()!=null)pending.add(signature.resultType().id());}
                default->{}
            }
        }
        return Archive.sha256(Json.canonicalBytes(Json.obj("root_type_id",root,"types",typeRows,"signatures",signatures),budget.cap("per_file_bytes"),Math.toIntExact(budget.cap("parse_depth")),check::check));
    }
    private static void require(boolean condition,String reason){if(!condition)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
}
