package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8TypedCore.*;
import aic.R8ResultTypes.*;
import java.math.BigInteger;
import java.util.*;

/** D08 static domain checks. Dynamic authority, liveness and byte validity remain pre-effect guards. */
final class R8MemoryDomain implements BoundaryResolver {
    private static final String ROWS="DP08_FinalOperationRows.jsonl",MIXED_ROWS="DP07_FinalOperationRows.jsonl";
    private static final Set<String> MIXED=Set.of("dynamic_array.borrow_element","dynamic_array.capacity","dynamic_array.get","dynamic_array.length","dynamic_array.new","dynamic_array.pop","dynamic_array.push","dynamic_array.resize","dynamic_array.set","global.read","global.write","value.copy","value.move");
    private static final Set<String> OPS=Set.of("alloc","free","ref.null","ref.addr.local","ref.addr.global","extern.region.register","extern.region.release","ref.addr.extern","ref.offset","ref.index","ref.addr.field","ref.subobject","ref.is_null","ref.eq","ref.diff","ref.order","ref.borrow.read","ref.borrow.write","ref.borrow.release","ref.owner.transfer","ref.share.sync","load","store","load.volatile","store.volatile","load.bytes","store.bytes","memcpy","memmove","memset","ref.to.raw","raw.to.int","raw.from.int","raw.offset","raw.to.ref","raw.load","raw.store","vector.load","vector.store","vector.masked_load","vector.masked_store");
    private static final Set<String> EFFECT=Set.of("extern.region.register","extern.region.release","load.volatile","store.volatile","raw.load","raw.store");
    private static final Set<String> WRITE=Set.of("free","extern.region.release","store","store.volatile","store.bytes","memcpy","memmove","memset","raw.store","vector.store","vector.masked_store");
    private static final Set<String> OWNERSHIP=Set.of("free","ref.borrow.read","ref.borrow.write","ref.borrow.release","ref.owner.transfer","ref.share.sync","load","store","store.bytes","memcpy","memmove","memset","extern.region.release");
    private static final class Registry {
        final Map<String,Map<String,Object>> rows=new LinkedHashMap<>(),boundary=new LinkedHashMap<>();
        final Map<String,Set<String>> rights=new LinkedHashMap<>();
        Registry(){
            R8Product p=R8Product.current();
            for(Map<String,Object> row:p.linesAsset(ROWS))if(rows.putIfAbsent(Json.text(row.get("op_id")),row)!=null)throw defect("Duplicate memory contract");
            if(!rows.keySet().equals(OPS))throw defect("Frozen memory operation population differs");
            for(Map<String,Object> row:p.linesAsset("DP10_RegionBoundaryAuthorityDesign.jsonl"))if(row.get("op_id") instanceof String op)boundary.put(op,row);
            for(Map<String,Object> row:p.linesAsset("DP10_FinalCapabilityRegistry.jsonl"))for(Object raw:Json.array(row.get("rights_classes"))){
                Map<String,Object> cls=Json.object(raw);String id=Json.text(Json.object(cls.get("type_decl")).get("id"));
                if(rights.putIfAbsent(id,Set.copyOf(Json.array(cls.get("rights")).stream().map(Json::text).toList()))!=null)throw defect("Duplicate capability nominal class");
            }
        }
    }
    private static final class Holder {static final Registry REGISTRY=new Registry();}
    static boolean supports(String opcode){return Holder.REGISTRY.rows.containsKey(opcode)||MIXED.contains(opcode);}
    private final R8EvidenceStore store; private final String prefix;
    private final Map<String,ContentRef> contracts=new LinkedHashMap<>();private final Set<List<String>> emitted=new HashSet<>();
    R8MemoryDomain(R8EvidenceStore store,String prefix){this.store=Objects.requireNonNull(store);this.prefix=Objects.requireNonNull(prefix);}

    R8SemanticValidation.Check verify(Graph graph,Function function,R8OpcodeValidator.BoundNode bound,R8OpcodeValidator.DomainRequirement requirement,R8SymbolJson.Checkpoint checkpoint){
        checkpoint.check();Node node=bound.node();
        if(!supports(node.opId())||!requirement.opId().equals(node.opId())||!requirement.nodeId().equals(node.id()))throw defect("Actual D08 domain requirement differs");
        Context context=context(graph,function,bound);
        if(MIXED.contains(node.opId()))return verifyMixed(context,checkpoint);
        validate(context,checkpoint);
        if(!emitted.add(List.of(graph.moduleId(),function.id(),node.id())))return new R8SemanticValidation.Check(List.of());
        Map<String,Object> row=Holder.REGISTRY.rows.get(node.opId());ContentRef evidence=contracts.get(node.opId());
        if(evidence==null){evidence=store.putBytes(prefix+"-memory-guard-"+contracts.size(),"application/json",R8Product.current().exactRowAsset(ROWS,"op_id",node.opId()));contracts.put(node.opId(),evidence);}
        List<Map<String,Object>> guards=new ArrayList<>();String op=node.opId();boolean external=external(context),managedEffect=WRITE.contains(op)||op.equals("alloc")||OWNERSHIP.contains(op);
        for(Object item:Json.array(row.get("guard_contract_refs"))){
            String id=Json.text(item),domain;
            if(id.equals("DP08-RUNTIME-HELPERS")||id.equals("DP08-RUNTIME-PROOF")||op.equals("ref.null")&&!id.equals("DP08-FINAL-GUARD"))continue;
            domain=switch(id){case "DP08-FINAL-STATE","DP08-FINAL-ALLOCATION"->"LIFETIME";case "DP08-FINAL-POINTER","DP08-FINAL-VECTOR-ATOMIC","DP08-FINAL-BYTES"->"BOUNDS";case "DP08-FINAL-GUARD"->"RESOURCE";case "DP08-FINAL-EXTERN-RAW"->"EFFECT";case "DP08-FINAL-OWNERSHIP","DP08-FINAL-LOAD-TRANSFER","DP09-CLEANUP-OWNERSHIP"->"OWNERSHIP";case "DP11-FINAL-RACE","DP11-FINAL-SHARE-RETIRE"->"CONCURRENCY";default->throw defect("Unknown memory guard contract "+id);};
            String before=external?"BEFORE_EXTERNAL_START":domain.equals("OWNERSHIP")?"BEFORE_OWNERSHIP_COMMIT":managedEffect?"BEFORE_MANAGED_EFFECT":"BEFORE_SEMANTIC_OPERATION";
            String failure=domain.equals("RESOURCE")?"LIMIT_OR_TIMEOUT":external&&domain.equals("EFFECT")?"BLOCKED_OR_DENIED":external?"TYPED_RESULT":op.equals("alloc")&&"RETURN_ERROR".equals(context.attributes().get("failure_mode"))?"TYPED_RESULT":"TYPED_TRAP";
            guards.add(Json.obj("node",R8SemanticValidation.entity(graph.moduleId(),function.id(),node.blockId(),node.phi()?"PHI":node.terminator()?"TERMINATOR":"INSTRUCTION",node.id()),"validator_id",bound.validatorId(),"transition_id",bound.transitionId(),"guard_id","G.memory."+id,"contract_ref",evidence.wire(),"domain",domain,"precedes",before,"failure_class",failure));
        }
        return new R8SemanticValidation.Check(guards);
    }
    private static Context context(Graph graph,Function function,R8OpcodeValidator.BoundNode bound){
        Node node=bound.node();Map<String,List<Type>> operands=new LinkedHashMap<>();List<Object> rows=Json.array(bound.row().get("operand_validation"));
        for(int i=0;i<rows.size();i++){
            Map<String,Object> role=Json.object(rows.get(i));String name=Json.text(role.get("role"));var slot=node.operands().get(i);
            String cardinality=Json.text(Json.object(role.get("cardinality")).get("kind"));List<R8SymbolCodec.Value> values=switch(cardinality){case "ONE"->List.of(slot);case "OPTION"->{var value=R8TypedCore.option(slot);yield value==null?List.of():List.of(value);}case "LIST"->R8TypedCore.seq(slot);default->throw defect("Unknown memory operand cardinality");};
            List<Type> actual=new ArrayList<>();for(var raw:values){var r=R8TypedCore.record(raw);if(!"VALUE".equals(R8TypedCore.text(r,"kind")))continue;ValueDef value=function.value(R8TypedCore.text(r,"id"));if(value==null)throw fault(node,"Unknown exact memory operand "+name);actual.add(value.type());}operands.put(name,List.copyOf(actual));
        }
        return new Context(graph,function,null,bound,node.attributes()==null?Map.of():Json.object(R8NumericDomain.wireValue(node.attributes())),operands);
    }
    private static Type operand(Context c,String role){List<Type> list=c.operandTypes().get(role);if(list==null||list.size()!=1)throw fault(c,"Expected one exact operand "+role);return list.get(0);}
    private static Type role(Context c,String name,TypeKind kind){Type t=operand(c,name);require(c,t.kind()==kind,"Operand "+name+" must be "+kind.wire());return t;}
    private static String attr(Context c,String name){Object raw=c.attributes().get(name);if(raw instanceof String s)return s;if(raw instanceof Map<?,?> map){if(map.get("id") instanceof String s)return s;Object value=map.get("value");if(value instanceof String s)return s;if(value instanceof Map<?,?> v&&v.get("id") instanceof String s)return s;}throw fault(c,"Invalid attribute "+name);}
    private static Type type(Context c,String id){Type type=c.graph().type(id);require(c,type!=null&&!type.isVoid(),"Unknown finite memory type "+id);return type;}
    private static Type referent(Context c,Type ref){return type(c,ref.referentTypeId());}
    private static boolean write(Type t){return "RW".equals(t.field("rights"));}
    private static boolean nullable(Type t){return R8TypedCore.bool(t.definition(),"nullable");}
    private static boolean owner(Type t){return "OWNER".equals(t.field("ownership"));}
    private static boolean shared(Type t){return "SHARED_SYNC".equals(t.field("ownership"));}
    private static boolean external(Context c){return EFFECT.contains(c.node().node().opId())||"EXTERNAL".equals(c.attributes().get("boundary_mode"));}
    private static void same(Context c,Type a,Type b){require(c,a!=null&&b!=null&&a.id().equals(b.id()),"Exact TypeId differs");}
    private static void finite(Context c,Type t,R8SymbolJson.Checkpoint check,boolean storable){R8LogicalLayout.Layout layout=R8LogicalLayout.compute(c.graph(),null,check).get(t.id());require(c,layout.storage()!=R8LogicalLayout.Storage.UNSIZED&&(!storable||Set.of(R8LogicalLayout.Storage.STORABLE,R8LogicalLayout.Storage.MANAGED_STORABLE).contains(layout.storage())),"Exact finite storable memory layout required for "+t.id());}
    private static Type referenceResult(Context c){Type result=c.node().node().resultType();require(c,result!=null&&result.kind()==TypeKind.REFERENCE,"Exact reference result TypeRef required");return result;}
    private static void qualified(Context c,Type out,Type pointed,String ownership,String requiredRights,String mode,boolean nullable){
        require(c,out.kind()==TypeKind.REFERENCE&&out.referentTypeId().equals(pointed.id())&&out.field("ownership").equals(ownership)&&out.field("rights").equals(requiredRights)&&out.field("access_mode").equals(mode)&&nullable(out)==nullable,"Result reference qualifiers differ from independent memory rule");
    }
    private static void narrow(Context c,Type base,Type out,Type pointed,boolean sameOwner){
        require(c,out.kind()==TypeKind.REFERENCE&&out.referentTypeId().equals(pointed.id())&&(!write(out)||write(base))&&base.field("access_mode").equals(out.field("access_mode"))&&(!nullable(out)||nullable(base)),"Reference projection widens type, rights, access or nullability");
        String baseOwner=base.field("ownership"),outOwner=out.field("ownership");
        require(c,sameOwner?baseOwner.equals(outOwner):outOwner.equals("NONOWNING")||(!owner(base)&&!shared(base)&&baseOwner.equals(outOwner)),"Reference projection duplicates or invents ownership");
    }
    private static void cap(Context c,String name,String kind,String... required){Type cap=role(c,name,TypeKind.CAPABILITY_HANDLE);Set<String> rights=Holder.REGISTRY.rights.get(cap.id());require(c,cap.field("kind_id").equals(kind)&&rights!=null&&rights.containsAll(List.of(required)),"Exact capability kind/rights class incompatible with memory action");}
    private static void ordinary(Context c,Type ref,boolean writing){require(c,!shared(ref)&&!"ATOMIC".equals(ref.field("access_mode"))&&(!writing||write(ref)),"Ordinary access requires live non-control non-atomic reference and exact rights");}
    private static String resultId(Context c){Type result=c.node().node().resultType();return result==null?"void":result.id();}
    private static Type resultArgument(Context c,String family,java.util.function.Function<Type,List<String>> args,java.util.function.Predicate<Type> eligible){
        List<Type> matches=c.graph().types().values().stream().filter(eligible).filter(t->R8ResultTypes.helperId(family,args.apply(t)).equals(resultId(c))).toList();
        require(c,matches.size()==1,"Exact independently constrained nominal result argument unavailable: "+family);return matches.get(0);
    }
    private R8SemanticValidation.Check verifyMixed(Context c,R8SymbolJson.Checkpoint checkpoint){
        validateMixed(c,checkpoint);Node node=c.node().node();String op=node.opId();
        if(!emitted.add(List.of(c.graph().moduleId(),c.function().id(),node.id())))return new R8SemanticValidation.Check(List.of());
        ContentRef evidence=contracts.get(op);if(evidence==null){evidence=store.putBytes(prefix+"-memory-guard-"+contracts.size(),"application/json",R8Product.current().exactRowAsset(MIXED_ROWS,"op_id",op));contracts.put(op,evidence);}
        boolean mutating=Set.of("dynamic_array.new","dynamic_array.pop","dynamic_array.push","dynamic_array.resize","dynamic_array.set","dynamic_array.borrow_element","global.write","value.move").contains(op);
        List<String> domains=new ArrayList<>(List.of("LIFETIME","RESOURCE","OWNERSHIP"));if(op.startsWith("dynamic_array.")||op.startsWith("global."))domains.add("BOUNDS");
        List<Map<String,Object>> guards=new ArrayList<>();for(String domain:domains){String before=domain.equals("OWNERSHIP")&&mutating?"BEFORE_OWNERSHIP_COMMIT":mutating?"BEFORE_MANAGED_EFFECT":"BEFORE_SEMANTIC_OPERATION";
            guards.add(Json.obj("node",R8SemanticValidation.entity(c.graph().moduleId(),c.function().id(),node.blockId(),node.phi()?"PHI":node.terminator()?"TERMINATOR":"INSTRUCTION",node.id()),"validator_id",c.node().validatorId(),"transition_id",c.node().transitionId(),"guard_id","G.memory.mixed."+domain,"contract_ref",evidence.wire(),"domain",domain,"precedes",before,"failure_class",domain.equals("RESOURCE")?"LIMIT_OR_TIMEOUT":"TYPED_TRAP"));}
        return new R8SemanticValidation.Check(guards);
    }
    private static void validateMixed(Context c,R8SymbolJson.Checkpoint check){
        check.check();String op=c.node().node().opId();Type result=c.node().node().resultType();
        if(op.startsWith("dynamic_array.")){
            Type array=op.equals("dynamic_array.new")?result:role(c,"array",TypeKind.DYNAMIC_ARRAY);require(c,array!=null&&array.kind()==TypeKind.DYNAMIC_ARRAY,"Exact dynamic array owner required");Type element=type(c,array.elementTypeId());finite(c,element,check,true);
            if(op.equals("dynamic_array.borrow_element")){boolean read="read".equals(attr(c,"borrow_kind"));qualified(c,referenceResult(c),element,read?"BORROW_READ":"BORROW_WRITE",read?"RO":"RW","ORDINARY",false);}
        }else if(op.startsWith("global.")){
            var source=R8TypedCore.record(c.node().node().operands().get(0));Decl global=c.graph().globals().get(R8TypedCore.text(source,"id"));require(c,global!=null,"Exact global declaration required");Type t=global.type();finite(c,t,check,true);
            if(op.equals("global.read")){same(c,t,result);require(c,t.copyable(),"Managed global read is COPY only");}else{same(c,t,operand(c,"value"));require(c,!"immutable".equals(R8TypedCore.text(global.syntax(),"mutability")),"Global write requires actual mutable declaration");}
        }else{Type t=operand(c,"value");same(c,t,result);require(c,op.equals("value.copy")?t.copyable():t.movable(),"Exact value lifecycle forbids the selected transfer");}
    }
    private static void validate(Context c,R8SymbolJson.Checkpoint check){
        check.check();String op=c.node().node().opId();Type base,out,t;
        switch(op){
            case "alloc"->{t=type(c,attr(c,"type"));finite(c,t,check,true);allocation(c);}
            case "free"->{base=role(c,"base",TypeKind.REFERENCE);require(c,owner(base)&&write(base),"free requires exact exclusive owner reference");}
            case "ref.null"->{out=referenceResult(c);same(c,out,type(c,attr(c,"type")));require(c,nullable(out),"Null requires nullable reference declaration");}
            case "ref.addr.local"->{
                Node local=c.function()==null?null:c.function().node(attr(c,"local_id"));Node node=c.node().node();
                require(c,local!=null&&local.opId().equals("alloc")&&"STACK".equals(Json.object(R8NumericDomain.wireValue(local.attributes())).get("kind")),"Local address requires exact same-function STACK alloc");
                require(c,local.blockId().equals(node.blockId())?local.ordinal()<node.ordinal():c.function().dominance().dominates(local.blockId(),node.blockId()),"STACK allocation must dominate local address");
                String target=identity(Json.object(R8NumericDomain.wireValue(local.attributes())).get("type"));out=referenceResult(c);
                require(c,out.referentTypeId().equals(target)&&!nullable(out)&&"NONOWNING".equals(out.field("ownership"))&&"ORDINARY".equals(out.field("access_mode")),"Local address cannot duplicate exclusive STACK owner or change referent");
            }
            case "ref.addr.global"->{
                Decl global=c.graph().globals().get(attr(c,"global_id"));require(c,global!=null,"Exact global declaration unavailable");out=referenceResult(c);
                require(c,out.referentTypeId().equals(global.type().id())&&!nullable(out)&&"NONOWNING".equals(out.field("ownership"))&&"ORDINARY".equals(out.field("access_mode"))&&(!write(out)||!"immutable".equals(R8TypedCore.text(global.syntax(),"mutability"))),"Global reference cannot invent owner, mutability or referent");
            }
            case "extern.region.register"->{
                base=role(c,"raw",TypeKind.RAW_PTR);t=type(c,attr(c,"type"));same(c,t,referent(c,base));finite(c,t,check,true);
                Map<String,Object> deallocator=Json.object(c.attributes().get("deallocator"));boolean transferred="TRANSFERRED".equals(attr(c,"ownership"));
                require(c,transferred=="SOME".equals(deallocator.get("kind")),"Transferred region requires exact declared deallocator; borrowed region cannot acquire one");
                if(transferred){String function=identity(deallocator.get("value"));require(c,c.graph().functions().containsKey(function),"Unknown exact region deallocator");}effectBinding(c);
            }
            case "extern.region.release"->{role(c,"base",TypeKind.REFERENCE);effectBinding(c);}
            case "ref.addr.extern"->{base=role(c,"registered",TypeKind.REFERENCE);narrow(c,base,referenceResult(c),referent(c,base),false);}
            case "ref.offset"->{base=role(c,"base",TypeKind.REFERENCE);require(c,!shared(base),"Shared control must first derive its bounded scoped view");narrow(c,base,referenceResult(c),referent(c,base),!owner(base));finite(c,referent(c,base),check,false);}
            case "ref.index"->{base=role(c,"base",TypeKind.REFERENCE);require(c,!shared(base),"Shared control must first derive its bounded scoped view");t=type(c,attr(c,"element_type"));same(c,t,referent(c,base));narrow(c,base,referenceResult(c),t,!owner(base));finite(c,t,check,false);}
            case "ref.addr.field"->{
                base=role(c,"base",TypeKind.REFERENCE);require(c,!shared(base),"Shared control must first derive its bounded scoped view");Type aggregate=referent(c,base);String field=attr(c,"field_id");
                require(c,Set.of(TypeKind.RECORD,TypeKind.TUPLE,TypeKind.UNION,TypeKind.VARIANT).contains(aggregate.kind()),"Field reference requires exact aggregate type");
                Component member=aggregate.components().stream().filter(x->x.id().equals(field)).findFirst().orElseThrow(()->fault(c,"Unknown aggregate FieldId/PositionId"));
                t=type(c,member.typeId());finite(c,t,check,true);narrow(c,base,referenceResult(c),t,false);
            }
            case "ref.subobject"->{base=role(c,"base",TypeKind.REFERENCE);out=referenceResult(c);narrow(c,base,out,referent(c,base),!shared(base)&&!owner(base));if(shared(base))require(c,!nullable(out)&&"NONOWNING".equals(out.field("ownership")),"Shared control only creates nonnullable scoped nonowner view");}
            case "ref.is_null"->role(c,"p",TypeKind.REFERENCE);
            case "ref.eq","ref.diff","ref.order"->{base=role(c,"a",TypeKind.REFERENCE);out=role(c,"b",TypeKind.REFERENCE);same(c,referent(c,base),referent(c,out));if(!op.equals("ref.eq"))finite(c,referent(c,base),check,false);}
            case "ref.borrow.read","ref.borrow.write"->{
                base=role(c,"owner",TypeKind.REFERENCE);boolean exclusive=op.endsWith("write");require(c,owner(base)&&(!exclusive||write(base)),"Borrow requires compatible owner rights");
                qualified(c,referenceResult(c),referent(c,base),exclusive?"BORROW_WRITE":"BORROW_READ",exclusive?"RW":"RO",base.field("access_mode"),false);attr(c,"extent");
            }
            case "ref.borrow.release"->{base=role(c,"borrow",TypeKind.REFERENCE);require(c,Set.of("BORROW_READ","BORROW_WRITE","SHARED_SYNC").contains(base.field("ownership")),"Only exact lease/shared control may be released");}
            case "ref.owner.transfer"->{base=role(c,"base",TypeKind.REFERENCE);require(c,owner(base),"Transfer requires exclusive owner");same(c,base,referenceResult(c));attr(c,"boundary_ref");}
            case "ref.share.sync"->{base=role(c,"base",TypeKind.REFERENCE);require(c,owner(base),"Shared synchronization requires exclusive owner");out=referenceResult(c);boolean atomic="ATOMIC_ONLY".equals(attr(c,"mode"));cap(c,"sync",atomic?"SYNC":"MUTEX",atomic?"SHARE_ATOMIC_ONLY":"SHARE_PROTECTED");qualified(c,out,referent(c,base),"SHARED_SYNC",out.field("rights"),atomic?"ATOMIC":"MUTEX_PROTECTED",false);require(c,!write(out)||write(base),"Shared scope cannot widen owner rights");}
            case "load","store","load.volatile","store.volatile"->{
                base=role(c,"p",TypeKind.REFERENCE);t=referent(c,base);ordinary(c,base,op.startsWith("store")||"MOVE".equals(c.attributes().get("transfer")));finite(c,t,check,true);
                if(op.startsWith("store"))same(c,t,operand(c,"v"));
                if(op.equals("load")){same(c,t,c.node().node().resultType());require(c,"COPY".equals(attr(c,"transfer"))?t.copyable():t.movable(),"Exact transfer mode incompatible with referent lifecycle");}
                if(op.contains(".volatile")){require(c,Set.of(TypeKind.BOOL,TypeKind.INT,TypeKind.FLOAT).contains(t.kind()),"Volatile effect requires exact scalar carrier");effectBinding(c);}
            }
            case "load.bytes","store.bytes"->{base=role(c,"p",TypeKind.REFERENCE);ordinary(c,base,op.equals("store.bytes"));}
            case "memcpy","memmove"->{ordinary(c,role(c,"dst",TypeKind.REFERENCE),true);ordinary(c,role(c,"src",TypeKind.REFERENCE),false);}
            case "memset"->ordinary(c,role(c,"dst",TypeKind.REFERENCE),true);
            case "ref.to.raw"->{base=role(c,"p",TypeKind.REFERENCE);rawResult(c,referent(c,base));cap(c,"cap","RAW_MEMORY","EXPORT_REFERENCE");attr(c,"boundary_ref");}
            case "raw.to.int"->{role(c,"p",TypeKind.RAW_PTR);cap(c,"cap","RAW_MEMORY");width(c);}
            case "raw.from.int"->{t=type(c,attr(c,"type"));rawResult(c,t);cap(c,"cap","RAW_MEMORY","CREATE_BITS");width(c);}
            case "raw.offset"->{base=role(c,"p",TypeKind.RAW_PTR);rawResult(c,referent(c,base));same(c,base,c.node().node().resultType());cap(c,"cap","RAW_MEMORY","OFFSET_WITHIN_APPROVED_SCOPE");width(c);}
            case "raw.to.ref"->{base=role(c,"p",TypeKind.RAW_PTR);out=referenceResult(c);Type region=role(c,"region",TypeKind.REFERENCE);t=type(c,attr(c,"type"));same(c,t,referent(c,base));narrow(c,region,out,t,false);require(c,out.field("rights").equals(attr(c,"rights"))&&!nullable(out),"Raw reimport requires exact narrow nonnullable requested rights");cap(c,"cap","RAW_MEMORY","IMPORT_REGISTERED_REFERENCE");attr(c,"proof");finite(c,t,check,true);}
            case "raw.load","raw.store"->{base=role(c,"addr",TypeKind.RAW_PTR);t=referent(c,base);finite(c,t,check,true);require(c,Set.of(TypeKind.BOOL,TypeKind.INT,TypeKind.FLOAT).contains(t.kind()),"Raw typed effect requires exact scalar carrier");if(op.equals("raw.store"))same(c,t,operand(c,"v"));effectBinding(c);}
            case "vector.load","vector.store","vector.masked_load","vector.masked_store"->{
                base=role(c,"base",TypeKind.REFERENCE);ordinary(c,base,WRITE.contains(op));
                if(external(c)){String right=WRITE.contains(op)?"WRITE_VECTOR":"READ_VECTOR";if(Boolean.TRUE.equals(c.attributes().get("volatile")))cap(c,"cap","EXTERNAL_REGION",right,WRITE.contains(op)?"VOLATILE_WRITE":"VOLATILE_READ");else cap(c,"cap","EXTERNAL_REGION",right);effectToken(c);attr(c,"boundary_ref");}
            }
            default->throw defect("Unknown D08 opcode "+op);
        }
    }
    private static String identity(Object raw){if(raw instanceof String s)return s;if(raw instanceof Map<?,?> m&&m.get("id") instanceof String id)return id;throw defect("Exact selected memory identity unavailable");}
    private static void rawResult(Context c,Type pointee){Type out=c.node().node().resultType();require(c,out!=null&&out.kind()==TypeKind.RAW_PTR&&out.referentTypeId().equals(pointee.id()),"Raw pointer exact referent differs");}
    private static void width(Context c){require(c,"64".equals(attr(c,"width")),"Admitted targets use exact 64-bit pointer width");}
    private static Type effectToken(Context c){return role(c,"effect",TypeKind.EFFECT_TOKEN);}
    private static boolean allocReference(Type candidate,Type pointed){return candidate.kind()==TypeKind.REFERENCE&&candidate.referentTypeId().equals(pointed.id())&&!nullable(candidate)&&owner(candidate)&&write(candidate)&&"ORDINARY".equals(candidate.field("access_mode"));}
    private static BoundaryBinding allocation(Context c){
        Type pointed=type(c,attr(c,"type"));Type out=c.node().node().resultType(),reference;require(c,out!=null,"Allocation must carry exact result");
        if("TRAP".equals(attr(c,"failure_mode"))){reference=out;require(c,allocReference(reference,pointed),"Allocation must return exact nonnullable exclusive RW owner reference");}
        else {String e=R8ResultTypes.helperId("AllocError",List.of());reference=resultArgument(c,"ErrorResult",r->List.of(r.id(),e),r->allocReference(r,pointed));}
        return new BoundaryBinding(out.id(),Map.of("REFERENCE",reference.id()),"DP08-FINAL-ALLOCATION");
    }
    private static BoundaryBinding effectBinding(Context c){
        String op=c.node().node().opId();String domain=effectToken(c).field("effect_domain");Map<String,Object> binding=Holder.REGISTRY.boundary.get(op);if(binding==null)throw defect("Exact region boundary rule unavailable");
        cap(c,"cap",Json.text(binding.get("kind_id")),Json.text(binding.get("required_right")));attr(c,Json.text(binding.get("boundary_selector")));String e=R8ResultTypes.helperId("ForeignError",List.of()),p=R8ResultTypes.helperId("RegionEffectObservation",List.of()),value;
        if(op.equals("extern.region.register")){
            Type pointed=type(c,attr(c,"type"));String ownership="TRANSFERRED".equals(attr(c,"ownership"))?"OWNER":"NONOWNING",rights=attr(c,"rights");
            value=resultArgument(c,"EffectOutcome",r->List.of(r.id(),e,p,domain),r->r.kind()==TypeKind.REFERENCE&&r.referentTypeId().equals(pointed.id())&&!nullable(r)&&r.field("ownership").equals(ownership)&&r.field("rights").equals(rights)&&"ORDINARY".equals(r.field("access_mode"))).id();
        }else if(op.equals("load.volatile"))value=referent(c,operand(c,"p")).id();else if(op.equals("raw.load"))value=referent(c,operand(c,"addr")).id();else value="void";
        require(c,R8ResultTypes.helperId("EffectOutcome",List.of(value,e,p,domain)).equals(resultId(c)),"D08 EffectOutcome nominal argument order differs");
        return new BoundaryBinding(resultId(c),Map.of("T",value,"E",e,"P",p,"D",domain),"DP08-FINAL-EXTERN-RAW");
    }
    @Override public BoundaryBinding resolve(Context actual,String kind,Map<String,Object> frozenRule){
        String op=actual.node().node().opId();require(actual,supports(op),"Non-memory result cannot be bound by D08");
        if(MIXED.contains(op))validateMixed(actual,store::checkpointGuarded);else validate(actual,store::checkpointGuarded);
        return switch(kind){case "allocation_reference"->allocation(actual);case "EffectOutcome"->effectBinding(actual);case "qualified_reference","borrowed_reference"->new BoundaryBinding(resultId(actual),Map.of(),"DP08-FINAL-POINTER");default->throw defect("Unsupported D08 result authority "+kind);};
    }
    private static void require(Context c,boolean condition,String reason){if(!condition)throw fault(c,reason);}
    private static R8TypedCore.Fault fault(Context c,String reason){return fault(c.node().node(),reason);}
    private static R8TypedCore.Fault fault(Node node,String reason){return R8TypedCore.error("E_TYPE","MEMORY_DOMAIN",node,node.syntax(),reason);}
    private static AicException defect(String reason){return new AicException("E_PROFILE_UNKNOWN",reason);}
}
