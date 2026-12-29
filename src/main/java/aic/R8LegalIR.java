package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8TypedCore.*;
import aic.R8SymbolCodec.RecordValue;
import aic.R8SymbolCodec.Value;
import aic.R8LogicalLayout.Layout;
import aic.R8LogicalLayout.Layouts;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/** D12 legalization from the accepted typed graph and its retained domain evidence. */
final class R8LegalIR {
    static final String SCHEMA="DP12_LoweringArtifacts.schema.json";
    private static final String ROUTES="DP12_FinalRouteMissingLedger.jsonl";
    private static final String OPS="OpcodeSchema.normalized.jsonl";
    private static final String SIDECARS="DP08_FinalNativeSidecarContract.jsonl";

    record LogicalId(String scope,String kind,String id){}
    record PathStep(String kind,String id,String index,String activeTag){
        Map<String,Object> wire(){return Json.obj("kind",kind,"id",id,"index",index,"active_tag",activeTag);}
    }
    record Piece(String id,LogicalId logical,Type type,long byteOffset,int bitWidth,String representation,List<PathStep> path,ContentRef ownership){
        Piece{path=List.copyOf(path);}
        Map<String,Object> wire(){return Json.obj("piece_id",id,"logical_value_id",logicalWireId(logical),"type_id",type.id(),"byte_offset",Long.toString(byteOffset),"bit_width",Integer.toString(bitWidth),"representation",representation,"register_class","GPR","ownership_binding_ref",ownership.wire());}
    }
    record Site(String module,String function,String block,String original,String kind,ContentRef row){
        Map<String,Object> wire(){return Json.obj("module_id",module,"function_scope",function==null?List.of():List.of(function),"block_scope",block==null?List.of():List.of(block),"original_id",original,"source_kind",kind,"source_row_ref",row.wire());}
    }
    record Charge(String id,Site source,String kind,ContentRef rule,String occurrence){
        Map<String,Object> wire(){return Json.obj("charge_site_id",id,"source",source.wire(),"kind",kind,"before_action",true,"rule_ref",rule.wire(),"dynamic_occurrence_rule",occurrence);}
    }
    record HelperRequest(String operationId,Site source,String opcode,Node node,List<List<Piece>> operands,List<Piece> results,ContentRef attributes,ContentRef algorithm,ContentRef resource,List<Map<String,Object>> guards,List<Charge> charges,Map<String,Object> target){
        HelperRequest{operands=operands.stream().map(List::copyOf).toList();results=List.copyOf(results);guards=List.copyOf(guards);charges=List.copyOf(charges);target=Map.copyOf(target);}
    }
    interface HelperAuthority {List<ContentRef> instantiate(HelperRequest request);}
    record Operation(String id,Site source,String opcode,String route,Node node,List<List<Piece>> operands,List<Piece> results,ContentRef attributes,ContentRef algorithm,List<Map<String,Object>> guards,List<Charge> charges,List<String> forms,List<ContentRef> helpers,ContentRef effectOrder,List<String> edges){
        Operation{operands=operands.stream().map(List::copyOf).toList();results=List.copyOf(results);guards=List.copyOf(guards);charges=List.copyOf(charges);forms=List.copyOf(forms);helpers=List.copyOf(helpers);edges=List.copyOf(edges);}
        Map<String,Object> wire(Map<String,Object> target){return Json.obj("operation_id",id,"source",source.wire(),"op_id",opcode,"route",route,"target_profile_ref",target,"ordered_operand_piece_ids",operands.stream().map(R8LegalIR::ids).toList(),"result_piece_ids",ids(results),"exact_attributes_ref",attributes.wire(),"algorithm_ref",algorithm.wire(),"guards",guards,"charge_sites",charges.stream().map(Charge::wire).toList(),"form_candidates",forms,"helper_plan_refs",refs(helpers),"effect_order_ref",effectOrder.wire(),"control_edge_ids",edges);}
    }
    record Result(Graph graph,Map<LogicalId,List<Piece>> values,List<Operation> operations,ContentRef ref,ContentRef layoutMap,ContentRef helperMap,ContentRef sourceMap,ContentRef chargeMap,Map<String,Object> semantic,Map<String,Object> target){
        Result{values=Map.copyOf(values);operations=List.copyOf(operations);semantic=Map.copyOf(semantic);target=Map.copyOf(target);}
        List<Piece> value(String function,String id){List<Piece> actual=values.get(new LogicalId(function,"VALUE",id));if(actual==null)throw defect("Unknown legal value "+function+"/"+id);return actual;}
    }
    private static final class Catalog {
        final Map<String,Map<String,Object>> routes=new LinkedHashMap<>();
        Catalog(){
            R8Product product=R8Product.current();
            for(Map<String,Object> row:product.linesAsset(ROUTES))if(routes.putIfAbsent(str(row,"id"),row)!=null)throw defect("Duplicate exact target route");
            if(routes.size()!=349*7)throw defect("Exact target route population differs");
            for(String op:product.opcodeIds())for(R8Product.Target target:R8Product.Target.values())if(!routes.containsKey(op+"@"+target.id))throw defect("Missing exact opcode/target route");
        }
    }
    private static final class Holder {static final Catalog CATALOG=new Catalog();}
    private static AicException defect(String text){return new AicException("E_LOWERING",text);}
    private static String str(Map<String,Object> row,String key){return Json.text(row.get(key));}
    private static List<Map<String,Object>> objects(Object value){return Json.array(value).stream().map(Json::object).toList();}
    private static List<String> ids(List<Piece> pieces){return pieces.stream().map(Piece::id).toList();}
    private static List<Map<String,Object>> refs(List<ContentRef> values){return values.stream().map(ContentRef::wire).toList();}
    private static String logicalWireId(LogicalId id){return "lv-"+Archive.sha256(Json.canonicalBytes(List.of(id.scope(),id.kind(),id.id()),4096));}
    private static String optionalId(Object value){Map<String,Object> option=Json.object(value);return "KNOWN".equals(option.get("state"))?Json.text(option.get("value")):null;}

    private final R8EvidenceStore store;
    private final R8SemanticValidation.Accepted accepted;
    private final Graph graph;
    private final Layouts layouts;
    private final R8Budget.Profile budget;
    private final ContentRef resource,sourceMap;
    private final HelperAuthority helpers;
    private final Map<String,Object> semantic,target;
    private final String prefix;
    private final R8SymbolJson.Checkpoint checkpoint;
    private final Map<LogicalId,List<Piece>> values=new LinkedHashMap<>();
    private final Map<LogicalId,Type> valueTypes=new LinkedHashMap<>();
    private final Map<String,ContentRef> rowRefs=new LinkedHashMap<>();
    private final List<Operation> operations=new ArrayList<>();
    private final List<Piece> pieces=new ArrayList<>();
    private final List<Map<String,Object>> obligations;
    private long nextEvidence;

    private R8LegalIR(R8EvidenceStore store,R8SemanticValidation.Accepted accepted,Layouts layouts,R8Budget.Profile budget,ContentRef resource,HelperAuthority helpers,String prefix,R8SymbolJson.Checkpoint checkpoint){
        this.store=Objects.requireNonNull(store);this.accepted=Objects.requireNonNull(accepted);graph=accepted.graph();this.layouts=Objects.requireNonNull(layouts);this.budget=Objects.requireNonNull(budget);this.resource=Objects.requireNonNull(resource);this.helpers=Objects.requireNonNull(helpers);this.prefix=prefix;this.checkpoint=checkpoint;
        if(layouts.graph()!=graph)throw defect("Actual accepted graph/layout mismatch");
        store.verifyPresent(accepted.reportRef());store.verifyPresent(resource);Map<String,Object> typed=store.readJson(accepted.typedRef());semantic=Json.object(typed.get("semantic_profile"));target=Json.object(typed.get("target_profile"));
        if(!graph.target().id.equals(target.get("id"))||!accepted.semanticHash().equals(typed.get("semantic_hash")))throw defect("Validated source/profile mismatch");
        sourceMap=ContentRef.read(typed.get("source_map"));store.verifyPresent(sourceMap);obligations=objects(typed.get("guard_obligations"));
    }
    static Result build(R8EvidenceStore store,R8SemanticValidation.Accepted accepted,Layouts layouts,R8Budget.Profile budget,ContentRef resource,HelperAuthority helpers,String prefix,R8SymbolJson.Checkpoint checkpoint){
        return new R8LegalIR(store,accepted,layouts,budget,resource,helpers,prefix,checkpoint).build();
    }
    private ContentRef evidence(String purpose,Object document){checkpoint.check();return store.putBytes(prefix+"-"+purpose+"-"+(nextEvidence++),"application/json",Json.canonicalBytes(document,budget.cap("per_file_bytes"),Math.toIntExact(budget.cap("parse_depth")),checkpoint::check));}
    private ContentRef row(String file,String key,String id,String expected){
        String cache=file+"/"+key+"/"+id;ContentRef present=rowRefs.get(cache);
        if(present!=null){if(expected!=null&&!expected.equals(present.sha256()))throw defect("Exact design row hash mismatch");return present;}
        byte[] exact=R8Product.current().exactRowAsset(file,key,id);if(expected!=null&&!expected.equals(Archive.sha256(exact)))throw defect("Exact design row hash mismatch: "+cache);
        ContentRef actual=store.putBytes(prefix+"-design-row-"+(nextEvidence++),"application/json",exact);rowRefs.put(cache,actual);return actual;
    }
    private void value(LogicalId logical,Type type){
        checkpoint.check();if(values.containsKey(logical))throw defect("Duplicate exact logical value");List<Piece> result=new ArrayList<>();
        split(logical,type,0,List.of(),false,result);values.put(logical,List.copyOf(result));valueTypes.put(logical,type);
    }
    private void piece(LogicalId logical,Type type,long offset,int width,String representation,List<PathStep> path,List<Piece> out){
        checkpoint.check();if(width<1||width>64||offset<0||pieces.size()>=budget.cap("per_file_bytes"))throw new AicException("E_LIMIT","Legal piece output extent exceeds available bounded representation");
        boolean activeIdentity=!path.isEmpty()&&path.get(path.size()-1).kind().equals("UNION_ACTIVE_IDENTITY");
        List<Map<String,Object>> alternatives=new ArrayList<>();if(activeIdentity)for(int i=0;i<type.components().size();i++)alternatives.add(Json.obj("member_id",type.components().get(i).id(),"protected_index",Integer.toString(i+1)));
        ContentRef layout=layouts.reference(type.id());ContentRef binding=evidence("piece-binding",Json.obj("logical_scope",logical.scope(),"logical_kind",logical.kind(),"logical_id",logical.id(),"type_id",type.id(),"layout_ref",layout.wire(),"path",path.stream().map(PathStep::wire).toList(),"activated_by_path",path.stream().anyMatch(p->p.kind().equals("UNION_MEMBER")||p.kind().equals("VARIANT_PAYLOAD")),"private_active_identity",activeIdentity,"active_member_indices",alternatives,"linear",type.linear()));
        Piece actual=new Piece(prefix+"-piece-"+pieces.size(),logical,type,offset,width,representation,path,binding);out.add(actual);pieces.add(actual);
    }
    private void split(LogicalId logical,Type type,long offset,List<PathStep> path,boolean component,List<Piece> out){
        checkpoint.check();Layout layout=layouts.get(type.id());if(type.isVoid())return;
        String representation=component?"TYPED_COMPONENT":"RAW_BITS";
        switch(type.kind()){
            case BOOL->piece(logical,type,offset,8,"LOGICAL_BOOL",path,out);
            case INT,FLOAT->{int width=type.width();piece(logical,type,offset,Math.min(width,64),representation,path,out);if(width==128)piece(logical,type,Math.addExact(offset,8),64,representation,path,out);}
            case BYTES,STRING,DYNAMIC_ARRAY,REFERENCE,RAW_PTR,FUNCTION_REF,TASK,THREAD,CAPABILITY_HANDLE,EFFECT_TOKEN->{
                long size=layout.size().longValueExact();for(long n=0;n<size;n+=8)piece(logical,type,Math.addExact(offset,n),64,"PROTECTED_DESCRIPTOR",path,out);
            }
            case ARRAY,VECTOR->{
                var repeat=layout.repeat();Type element=graph.type(repeat.elementType());long stride=repeat.stride().longValueExact();
                if(layouts.get(element.id()).size().signum()==0&&!hasUnionIdentity(element))return;
                long count=repeat.count().longValueExact();if(count>budget.cap("per_file_bytes"))throw new AicException("E_LIMIT","Legal array piece extent exceeds output bound");
                for(long i=0;i<count;i++)split(logical,element,Math.addExact(offset,Math.multiplyExact(i,stride)),append(path,new PathStep(type.kind().name(),element.id(),Long.toString(i),"")),true,out);
            }
            case RECORD,TUPLE,UNION,VARIANT->{
                if(type.kind()==TypeKind.UNION)piece(logical,type,offset,64,"PROTECTED_DESCRIPTOR",append(path,new PathStep("UNION_ACTIVE_IDENTITY",type.id(),"","")),out);
                if(type.kind()==TypeKind.VARIANT){var variant=layout.variant();split(logical,graph.type(variant.tagType()),Math.addExact(offset,variant.tagOffset().longValueExact()),append(path,new PathStep("VARIANT_TAG",variant.tagType(),"","")),true,out);}
                for(var slot:layout.slots()){
                    if(slot.typeId()==null||slot.kind().equals("VARIANT_TAG"))continue;
                    split(logical,graph.type(slot.typeId()),Math.addExact(offset,slot.offset().longValueExact()),append(path,new PathStep(slot.kind(),slot.id(),"",slot.activeTag()==null?"":slot.activeTag().toString())),true,out);
                }
            }
            case VOID->{ /* No positive-width piece. */ }
        }
    }
    private static List<PathStep> append(List<PathStep> path,PathStep step){List<PathStep> copy=new ArrayList<>(path);copy.add(step);return List.copyOf(copy);}
    private boolean hasUnionIdentity(Type type){return switch(type.kind()){
        case UNION->true;
        case RECORD,TUPLE,VARIANT->type.components().stream().filter(c->c.typeId()!=null).anyMatch(c->hasUnionIdentity(graph.type(c.typeId())));
        case ARRAY,VECTOR->hasUnionIdentity(graph.type(type.elementTypeId()));
        default->false;
    };}
    private List<Piece> resolve(LogicalId id){List<Piece> actual=values.get(id);if(actual==null)throw defect("Unbound legal logical identity: "+id);return actual;}
    private List<Piece> operand(String scope,Value source){
        Value v=R8SymbolCodec.content(source);List<Piece> out=new ArrayList<>();
        if(v instanceof R8SymbolCodec.SequenceValue sequence){for(Value child:sequence.values())out.addAll(operand(scope,child));}
        else if(v instanceof RecordValue record){
            Value kindField=record.field("kind");String kind=kindField==null?"":R8TypedCore.text(kindField);
            if(kind.equals("VALUE")||kind.equals("EDGE_PAYLOAD")){String key=record.field("id")!=null?"id":"edge_id";out.addAll(resolve(new LogicalId(scope,kind,R8TypedCore.text(record,key))));}
            else for(var field:record.fields())out.addAll(operand(scope,field.value()));
        }
        return List.copyOf(out);
    }
    private void operandTypes(String scope,Value source,List<Type> out){
        Value value=R8SymbolCodec.content(source);
        if(value instanceof R8SymbolCodec.SequenceValue list){for(Value child:list.values())operandTypes(scope,child,out);}
        else if(value instanceof RecordValue record){Value kindField=record.field("kind");String kind=kindField==null?"":R8TypedCore.text(kindField);
            if(kind.equals("VALUE")||kind.equals("EDGE_PAYLOAD")){String key=record.field("id")!=null?"id":"edge_id";Type type=valueTypes.get(new LogicalId(scope,kind,R8TypedCore.text(record,key)));if(type==null)throw defect("Unbound exact operand type");out.add(type);}
            else for(var field:record.fields())operandTypes(scope,field.value(),out);
        }
    }
    private void operation(String opcode,String function,String block,String original,String kind,Node node,RecordValue syntax,String valueScope,List<Piece> results,List<String> edges,boolean executable){
        checkpoint.check();Map<String,Object> selected=Holder.CATALOG.routes.get(opcode+"@"+graph.target().id);if(selected==null)throw defect("Absent frozen opcode route");
        ContentRef source=row(OPS,"op_id",opcode,str(selected,"canonical_row_sha256_no_lf"));
        ContentRef routeRef=row(ROUTES,"id",str(selected,"id"),null);Map<String,Object> construction=Json.object(selected.get("construction_plan"));
        ContentRef algorithm=row(str(construction,"path"),"id",str(construction,"id"),str(construction,"sha256_no_lf"));
        Site site=new Site(graph.moduleId(),function,block,original,kind,source);String id=prefix+"-op-"+operations.size();
        boolean metadata=!executable||"STATIC_METADATA_OR_RELOC".equals(selected.get("machine_emission_kind"))||"TYPED_SYMBOL_RELOC".equals(selected.get("machine_emission_kind"));
        String route=metadata?"METADATA":str(selected,"route_candidate");
        List<List<Piece>> operands=new ArrayList<>();if(node!=null)for(Value slot:node.operands())operands.add(operand(valueScope,slot));
        if(node!=null&&route.equals("LOWERED")&&Set.of("COMPONENT_LAYOUT","COMPOSITE_OR_BIT_TRANSFER").contains(str(selected,"family"))&&!Json.array(selected.get("helper_forms")).isEmpty()){
            List<Type> types=new ArrayList<>();for(Value slot:node.operands())operandTypes(valueScope,slot,types);
            var numeric=accepted.numeric().stream().filter(n->n.node().node()==node&&Objects.equals(n.function(),function)).findFirst().orElse(null);
            if(!R8NativeValueLowering.numeric(numeric)&&!R8NativeManagedLowering.supports(graph,node,types))route="RUNTIME";
        }
        ContentRef attributes=evidence("source-attributes",Json.obj("source",site.wire(),"logical_scope",valueScope,"source_syntax",R8NumericDomain.wireValue(syntax),"route_ref",routeRef.wire(),"selected_algorithm_ref",algorithm.wire()));
        List<Charge> charges=new ArrayList<>();
        if(!metadata&&node!=null)charges.add(new Charge(id+"-step",site,"ORIGINAL_AIC_STEP",row(SIDECARS,"id","SIDECAR-MANAGED-LEDGER",null),"PER_REACHED_ORIGINAL_NODE"));
        List<Map<String,Object>> guards=new ArrayList<>();
        for(Map<String,Object> guard:obligations){Map<String,Object> entity=Json.object(guard.get("node"));if(!original.equals(entity.get("id"))||!Objects.equals(function,optionalId(entity.get("function_id")))||!Objects.equals(block,optionalId(entity.get("block_id"))))continue;
            ContentRef contract=ContentRef.read(guard.get("contract_ref"));store.verifyPresent(contract);ContentRef predicate=evidence("guard",guard);
            String guardKind=switch(str(guard,"precedes")){case "BEFORE_EXTERNAL_START"->"AUTHORIZATION_PREFLIGHT";case "BEFORE_RESOURCE_RESERVATION"->"RESOURCE_PREFLIGHT";default->"RETAIN_RUNTIME_GUARD";};
            guards.add(Json.obj("guard_id",str(guard,"guard_id"),"source",site.wire(),"predicate_ref",predicate.wire(),"order_index",Integer.toString(guards.size()),"kind",guardKind,"proof_or_guard_ref",predicate.wire(),"charge_site_ids",charges.stream().map(Charge::id).toList(),"failure_contract_ref",contract.wire()));
        }
        LinkedHashSet<String> forms=new LinkedHashSet<>();for(Object form:Json.array(selected.get("primitive_forms")))forms.add(Json.text(form));for(Object form:Json.array(selected.get("helper_forms")))forms.add(Json.text(form));
        if(!metadata&&forms.isEmpty())throw defect("Actual selected machine route lacks admitted forms");
        ContentRef order=evidence("source-order",Json.obj("source",site.wire(),"typed_ir_ref",accepted.typedRef().wire(),"original_ordinal",node==null?"0":Integer.toString(node.ordinal()),"function_effects",function==null?List.of():accepted.flow().functionEffects().getOrDefault(function,java.util.Set.of()).stream().sorted().toList(),"control_edges",edges,"ordered_operand_piece_ids",operands.stream().map(R8LegalIR::ids).toList()));
        List<ContentRef> plans=route.equals("RUNTIME")?List.copyOf(helpers.instantiate(new HelperRequest(id,site,opcode,node,operands,results,attributes,algorithm,resource,guards,charges,target))):List.of();
        if(route.equals("RUNTIME")&&plans.isEmpty())throw defect("Runtime route lacks actual helper plan: "+opcode);for(ContentRef ref:plans){store.verifyPresent(ref);R8Schema.ofAsset(SCHEMA).validate("HelperCallPlan",store.readJson(ref));}
        operations.add(new Operation(id,site,opcode,route,node,operands,results,attributes,algorithm,guards,charges,List.copyOf(forms),plans,order,edges));
    }
    private Result build(){
        for(Function function:graph.functions().values()){
            for(ValueDef v:function.values().values())value(new LogicalId(function.id(),"VALUE",v.id()),v.type());
            for(Edge edge:function.edges().values())if(edge.payloadKind()!=PayloadKind.NONE)value(new LogicalId(function.id(),"EDGE_PAYLOAD",edge.id()),edge.payloadType());
        }
        for(ConstantGraph constant:graph.constantNodes().values())for(ValueDef v:constant.values().values())value(new LogicalId("constant/"+constant.constantId(),"VALUE",v.id()),v.type());
        for(Decl constant:graph.constants().values()){
            String scope="constant/"+constant.id();operation("constant.declare",null,null,constant.id(),"CONSTANT",null,constant.syntax(),scope,List.of(),List.of(),false);
            if(R8TypedCore.text(R8TypedCore.record(constant.syntax().field("value")),"kind").equals("SYMBOL_ADDRESS"))operation("constant.symbol_address",null,null,constant.id(),"CONSTANT",null,constant.syntax(),scope,List.of(),List.of(),false);
            ConstantGraph expression=graph.constantNodes().get(constant.id());if(expression!=null)for(String nodeId:expression.topological()){
                Node node=expression.nodes().get(nodeId);operation(node.opId(),null,null,node.id(),"CONSTANT",node,node.syntax(),scope,resolve(new LogicalId(scope,"VALUE",node.id())),List.of(),false);
            }
        }
        for(Decl global:graph.globals().values())operation("global.declare",null,null,global.id(),"DECLARATION",null,global.syntax(),null,List.of(),List.of(),false);
        for(Decl entry:graph.imports().values())operation("module.import",null,null,entry.id(),"DECLARATION",null,entry.syntax(),null,List.of(),List.of(),false);
        for(Decl entry:graph.exports().values())operation("module.export",null,null,entry.id(),"DECLARATION",null,entry.syntax(),null,List.of(),List.of(),false);
        for(Function f:graph.functions().values()){
            operation("function.declare",f.id(),null,f.id(),"DECLARATION",null,f.syntax(),f.id(),List.of(),List.of(),false);
            for(ValueDef v:f.values().values())if(v.kind()==ValueKind.PARAMETER)operation("param.bind",f.id(),null,v.id(),"DECLARATION",null,v.syntax(),f.id(),resolve(new LogicalId(f.id(),"VALUE",v.id())),List.of(),false);
            for(Block b:f.blocks().values()){
                List<Node> all=new ArrayList<>(b.phis());all.addAll(b.instructions());all.add(b.terminator());
                for(Node n:all){List<String> edges=n.phi()?R8TypedCore.records(n.syntax(),"incomings").stream().map(x->R8TypedCore.text(x,"edge_id")).toList():n.terminator()?f.successors().get(b.id()):List.of();
                    operation(n.opId(),f.id(),b.id(),n.id(),n.phi()?"PHI":n.terminator()?"TERMINATOR":"INSTRUCTION",n,n.syntax(),f.id(),n.resultType()==null?List.of():resolve(new LogicalId(f.id(),"VALUE",n.id())),edges,true);
                }
            }
        }
        RecordValue metadata=R8TypedCore.record(graph.module().field("metadata"));
        if(!R8TypedCore.seq(metadata.field("initializers")).isEmpty())operation("module.init",null,null,graph.moduleId(),"INITIALIZER",null,metadata,null,List.of(),List.of(),true);
        if(!R8TypedCore.seq(metadata.field("finalizers")).isEmpty())operation("module.fini",null,null,graph.moduleId(),"FINALIZER",null,metadata,null,List.of(),List.of(),true);
        List<Map<String,Object>> valueRows=new ArrayList<>();values.forEach((id,actual)->{Type type=valueTypes.get(id);valueRows.add(Json.obj("scope",id.scope(),"kind",id.kind(),"id",id.id(),"logical_value_id",logicalWireId(id),"type_id",type.id(),"layout_ref",layouts.reference(type.id()).wire(),"piece_ids",ids(actual)));});
        ContentRef layoutMap=evidence("layout-map",Json.obj("typed_ir_ref",accepted.typedRef().wire(),"values",valueRows));
        ContentRef helperMap=evidence("helper-map",Json.obj("operations",operations.stream().filter(o->!o.helpers().isEmpty()).map(o->Json.obj("operation_id",o.id(),"refs",refs(o.helpers()))).toList()));
        ContentRef chargeMap=evidence("charge-map",Json.obj("charges",operations.stream().flatMap(o->o.charges().stream()).map(Charge::wire).toList()));
        ContentRef ref=store.putJson(prefix+"-legal-ir",SCHEMA,"LegalIR",Json.obj("schema","AIC.LegalIR/1","source_ir_ref",accepted.typedRef().wire(),"semantic_profile",semantic,"target_profile",target,"pieces",pieces.stream().map(Piece::wire).toList(),"operations",operations.stream().map(o->o.wire(target)).toList(),"layout_map_ref",layoutMap.wire(),"helper_call_plan_ref",helperMap.wire(),"source_map_ref",sourceMap.wire()));
        return new Result(graph,values,operations,ref,layoutMap,helperMap,sourceMap,chargeMap,semantic,target);
    }
}
