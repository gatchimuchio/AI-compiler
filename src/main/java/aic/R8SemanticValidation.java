package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8TypedCore.*;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/** D05 typed validation receipt. All actual domain and flow checks precede semantic identity. */
final class R8SemanticValidation {
    private static final String SCHEMA="DP05_FinalValidationArtifacts.schema.json";
    private static final List<String> PHASES=List.of("P01_PROFILE_RESOURCE","P02_DECLARATION_TYPE","P03_ROW_SHAPE","P04_CFG","P05_SSA_TYPE","P06_DOMAIN_STATIC","P07_FLOW","P08_RECEIPT");
    record DomainArtifact(String kind,String identity,ContentRef ref,List<ContentRef> parents){
        DomainArtifact{Objects.requireNonNull(kind);Objects.requireNonNull(identity);Objects.requireNonNull(ref);parents=List.copyOf(parents);}
        DomainArtifact(String kind,String identity,ContentRef ref){this(kind,identity,ref,List.of());}
    }
    record Check(List<Map<String,Object>> guards,List<DomainArtifact> artifacts,R8TypedCore.Fault failure){
        Check{guards=List.copyOf(guards);artifacts=List.copyOf(artifacts);}
        Check(List<Map<String,Object>> guards){this(guards,List.of(),null);}
        Check(List<Map<String,Object>> guards,List<DomainArtifact> artifacts){this(guards,artifacts,null);}
    }
    /** Internal domain validators perform actual dedicated static checks, and may emit typed pre-effect guards. */
    interface DomainVerifier {
        Check verify(Graph graph,Function function,R8OpcodeValidator.BoundNode node,R8OpcodeValidator.DomainRequirement requirement,R8SymbolJson.Checkpoint checkpoint);
        Check verifyConstant(Graph graph,ConstantGraph constant,R8OpcodeValidator.BoundNode node,R8OpcodeValidator.DomainRequirement requirement,R8SymbolJson.Checkpoint checkpoint);
        Check verifyDeclarations(Graph graph,R8OpcodeValidator.BoundGraph bound,List<R8NumericDomain.Binding> numeric,R8FormatCodec.Structural candidate,
                                 Map<String,Object> target,ContentRef resource,R8Budget budget,R8SymbolJson.Checkpoint checkpoint);
        Check verifyFlow(Graph graph,R8OpcodeValidator.BoundGraph bound,R8SymbolJson.Checkpoint checkpoint);
        default Set<String> effectClosure(Graph graph,Function function,R8OpcodeValidator.BoundNode node,R8SymbolJson.Checkpoint checkpoint){
            throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual registered service conditional effect proof unavailable");
        }
    }
    static final class Accepted {
        private final Graph graph;private final R8OpcodeValidator.BoundGraph bound;private final R8CoreFlow.FlowResult flow;private final List<R8NumericDomain.Binding> numeric;private final String semanticHash;
        private final ContentRef typed,report;
        private Accepted(Graph graph,R8OpcodeValidator.BoundGraph bound,R8CoreFlow.FlowResult flow,List<R8NumericDomain.Binding> numeric,String semanticHash,ContentRef typed,ContentRef report){this.graph=graph;this.bound=bound;this.flow=flow;this.numeric=List.copyOf(numeric);this.semanticHash=semanticHash;this.typed=typed;this.report=report;}
        Graph graph(){return graph;}R8OpcodeValidator.BoundGraph bound(){return bound;}R8CoreFlow.FlowResult flow(){return flow;}List<R8NumericDomain.Binding> numeric(){return numeric;}String semanticHash(){return semanticHash;}ContentRef typedRef(){return typed;}ContentRef reportRef(){return report;}
    }
    record Result(R8StageJournal.Status status,Accepted accepted,ContentRef report,List<R8StageJournal.Diagnostic> diagnostics){Result{diagnostics=List.copyOf(diagnostics);}}
    private final R8EvidenceStore store;private final R8StageJournal journal;private final R8FormatCodec codec;
    R8SemanticValidation(R8EvidenceStore store,R8StageJournal journal,R8FormatCodec codec){this.store=Objects.requireNonNull(store);this.journal=Objects.requireNonNull(journal);this.codec=Objects.requireNonNull(codec);}

    Result validate(R8StageJournal.Operation op,R8FormatCodec.Structural candidate,R8Policy.Grant grant,ContentRef actualTarget,
                    ContentRef resourceLedger,R8Budget budget,DomainVerifier domains,String prefix){
        Objects.requireNonNull(domains);
        return validateConstructed(op,candidate,grant,actualTarget,resourceLedger,budget,graph->domains,prefix);
    }

    /** Construct domain authorities against the very graph used for binding and semantic acceptance. */
    Result validateConstructed(R8StageJournal.Operation op,R8FormatCodec.Structural candidate,R8Policy.Grant grant,
                    ContentRef actualTarget,ContentRef resourceLedger,R8Budget budget,
                    java.util.function.Function<Graph,DomainVerifier> domainFactory,String prefix){
        if(op.stage()!=R8Product.Stage.PARSE_VALIDATE||journal.view(op).status()!=R8StageJournal.Status.RUNNING||op.attemptId()==null)
            throw new AicException("E_ARTIFACT_CONFLICT","Actual running attempt PARSE_VALIDATE required");
        Objects.requireNonNull(candidate);Objects.requireNonNull(domainFactory);Objects.requireNonNull(budget);store.checkpointGuarded();
        if(budget.profile()!=grant.profile())throw new AicException("E_ARTIFACT_CONFLICT","Actual semantic resource profile differs");
        Map<String,Object> target=Json.obj("id",grant.target().id,"version",R8Product.current().target(grant.target()).version(),"sha256",actualTarget.sha256());
        R8RequestScope.validateProfile(store,target,R8RequestScope.ProfileKind.TARGET,actualTarget,grant);store.verifyPresent(resourceLedger);
        List<ContentRef> profiles=distinct(candidate.input().formatRef,candidate.output().formatRef,candidate.input().semanticRef,actualTarget);
        PhaseLog phase=new PhaseLog();List<Map<String,Object>> guards=new ArrayList<>(),tables=new ArrayList<>();Set<String> checked=new LinkedHashSet<>();
        try{
            phase.pass("P01_PROFILE_RESOURCE");
            if(!candidate.candidate()){
                R8StageJournal.Status status=normalize(candidate.status());phase.failure("P03_ROW_SHAPE",status,candidate.diagnostics());
                return failed(op,candidate,target,resourceLedger,profiles,prefix,phase,guards,tables,checked,status,candidate.diagnostics());
            }
            Graph graph=R8TypedCore.build(candidate.decoded(),grant.target(),store::checkpointGuarded);
            phase.pass("P02_DECLARATION_TYPE");phase.pass("P03_ROW_SHAPE");phase.pass("P04_CFG");
            R8OpcodeValidator.BoundGraph bound=R8OpcodeValidator.bind(graph,store::checkpointGuarded);phase.pass("P05_SSA_TYPE");
            DomainVerifier domains=Objects.requireNonNull(domainFactory.apply(graph));
            checked.addAll(graph.capabilities());
            Set<String> declaredKinds=new LinkedHashSet<>();for(Type type:graph.types().values())declaredKinds.add(type.kind().wire());
            for(R8Product.Capability capability:R8Product.current().capabilities().values())if(declaredKinds.contains(capability.typeKind()))checked.add(capability.id());
            List<Map<String,Object>> declarations=new ArrayList<>();declarationBindings(graph,declarations);
            for(Map<String,Object> declaration:declarations){String opcode=Json.text(declaration.get("op_id"));R8Product.current().declaredRoute(opcode,graph.target());checked.add(Json.text(R8OpcodeValidator.exactRow(opcode).get("capability_id")));}
            R8NumericDomain numericDomain=new R8NumericDomain(store,prefix);List<R8NumericDomain.Binding> numeric=new ArrayList<>();
            for(R8OpcodeValidator.BoundFunction function:bound.functions())for(R8OpcodeValidator.BoundNode node:function.nodes()){
                store.checkpointGuarded();R8Product.current().declaredRoute(node.node().opId(),graph.target());checked.add(Json.text(node.row().get("capability_id")));
                R8NumericDomain.Binding number=null;if(R8NumericDomain.supports(node.node().opId())){number=numericDomain.bind(graph,function.function(),node);numeric.add(number);addGuards(guards,new Check(number.guards()));}
                for(R8OpcodeValidator.DomainRequirement requirement:node.domainRequirements()){
                    store.checkpointGuarded();if(number!=null&&!number.memory()&&requirement.owners().equals(List.of("DP06")))continue;
                    addGuards(guards,domains.verify(graph,function.function(),node,requirement,store::checkpointGuarded));
                }
            }
            for(R8OpcodeValidator.BoundConstant constant:bound.constants())for(R8OpcodeValidator.BoundNode node:constant.nodes()){
                store.checkpointGuarded();R8Product.current().declaredRoute(node.node().opId(),graph.target());checked.add(Json.text(node.row().get("capability_id")));
                R8NumericDomain.Binding number=null;if(R8NumericDomain.supports(node.node().opId())){number=numericDomain.bindConstant(graph,constant.constant(),node);numeric.add(number);}
                for(R8OpcodeValidator.DomainRequirement requirement:node.domainRequirements()){
                    if(number!=null&&!number.memory()&&requirement.owners().equals(List.of("DP06")))continue;
                    addGuards(guards,domains.verifyConstant(graph,constant.constant(),node,requirement,store::checkpointGuarded));
                }
            }
            Check declarationsCheck=domains.verifyDeclarations(graph,bound,numeric,candidate,target,resourceLedger,budget,store::checkpointGuarded);
            bindDomainArtifacts(op,graph,candidate,resourceLedger,profiles,tables,declarationsCheck);addGuards(guards,declarationsCheck);
            phase.pass("P06_DOMAIN_STATIC");R8CoreFlow.FlowResult flow=R8CoreFlow.validate(graph,bound,store::checkpointGuarded,domains::effectClosure);
            addGuards(guards,domains.verifyFlow(graph,bound,store::checkpointGuarded));phase.pass("P07_FLOW");
            tables.addAll(retainTables(prefix));retainFlow(prefix,graph,flow,tables,guards,grant.profile());R8FormatCodec.IdentityMaterial material=codec.executionIdentityMaterial(candidate);
            String hash=Archive.sha256(material.preimage());
            Map<String,Object> projection=Json.obj("schema","AIC.SemanticIdentityProjection/1","policy","AIC.semantic.projection.1",
                    "policy_sha256",material.projectionPolicyDigest(),"omitted_paths",material.omittedPaths(),"canonical_ref",material.canonicalRef().wire(),"semantic_hash",hash);
            ContentRef projectionRef=store.putBytes(prefix+"-identity-projection","application/json",Json.canonicalBytes(projection,grant.profile().cap("per_file_bytes")));
            tables.add(table("SEMANTIC_RULES","AIC.semantic.projection.1",projectionRef));
            tables.sort(java.util.Comparator.comparing((Map<String,Object> row)->Json.text(row.get("role"))).thenComparing(row->Json.text(row.get("identity"))));
            ContentRef typed=retainTyped(prefix,candidate,target,graph,bound,guards,tables,hash,grant.profile());
            journal.bind(op,R8StageJournal.Role.IR,"TYPED_IR",typed,distinct(candidate.raw(),candidate.canonical(),candidate.sourceMap(),resourceLedger),profiles);
            phase.pass("P08_RECEIPT");ContentRef report=retainReport(op,candidate,target,resourceLedger,profiles,prefix,phase,guards,tables,checked,R8StageJournal.Status.PASS,List.of(),typed,R8StageJournal.known(hash));
            return new Result(R8StageJournal.Status.PASS,new Accepted(graph,bound,flow,numeric,hash,typed,report),report,List.of());
        }catch(R8TypedCore.Fault fault){
            R8StageJournal.Diagnostic diagnostic=diagnostic(candidate,fault.code(),fault.reason(),fault.getMessage(),fault.nodeId(),fault.span());
            return fault(op,candidate,target,resourceLedger,profiles,prefix,phase,guards,tables,checked,diagnostic);
        }catch(AicException fault){
            R8StageJournal.Diagnostic diagnostic=diagnostic(candidate,fault.code(),"SEMANTIC_VALIDATION",fault.getMessage(),null,null);
            return fault(op,candidate,target,resourceLedger,profiles,prefix,phase,guards,tables,checked,diagnostic);
        }
    }
    private static final class PhaseLog {
        final Map<String,Map<String,Object>> actual=new LinkedHashMap<>();
        void pass(String phase){actual.put(phase,Json.obj("phase",phase,"status","PASS","diagnostics",List.of()));}
        void failure(String phase,R8StageJournal.Status status,List<R8StageJournal.Diagnostic> diagnostic){actual.put(phase,Json.obj("phase",phase,"status",status.name(),"diagnostics",diagnostic.stream().map(R8StageJournal.Diagnostic::wire).toList()));}
        String next(){for(String p:PHASES)if(!actual.containsKey(p))return p;return PHASES.get(PHASES.size()-1);}
        List<Map<String,Object>> wire(){return PHASES.stream().map(p->actual.getOrDefault(p,Json.obj("phase",p,"status","NOT_RUN","diagnostics",List.of()))).toList();}
    }
    private void addGuards(List<Map<String,Object>> guards,Check actual){
        if(actual==null)throw new AicException("E_PROFILE_UNKNOWN","Actual domain static check unavailable");
        for(Map<String,Object> g:actual.guards()){
            R8Schema.ofAsset(SCHEMA).validate("GuardObligation",g);store.verifyPresent(ContentRef.read(g.get("contract_ref")));
            if(!guards.contains(g))guards.add(g);
        }
        if(actual.failure()!=null)throw actual.failure();
    }
    private void bindDomainArtifacts(R8StageJournal.Operation op,Graph graph,R8FormatCodec.Structural candidate,ContentRef resource,
            List<ContentRef> profiles,List<Map<String,Object>> tables,Check check){
        if(check==null)throw new AicException("E_PROFILE_UNKNOWN","Domain artifact production unavailable");
        Map<String,Integer> ordinals=new LinkedHashMap<>();Set<List<String>> identities=new LinkedHashSet<>();
        for(DomainArtifact artifact:check.artifacts()){
            store.checkpointGuarded();store.verifyPresent(artifact.ref());
            Map<String,Object> body=Json.object(store.readJson(artifact.ref()));
            String actualIdentity;
            if(artifact.kind().equals("LAYOUT_RECORD")){
                R8Schema.ofAsset("DP07_FinalLayoutArtifacts.schema.json").validate("LayoutRecord",body);
                actualIdentity=Json.text(body.get("type_id"))+"/"+Json.text(body.get("layout_mode"));
            }else if(artifact.kind().equals("CONSTANT_EVALUATION")){
                R8Schema.ofAsset("DP07_FinalLayoutArtifacts.r2.schema.json").validate("ConstantEvaluation",body);
                actualIdentity=Json.text(body.get("constant_id"));
            }else if(artifact.kind().equals("FOREIGN_BINDING")){
                R8Schema.ofAsset("DP09_FinalForeignBinding.schema.json").validate("ForeignBinding",body);
                actualIdentity=Json.text(body.get("foreign_import_id"));
            }else if(artifact.kind().equals("SERVICE_BINDING")){
                R8Schema.ofAsset(R8ServiceDomain.SCHEMA).validate("ServiceBinding",body);
                actualIdentity=R8ServiceDomain.verifyBindingIdentity(graph,artifact.identity(),Json.text(body.get("service_id")));
            }else if(artifact.kind().equals("MODULE_GRAPH")){
                R8Schema.ofAsset(R8ServiceDomain.SCHEMA).validate("ModuleGraph",body);
                actualIdentity=graph.moduleId();
            }else if(artifact.kind().equals("ATOMIC_BINDING")){
                actualIdentity=R8ConcurrencyEvidence.atomicIdentity(Json.text(body.get("module_id")),Json.text(body.get("function_id")),Json.text(body.get("node_id")),Json.text(body.get("op_id")));
                if(!graph.moduleId().equals(body.get("module_id"))||graph.functions().get(body.get("function_id"))==null||
                   graph.functions().get(body.get("function_id")).nodes().get(body.get("node_id"))==null||
                   !graph.functions().get(body.get("function_id")).nodes().get(body.get("node_id")).opId().equals(body.get("op_id")))
                    throw new AicException("E_ARTIFACT_CONFLICT","Atomic binding does not resolve original graph node");
            }else throw new AicException("E_ARTIFACT_CONFLICT","Undeclared domain artifact kind");
            if(!artifact.identity().equals(actualIdentity)||!identities.add(List.of(artifact.kind(),actualIdentity)))
                throw new AicException("E_ARTIFACT_CONFLICT","Domain artifact identity differs or is duplicated");
            int ordinal=ordinals.getOrDefault(artifact.kind(),0);ordinals.put(artifact.kind(),ordinal+1);
            Set<ContentRef> parents=new LinkedHashSet<>(distinct(candidate.raw(),candidate.canonical(),candidate.sourceMap(),resource));
            for(ContentRef ref:artifact.parents()){store.verifyPresent(ref);parents.add(ref);}
            journal.bind(op,R8StageJournal.Role.VALIDATION,artifact.kind()+"/"+ordinal,artifact.ref(),List.copyOf(parents),profiles);
            tables.add(table("LIFECYCLE",artifact.kind()+"/"+actualIdentity,artifact.ref()));
        }
    }
    private static Map<String,Object> table(String role,String identity,ContentRef ref){return Json.obj("role",role,"identity",identity,"content",ref.wire());}
    private List<Map<String,Object>> retainTables(String prefix){
        String[][] bindings={{"DESCRIPTOR","DP04_CodecDefinitionTable.jsonl"},{"TYPE_SCHEMA","TypeSchema.concrete.jsonl"},
                {"OPCODE_SCHEMA","OpcodeSchema.normalized.jsonl"},{"RESULT_REGISTRY","DP07_ResultTypeRegistry.jsonl"},
                {"VALIDATOR","DP05_FinalOpcodeValidationRows.jsonl"},{"TRANSITION","DP05_FinalOpcodeValidationRows.jsonl"},
                {"TRANSITION","DP06_FinalNumericOpcodeBindings.jsonl"},{"SEMANTIC_RULES","DP06_FinalNumericSemantics.jsonl"},
                {"SEMANTIC_RULES","DP06_R8FloatingSemantics.jsonl"},{"SEMANTIC_RULES","DP06_R8FloatingAlgorithms.jsonl"},
                {"TARGET_ROUTE","C16_OpcodeTargetRoutes.candidate.jsonl"},{"GUARD","DP20_ReferenceResourceProfile.json"},
                {"SEMANTIC_RULES","DP05_FinalSemanticProfile.json"},{"LIFECYCLE","DP05_FinalTypeLifecycleRows.jsonl"},{"EFFECTS","DP10_FinalServiceRegistry.jsonl"}};
        Map<String,ContentRef> retained=new LinkedHashMap<>();List<Map<String,Object>> result=new ArrayList<>();
        for(String[] binding:bindings){
            store.checkpointGuarded();String asset=binding[1];ContentRef ref=retained.get(asset);
            if(ref==null){byte[] bytes=R8Product.current().asset(asset);ref=store.putBytes(prefix+"-table-"+retained.size(),"application/json",bytes);retained.put(asset,ref);}
            result.add(table(binding[0],asset,ref));
        }return result;
    }
    private void retainFlow(String prefix,Graph graph,R8CoreFlow.FlowResult flow,List<Map<String,Object>> tables,
                            List<Map<String,Object>> guards,R8Budget.Profile profile){
        Map<String,Object> effects=new java.util.TreeMap<>();flow.functionEffects().forEach((id,scope)->effects.put(id,scope.stream().sorted().toList()));
        List<Map<String,Object>> details=new ArrayList<>();Map<String,ContentRef> contracts=new LinkedHashMap<>();
        for(R8CoreFlow.FlowGuard guard:flow.guards()){
            store.checkpointGuarded();Function function=graph.functions().get(guard.functionId());Node node=function==null?null:function.nodes().get(guard.nodeId());
            if(node==null||guard.valueId()!=null&&!function.values().containsKey(guard.valueId()))throw new AicException("E_ARTIFACT_CONFLICT","Flow guard cannot resolve actual node and value identity");
            Map<String,Object> detail=Json.obj("function_id",function.id(),"node_id",node.id(),"value_id",guard.valueId()==null?R8StageJournal.na("Node-level effect guard"):R8StageJournal.known(guard.valueId()),"reason",guard.reason(),"transition_id",guard.transitionId());
            String id="G.flow."+Archive.sha256(Json.canonicalBytes(detail,profile.cap("per_file_bytes")));
            details.add(Json.obj("guard_id",id,"observation",detail));
            boolean effect=guard.valueId()==null;String contractId=effect?"DP05-FINAL-EFFECTS":"DP05-FINAL-OWNERSHIP";
            ContentRef contract=contracts.get(contractId);
            if(contract==null){byte[] exact=R8Product.current().exactRowAsset("DP05_FinalSemanticCoreContract.jsonl","id",contractId);
                contract=store.putBytes(prefix+"-flow-contract-"+contracts.size(),"application/json",exact);contracts.put(contractId,contract);tables.add(table("GUARD",contractId,contract));}
            Map<String,Object> obligation=Json.obj("node",entity(graph.moduleId(),function.id(),node.blockId(),node.phi()?"PHI":node.terminator()?"TERMINATOR":"INSTRUCTION",node.id()),
                    "validator_id","V."+node.opId(),"transition_id",guard.transitionId(),"guard_id",id,"contract_ref",contract.wire(),
                    "domain",effect?"EFFECT":"OWNERSHIP","precedes",effect?"BEFORE_EXTERNAL_START":"BEFORE_SEMANTIC_OPERATION","failure_class",effect?"BLOCKED_OR_DENIED":"TYPED_TRAP");
            addGuards(guards,new Check(List.of(obligation)));
        }
        ContentRef evidence=store.putBytes(prefix+"-flow-witness","application/json",Json.canonicalBytes(Json.obj("schema","AIC.R8.FlowWitness/1","module_id",graph.moduleId(),"function_effects",effects,"guards",details),profile.cap("per_file_bytes"),Math.toIntExact(profile.cap("parse_depth")),store::checkpointGuarded));
        tables.add(table("GUARD","AIC.R8.FlowWitness/1",evidence));
    }
    static Map<String,Object> entity(String module,String function,String block,String kind,String id){return Json.obj("module_id",module,
            "function_id",function==null?R8StageJournal.na("Module-level entity"):R8StageJournal.known(function),
            "block_id",block==null?R8StageJournal.na("Entity outside a block"):R8StageJournal.known(block),"kind",kind,"id",id);}
    static Map<String,Object> option(Object value){return value==null?Json.obj("kind","NONE"):Json.obj("kind","SOME","value",value);}
    private ContentRef retainTyped(String prefix,R8FormatCodec.Structural candidate,Map<String,Object> target,Graph graph,
            R8OpcodeValidator.BoundGraph bound,List<Map<String,Object>> guards,List<Map<String,Object>> tables,String hash,R8Budget.Profile profile){
        Map<String,Object> root=Json.object(R8FormatCodec.wireValue(candidate.namedProjection())),module=Json.object(root.get("module"));
        List<Map<String,Object>> resolved=new ArrayList<>(),values=new ArrayList<>(),edges=new ArrayList<>(),nodes=new ArrayList<>();
        Map<String,Map<String,Object>> sourceTypes=new LinkedHashMap<>();for(Object item:Json.array(module.get("types"))){Map<String,Object> declaration=Json.object(item);sourceTypes.put(Json.text(declaration.get("id")),declaration);}
        int ordinal=0;for(Type type:graph.types().values().stream().sorted(java.util.Comparator.comparing(Type::id)).toList()){
            store.checkpointGuarded();Map<String,Object> typeDecl=sourceTypes.get(type.id());if(typeDecl==null)throw new AicException("E_ARTIFACT_CONFLICT","Type declaration omitted from accepted common module");
            byte[] exact=Json.canonicalBytes(typeDecl,profile.cap("per_file_bytes"),Math.toIntExact(profile.cap("parse_depth")),store::checkpointGuarded);
            ContentRef definition=store.putBytes(prefix+"-type-"+ordinal++,"application/json",exact);
            resolved.add(Json.obj("type_id",type.id(),"declaration_scope",option(null),"kind",type.kind().wire(),"definition_ref",definition.wire(),"definition_sha256",definition.sha256()));
        }
        declarationBindings(graph,nodes);
        for(R8OpcodeValidator.BoundFunction f:bound.functions()){
            Function function=f.function();store.checkpointGuarded();int parameterOrdinal=0;
            for(ValueDef value:function.values().values()){
                int position;if(value.kind()==ValueKind.PARAMETER)position=parameterOrdinal++;
                else if(value.kind()==ValueKind.PHI)position=position(function.blocks().get(value.blockId()).phis(),value.id());
                else position=position(function.blocks().get(value.blockId()).instructions(),value.id());
                values.add(Json.obj("entity",entity(graph.moduleId(),function.id(),value.blockId(),value.kind().name(),value.id()),
                        "type_id",value.type().id(),"node_ordinal",Integer.toString(position)));
            }
            for(Edge edge:function.edges().values()){
                Object payload=edge.payloadKind()==PayloadKind.NONE?option(null):option(Json.obj("payload_kind",edge.payloadKind().name(),"type_id",edge.payloadType().id()));
                edges.add(Json.obj("function_id",function.id(),"edge_id",edge.id(),"source_block_id",edge.sourceBlock(),
                        "terminator_id",function.blocks().get(edge.sourceBlock()).terminator().id(),"target_block_id",edge.targetBlock(),"role",edge.role(),"payload",payload));
            }
            for(R8OpcodeValidator.BoundNode entry:f.nodes()){
                Node n=entry.node();String kind=n.phi()?"PHI":n.terminator()?"TERMINATOR":"INSTRUCTION";
                nodes.add(Json.obj("entity",entity(graph.moduleId(),function.id(),n.blockId(),kind,n.id()),"op_id",n.opId(),
                        "validator_id",entry.validatorId(),"transition_id",entry.transitionId(),"result_type",option(n.resultType()==null?null:n.resultType().id())));
            }
        }
        Map<String,Object> document=Json.obj("schema","AIC.R8.TypedIR/1","semantic_version",root.get("semantic_version"),"semantic_profile",candidate.input().semanticProfile,
                "target_profile",target,"canonical_source",candidate.canonical().wire(),"source_map",candidate.sourceMap().wire(),"semantic_hash",hash,"module",module,
                "tables",tables,"resolved_types",resolved,"value_definitions",values,"edge_contracts",edges,"node_bindings",nodes,"guard_obligations",guards);
        return store.putJson(prefix+"-typed-ir",SCHEMA,"TypedIR",document);
    }
    private static int position(List<Node> nodes,String id){for(int i=0;i<nodes.size();i++)if(nodes.get(i).id().equals(id))return i;throw new AicException("E_ARTIFACT_CONFLICT","Typed value definition lacks source occurrence");}
    private static void declarationBindings(Graph graph,List<Map<String,Object>> nodes){
        String module=graph.moduleId();
        for(Decl constant:graph.constants().values()){
            Map<String,Object> entity=entity(module,null,null,"CONSTANT",constant.id());nodes.add(binding(entity,"constant.declare",null));
            if(R8TypedCore.text(R8TypedCore.record(constant.syntax().field("value")),"kind").equals("SYMBOL_ADDRESS"))nodes.add(binding(entity,"constant.symbol_address",constant.type()));
        }
        for(Decl global:graph.globals().values())nodes.add(binding(entity(module,null,null,"GLOBAL",global.id()),"global.declare",null));
        for(Decl entry:graph.imports().values())nodes.add(binding(entity(module,null,null,"IMPORT",entry.id()),"module.import",null));
        for(Decl entry:graph.exports().values())nodes.add(binding(entity(module,null,null,"EXPORT",entry.id()),"module.export",null));
        for(Function function:graph.functions().values()){
            nodes.add(binding(entity(module,function.id(),null,"FUNCTION",function.id()),"function.declare",null));
            for(ValueDef parameter:function.values().values())if(parameter.kind()==ValueKind.PARAMETER)nodes.add(binding(entity(module,function.id(),null,"PARAMETER",parameter.id()),"param.bind",parameter.type()));
        }
        R8SymbolCodec.RecordValue metadata=R8TypedCore.record(graph.module().field("metadata"));
        if(!R8TypedCore.seq(metadata.field("initializers")).isEmpty())nodes.add(binding(entity(module,null,null,"MODULE",module),"module.init",null));
        if(!R8TypedCore.seq(metadata.field("finalizers")).isEmpty())nodes.add(binding(entity(module,null,null,"MODULE",module),"module.fini",null));
    }
    private static Map<String,Object> binding(Map<String,Object> entity,String op,Type result){
        Map<String,Object> row=R8OpcodeValidator.exactRow(op);
        return Json.obj("entity",entity,"op_id",op,"validator_id",row.get("validator_id"),"transition_id",row.get("reference_transition_id"),"result_type",option(result==null?null:result.id()));
    }
    private ContentRef retainReport(R8StageJournal.Operation op,R8FormatCodec.Structural candidate,Map<String,Object> target,ContentRef resource,
            List<ContentRef> profiles,String prefix,PhaseLog phase,List<Map<String,Object>> guards,List<Map<String,Object>> tables,Set<String> checked,
            R8StageJournal.Status status,List<R8StageJournal.Diagnostic> diagnostics,ContentRef typed,Map<String,Object> hash){
        String candidateId=candidate.raw().artifactId();if(candidateId==null)candidateId=op.id();
        Map<String,Object> report=Json.obj("schema","AIC.R8.ValidationRecord/1","identity",store.identity().wire(),"attempt_id",op.attemptId(),"operation_id",op.id(),"candidate_id",candidateId,
                "format_profile",candidate.input().formatProfile,"semantic_profile",candidate.input().semanticProfile,"target_profile",target,
                "raw_ref",candidate.raw().wire(),"canonical_ref",candidate.canonical().wire(),"source_map_ref",candidate.sourceMap().wire(),
                "typed_ir_ref",typed.wire(),"semantic_hash",hash,"tables",tables,"checked_capabilities",checked.stream().sorted().toList(),"guard_obligations",guards,
                "resource_ledger_ref",resource.wire(),"phases",phase.wire(),"status",status.name(),"diagnostics",diagnostics.stream().map(R8StageJournal.Diagnostic::wire).toList());
        ContentRef ref=store.putJson(prefix+"-validation-report",SCHEMA,"ValidationRecord",report);
        journal.bind(op,R8StageJournal.Role.VALIDATION,"SEMANTIC_REPORT",ref,distinct(candidate.raw(),candidate.canonical(),candidate.sourceMap(),typed,resource),profiles);
        journal.bind(op,R8StageJournal.Role.VALIDATION,"RESULT",ref,distinct(candidate.raw(),candidate.canonical(),candidate.sourceMap(),typed,resource),profiles);
        return ref;
    }
    private Result failed(R8StageJournal.Operation op,R8FormatCodec.Structural candidate,Map<String,Object> target,ContentRef resource,List<ContentRef> profiles,
            String prefix,PhaseLog phase,List<Map<String,Object>> guards,List<Map<String,Object>> tables,Set<String> checked,R8StageJournal.Status status,List<R8StageJournal.Diagnostic> diagnostics){
        ContentRef report=retainReport(op,candidate,target,resource,profiles,prefix,phase,guards,tables,checked,status,diagnostics,
                ContentRef.notCreated("No accepted typed IR occurrence"),R8StageJournal.na("Semantic identity requires all semantic phases"));
        return new Result(status,null,report,diagnostics);
    }
    private Result fault(R8StageJournal.Operation op,R8FormatCodec.Structural candidate,Map<String,Object> target,ContentRef resource,List<ContentRef> profiles,
            String prefix,PhaseLog phase,List<Map<String,Object>> guards,List<Map<String,Object>> tables,Set<String> checked,R8StageJournal.Diagnostic diagnostic){
        R8StageJournal.Status status=switch(diagnostic.code()){
            case "E_LIMIT","E_RESOURCE_LIMIT","E_PERMISSION","E_PROFILE_UNKNOWN","E_ENFORCEMENT_UNAVAILABLE","E_REQUIRED_UNRESOLVED"->R8StageJournal.Status.BLOCKED;
            case "E_CAPABILITY_UNSUPPORTED"->R8StageJournal.Status.UNSUPPORTED;case "E_DEADLINE"->R8StageJournal.Status.TIMEOUT;
            case "E_ARTIFACT_CONFLICT"->R8StageJournal.Status.UNKNOWN;default->candidate.input().role==R8FormatCodec.InputRole.MODEL_EXTRACTION?R8StageJournal.Status.FAIL:R8StageJournal.Status.REJECTED;
        };
        String failed=phase.next();if(failed.equals("P02_DECLARATION_TYPE")&&diagnostic.code().equals("E_DOMINANCE"))failed="P05_SSA_TYPE";
        phase.failure(failed,status,List.of(diagnostic));
        ContentRef actual=store.putJson(prefix+"-semantic-diagnostic","DP19_Evidence.draft.schema.json","Diagnostic",diagnostic.wire());
        journal.bind(op,R8StageJournal.Role.DIAGNOSTIC,"ACTUAL_CAUSE",actual,distinct(candidate.raw(),candidate.canonical(),candidate.sourceMap()),profiles);
        return failed(op,candidate,target,resource,profiles,prefix,phase,guards,tables,checked,status,List.of(diagnostic));
    }
    private static R8StageJournal.Status normalize(R8StageJournal.Status value){
        return switch(value){case PASS,REJECTED,UNSUPPORTED,BLOCKED,FAIL,TIMEOUT,UNKNOWN->value;case CONFLICT->R8StageJournal.Status.UNKNOWN;default->R8StageJournal.Status.FAIL;};
    }
    private static R8StageJournal.Diagnostic diagnostic(R8FormatCodec.Structural candidate,String code,String category,String message,String node,R8SymbolJson.Span span){
        Map<String,Object> source=span==null?R8StageJournal.unknown("No exact source byte interval observed"):
                R8StageJournal.known(Json.obj("source_ref",candidate.raw().wire(),"start_byte",Integer.toString(span.startByte()),"end_byte",Integer.toString(span.endByte())));
        return new R8StageJournal.Diagnostic(code,category,R8Product.Stage.PARSE_VALIDATE,R8StageJournal.Severity.ERROR,source,
                node==null?R8StageJournal.na("No specific resolved semantic node"):R8StageJournal.known(node),R8StageJournal.known(Json.text(candidate.input().semanticProfile.get("id"))),
                R8StageJournal.unknown("No typed expected observation"),R8StageJournal.unknown("No typed actual observation"),R8StageJournal.na("No native operation"),message,
                candidate.raw().present()?candidate.raw():ContentRef.notCreated("Source occurrence unavailable"),R8StageJournal.Effects.NO_EFFECT,R8StageJournal.unknown("Separate repair admission required"));
    }
    private static List<ContentRef> distinct(ContentRef... all){Set<ContentRef> set=new LinkedHashSet<>();for(ContentRef r:all)if(r!=null&&r.present())set.add(r);return List.copyOf(set);}
}
