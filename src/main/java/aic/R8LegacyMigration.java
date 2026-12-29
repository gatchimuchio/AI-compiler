package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8SymbolJson.Checkpoint;
import java.math.BigInteger;
import java.nio.file.Path;
import java.util.*;

/** Explicit DP22 migration of a validated R7 source into the usual R8 compile input. */
final class R8LegacyMigration {
    private static final String PLAN_SCHEMA="DP22_MigrationPlan.candidate.schema.json";
    private static final String BUNDLE_SCHEMA="DP18_FinalPackagingArtifacts.schema.json";
    private static final String PUBLIC_SCHEMA="DP18_PublicContracts.candidate.schema.json";
    private static final String MODULE="r7.module",FUNCTION="aic_main",U64="r7.type.u64",BOOL="r7.type.bool",SIGNATURE="r7.signature.aic_main",EXPORT="r7.export.aic_main";
    private static final String OLD_TARGET="x86_64-linux-gnu",SEMANTIC="AIC.semantic.r8.1";
    private static final Set<String> CHECKS=Set.of("SOURCE_IDENTITY","LEGACY_SCHEMA_AND_VALIDATION","TARGET_PROFILE_AND_ADOPTION","ABI_PRESERVATION","TOTAL_IDENTITY_MAP","TOTAL_SEMANTIC_MAP","NEW_DP04_CODEC_DP05_VALIDATION","ARCHIVE_IMMUTABILITY","LOSS_AUTHORIZATION_IF_ANY");
    private R8LegacyMigration(){}

    /** Original R7 descriptor plus the already acquired exact immutable occurrence in the R8 store. */
    record OldOccurrence(Path originalRoot,Map<String,Object> original,ContentRef retained){
        OldOccurrence(Map<String,Object> original,ContentRef retained){this(null,original,retained);}
        OldOccurrence{original=Map.copyOf(Wire.ref(original));Objects.requireNonNull(retained);if(originalRoot!=null)require(originalRoot.isAbsolute()&&originalRoot.normalize().equals(originalRoot),"Original legacy occurrence root must be exact absolute path");}
    }
    /** All old reads remain rooted at the explicitly approved original directory. */
    record Origin(Path root,OldOccurrence source,OldOccurrence committedResult,OldOccurrence committedManifest,List<OldOccurrence> oldComponents){
        Origin{Objects.requireNonNull(root);Objects.requireNonNull(source);oldComponents=List.copyOf(oldComponents);require((committedResult==null)==(committedManifest==null),"Old committed marker/result must both be provided");}
    }
    record Profiles(ContentRef sourceEndpoint,ContentRef oldFormat,ContentRef oldSemantic,ContentRef oldTarget,
                    ContentRef targetEndpoint,ContentRef newFormat,ContentRef newSemantic,ContentRef newTarget){
        Profiles{for(ContentRef ref:List.of(sourceEndpoint,oldFormat,oldSemantic,oldTarget,targetEndpoint,newFormat,newSemantic,newTarget))Objects.requireNonNull(ref);}
    }
    /** Actual independent DP09 external scalar declaration and conversion authority. */
    record AbiInput(R8AbiLayout.Binding binding,R8AbiLayout.BindingAuthority authority){AbiInput{Objects.requireNonNull(binding);Objects.requireNonNull(authority);}}
    interface ExceptionalAuthority {
        void verifyTargetChange(ContentRef actualPlan,ContentRef oldTarget,ContentRef newTarget,R8Policy.Grant actualGrant);
        void verifyLoss(ContentRef actualPlan,Map<String,Object> knownLoss,ContentRef actualOwnerApproval,ContentRef actualLossApproval,R8Policy.Grant actualGrant);
    }
    record Input(ContentRef compileRequest,ContentRef sourceBundle,ContentRef migrationPlan,ContentRef authorization,ContentRef guard,ContentRef resources,
                 Origin origin,Profiles profiles,AbiInput abi,ExceptionalAuthority exceptional){
        Input{for(Object v:List.of(compileRequest,sourceBundle,migrationPlan,authorization,guard,resources,origin,profiles,abi))Objects.requireNonNull(v);}
    }
    record Prepared(ContentRef originalSource,ContentRef sourceMap,ContentRef canonicalSource,ContentRef actualAbiPlan,ContentRef transformation,
                    ContentRef formatProfile,ContentRef semanticProfile,ContentRef targetProfile,Input input){}
    record Completed(Prepared prepared,ContentRef migrationRecord,R8SemanticValidation.Accepted actualValidation){}
    private record Identity(String namespace,String oldId,String newId,String oldScope,String newScope,Core.Position at,boolean synthetic){
        Map<String,Object> wire(){return Json.obj("namespace",namespace,"old_id",oldId,"new_id",newId,"old_scope",oldScope,"new_scope",newScope);}
    }
    private record Edge(String source,String target,String role,String id,Core.Position at){}
    record Description(List<Map<String,Object>> identities,List<Map<String,Object>> semanticEntries,List<Map<String,Object>> preservedFields){}

    /** Deterministic proposal data only. Old validation runs before any identity or semantic map is created. */
    static Description describe(byte[] oldSource,RequestPlan.Format format,Checkpoint check){
        Core.Module source=format.parse(oldSource);Core.validate(source);check.check();Model model=new Model(source,format.candidate(),check);
        return new Description(model.identities.stream().map(Identity::wire).toList(),semanticEntries(model.operations),preservationFields());
    }

    static Prepared prepare(R8EvidenceStore store,R8Policy.Grant grant,Input input,String prefix,Checkpoint check){
        Objects.requireNonNull(store);Objects.requireNonNull(grant);Objects.requireNonNull(input);check.check();
        require(grant.operation()==R8Product.Operation.COMPILE&&grant.taskId().equals(store.identity().taskId())&&grant.revision()==store.identity().revision(),"Migration requires the actual normal COMPILE grant");
        grant.require(R8Policy.Action.READ_INPUT);grant.require(R8Policy.Action.WRITE_STAGING);store.requireGuardedAdmission(input.guard(),input.authorization(),input.resources());
        require(input.authorization().sha256().equals(grant.authorizationDigest()),"Migration authorization differs from actual grant");
        Map<String,Object> request=typed(store,input.compileRequest(),PUBLIC_SCHEMA,"CompileRequest"),bundle=typed(store,input.sourceBundle(),BUNDLE_SCHEMA,"SourceBundle"),plan=typed(store,input.migrationPlan(),PLAN_SCHEMA,"MigrationPlan");
        require(input.sourceBundle().wire().equals(request.get("source_ref"))&&input.migrationPlan().wire().equals(bundle.get("migration_plan_ref"))&&input.authorization().wire().equals(request.get("authorization"))&&input.authorization().wire().equals(plan.get("authorization")),"Explicit compile/bundle/migration authorization references differ");
        List<Object> modules=Json.array(bundle.get("source_modules"));require(modules.size()==1,"Migration must have one original source module");Map<String,Object> item=Json.object(modules.get(0));
        require(input.origin().source().retained().wire().equals(item.get("source_ref"))&&item.get("source_ref").equals(plan.get("source_ref")),"Migration source identity differs from explicit source bundle");
        Map<String,Object> dependency=Json.object(bundle.get("dependency_lock_ref"));require(!"UNKNOWN".equals(dependency.get("state")),"Actual source bundle dependency scope unresolved");
        if("KNOWN".equals(dependency.get("state")))store.verifyPresent(ContentRef.read(dependency.get("value")));

        Profiles p=input.profiles();Map<String,Object> sourceEndpoint=typed(store,p.sourceEndpoint(),PLAN_SCHEMA,"MigrationEndpointProfile"),targetEndpoint=typed(store,p.targetEndpoint(),PLAN_SCHEMA,"MigrationEndpointProfile");
        require("LEGACY_SOURCE".equals(sourceEndpoint.get("role"))&&"MIGRATED_TARGET".equals(targetEndpoint.get("role"))&&profileRef(store,p.sourceEndpoint(),"id").equals(plan.get("source_profile"))&&profileRef(store,p.targetEndpoint(),"id").equals(plan.get("target_profile")),"Actual migration endpoint profiles differ from plan");
        require(profileRef(store,p.oldFormat(),"format_id").equals(sourceEndpoint.get("format_profile"))&&profileRef(store,p.oldSemantic(),"id").equals(sourceEndpoint.get("semantic_profile"))&&profileRef(store,p.oldTarget(),"id").equals(sourceEndpoint.get("target_profile"))&&sourceEndpoint.get("format_profile").equals(item.get("format_profile")),"Actual legacy source format/semantic/target profile identities differ");
        Map<String,Object> newFormat=Json.object(targetEndpoint.get("format_profile")),newSemantic=Json.object(targetEndpoint.get("semantic_profile")),newTarget=Json.object(targetEndpoint.get("target_profile"));
        require(R8Product.Format.CANONICAL.id.equals(newFormat.get("id"))&&SEMANTIC.equals(newSemantic.get("version"))&&newFormat.equals(request.get("format_profile"))&&newFormat.equals(bundle.get("format_profile"))&&newSemantic.equals(request.get("semantic_profile"))&&newSemantic.equals(bundle.get("semantic_profile"))&&newTarget.equals(request.get("target_profile")),"Explicit target migration profiles differ from canonical compile request/bundle");
        R8RequestScope.validateProfile(store,newFormat,R8RequestScope.ProfileKind.FORMAT,p.newFormat(),grant);R8RequestScope.validateProfile(store,newSemantic,R8RequestScope.ProfileKind.SEMANTIC,p.newSemantic(),grant);R8RequestScope.validateProfile(store,newTarget,R8RequestScope.ProfileKind.TARGET,p.newTarget(),grant);
        if(grant.target()!=R8Product.Target.T_LX){require(input.exceptional()!=null,"Target change requires independent explicit migration authority");input.exceptional().verifyTargetChange(input.migrationPlan(),p.oldTarget(),p.newTarget(),grant);}
        verifyPlanPreconditions(store,grant,input,plan);check.check();

        LegacyRead legacy=new LegacyRead(store,grant,input.origin(),check);byte[] oldBytes=legacy.source();
        Map<String,Object> legacyFormat=store.readJson(p.oldFormat()),legacySemantic=store.readJson(p.oldSemantic()),legacyTarget=store.readJson(p.oldTarget());
        legacy.verifyContains(p.oldFormat());legacy.verifyContains(p.oldSemantic());legacy.verifyContains(p.oldTarget());
        RequestPlan.Format format=RequestPlan.format(legacyFormat);Wire.schema(legacySemantic,"AIC.SemanticProfile/1");
        require("AIC".equals(legacySemantic.get("id"))&&"0.2".equals(legacySemantic.get("version")),"Legacy semantic profile is not exact AIC/0.2");verifyLegacyTarget(legacyTarget);
        Map<String,Object> formatSemantic=Wire.ref(legacyFormat.get("semantic_profile")),targetSemantic=Wire.ref(legacyTarget.get("semantic_profile"));
        require(Wire.same(formatSemantic,targetSemantic)&&Arrays.equals(legacy.read(formatSemantic),store.readVerified(p.oldSemantic()))&&Arrays.equals(legacy.read(targetSemantic),store.readVerified(p.oldSemantic())),"Legacy format/target semantic bytes differ");
        legacy.component(legacyFormat,"schema_ref",format.schema());legacy.component(legacyFormat,"parser_ref",format.codec());legacy.component(legacyFormat,"canonicalizer_ref",format.codec());legacy.component(legacyFormat,"prompt_card_ref",format.card());
        require(input.origin().source().original().get("media_type").equals(format.media()),"Original legacy source media type differs from selected explicit format");
        Core.Module source=format.parse(oldBytes);Core.validate(source);check.check(); // Original parser and validator keep their original diagnostics.
        Model model=new Model(source,format.candidate(),check);verifyMaps(store,plan,model);

        // Actual raw/source provenance is retained; lexical spans always point into exact original bytes.
        ContentRef oldMap=put(store,prefix+"-legacy-source-map",Json.obj("kind","AIC.LegacyMigrationSourceMap/1","migration_plan_ref",input.migrationPlan().wire(),"original_source_ref",input.origin().source().original(),"retained_source_ref",input.origin().source().retained().wire(),"source_format_profile",sourceEndpoint.get("format_profile"),"positions",model.positions(oldBytes)),grant,check);
        R8AbiLayout.Binding abi=input.abi().binding();ContentRef actualConversion=abi.conversionRef();store.verifyPresent(actualConversion);
        require(abi.logicalTypeId().equals(U64)&&abi.mapping().logicalTypeId().equals(U64)&&abi.mapping().conversion()==R8AbiLayout.Conversion.EXACT_BITS&&abi.mapping().nativePath().isEmpty()&&abi.mapping().children().isEmpty(),"Migration ABI conversion must preserve exact unsigned 64-bit scalar bits");
        Map<String,Object> conversion=profileRef(store,actualConversion,"id");
        Map<String,Object> tree=model.module(grant.target(),input.origin().source().retained(),oldMap,conversion);
        byte[] canonical=Json.canonicalBytes(tree,grant.profile().cap("per_file_bytes"),Math.toIntExact(grant.profile().cap("parse_depth")),check::check);
        // Build the real typed declaration only to bind the DP09 plan; the normal D04/D05 path performs and records complete validation afterwards.
        var lexical=R8SymbolJson.parse(canonical,grant.profile().cap("per_file_bytes"),Math.toIntExact(grant.profile().cap("parse_depth")),check);
        var decoded=R8SymbolCodec.decode(lexical,R8Product.Format.CANONICAL,SEMANTIC,R8SymbolCodec.Limits.from(grant.profile()),check);
        R8TypedCore.Graph graph=R8TypedCore.build(decoded,grant.target(),check);R8TypedCore.Type type=graph.type(U64);
        R8AbiLayout.Plan layout=R8AbiLayout.admit(graph,type,R8LogicalLayout.compute(graph,null,check).get(U64),abi,store,input.abi().authority(),grant.profile(),prefix+"-migration",check);
        R8TypedCore.Function function=graph.functions().get(FUNCTION);R8AbiClassifier.Plan placement=R8AbiClassifier.plan(grant.target(),List.of(R8AbiClassifier.argument(function.signature().parameters().get(0).id(),layout)),R8AbiClassifier.argument(SIGNATURE+".result",layout),1,false,check);
        verifyScalarAbi(placement,grant.target());
        ContentRef abiProof=put(store,prefix+"-abi-preservation",Json.obj("kind","AIC.LegacyMigrationAbiBinding/1","migration_plan_ref",input.migrationPlan().wire(),"source_target_profile",sourceEndpoint.get("target_profile"),"actual_target_profile",newTarget,"function_id",FUNCTION,"signature_id",SIGNATURE,"actual_conversion_profile",conversion,"actual_layout_ref",layout.evidence().wire(),"actual_abi_registry_sha256",placement.abiHash(),"argument_pieces",placement.arguments().get(0).pieces().stream().map(R8AbiClassifier.Piece::wire).toList(),"return_pieces",placement.returns().stream().map(R8AbiClassifier.Piece::wire).toList(),"stack_alignment",placement.stackAlignment().toString(),"symbol_contract","aic_main(u64)->u64"),grant,check);
        for(OldOccurrence component:input.origin().oldComponents())legacy.read(component.original());legacy.recheck();
        ContentRef migrated=store.putBytes(prefix+"-migrated-canonical-input","application/json",canonical);
        ContentRef transform=put(store,prefix+"-migration-transform",Json.obj("kind","AIC.LegacyMigrationTransform/1","migration_plan_ref",input.migrationPlan().wire(),"source_bundle_ref",input.sourceBundle().wire(),"legacy_bundle_module_id",item.get("module_id"),"actual_source_bundle_dependency_lock",dependency,"legacy_source_ref",input.origin().source().retained().wire(),"legacy_origin",legacy.originWire(),"old_source_map_ref",oldMap.wire(),"migrated_source_ref",migrated.wire(),"actual_abi_preservation_ref",abiProof.wire(),"source_profile",plan.get("source_profile"),"target_profile",plan.get("target_profile"),"identity_map",plan.get("identity_map"),"semantic_map",plan.get("semantic_map"),"preserved_fields",plan.get("preserved_fields"),"known_losses",plan.get("known_losses"),"diagnostics",plan.get("diagnostics"),"source_unchanged",true,"target_validation","PENDING_NORMAL_DP04_DP05","native_quality","NOT_RUN"),grant,check);
        return new Prepared(input.origin().source().retained(),oldMap,migrated,abiProof,transform,p.newFormat(),p.newSemantic(),p.newTarget(),input);
    }

    /** The only accepted decode path is the existing normal guarded D04 codec. */
    static R8FormatCodec.Structural decode(Prepared prepared,R8FormatCodec codec,R8StageJournal.Operation parseOperation,String prefix){
        return codec.decode(parseOperation,prepared.canonicalSource(),codec.resolve(prepared.formatProfile(),prepared.semanticProfile(),R8FormatCodec.InputRole.NORMAL_SYMBOL_INPUT),prefix);
    }
    /** Called after the normal DP05 validator has accepted this actual migrated input. */
    static Completed finish(R8EvidenceStore store,R8Policy.Grant grant,Prepared prepared,R8FormatCodec.Structural structural,R8SemanticValidation.Accepted accepted,String prefix,Checkpoint check){
        require(structural.candidate()&&structural.raw().equals(prepared.canonicalSource())&&structural.input().formatRef.equals(prepared.formatProfile())&&structural.input().semanticRef.equals(prepared.semanticProfile())&&accepted.graph().decoded()==structural.decoded()&&accepted.graph().target()==grant.target()&&MODULE.equals(accepted.graph().moduleId()),"Migration completion requires actual ordinary accepted D04/D05 input and target");
        for(ContentRef ref:List.of(accepted.typedRef(),accepted.reportRef(),structural.canonical(),prepared.actualAbiPlan(),prepared.transformation()))store.verifyPresent(ref);
        LegacyRead legacy=new LegacyRead(store,grant,prepared.input().origin(),check);legacy.source();for(OldOccurrence component:prepared.input().origin().oldComponents())legacy.read(component.original());legacy.recheck();
        require(legacy.originWire().equals(store.readJson(prepared.transformation()).get("legacy_origin")),"Original legacy file or approved root identity changed during migration");
        ContentRef complete=put(store,prefix+"-migration-record",Json.obj("kind","AIC.LegacyMigrationRecord/1","migration_plan_ref",prepared.input().migrationPlan().wire(),"actual_transform_ref",prepared.transformation().wire(),"original_source_ref",prepared.originalSource().wire(),"original_archive",legacy.originWire(),"old_source_map_ref",prepared.sourceMap().wire(),"new_raw_ref",prepared.canonicalSource().wire(),"new_canonical_ref",structural.canonical().wire(),"new_codec_source_map_ref",structural.sourceMap().wire(),"new_semantic_identity",accepted.semanticHash(),"actual_typed_validation_ref",accepted.typedRef().wire(),"actual_validation_report_ref",accepted.reportRef().wire(),"actual_abi_preservation_ref",prepared.actualAbiPlan().wire(),"source_unchanged",true,"state","MIGRATED_VALIDATED","native_quality","NOT_RUN"),grant,check);
        return new Completed(prepared,complete,accepted);
    }

    private static void verifyPlanPreconditions(R8EvidenceStore store,R8Policy.Grant grant,Input input,Map<String,Object> plan){
        Map<String,Object> pre=Json.object(plan.get("preconditions"));List<String> checks=Json.array(pre.get("required_checks")).stream().map(Json::text).toList();
        require(checks.size()==CHECKS.size()&&Set.copyOf(checks).equals(CHECKS)&&Boolean.TRUE.equals(pre.get("source_unchanged")),"Migration plan required check population differs");
        for(Object proof:Json.array(pre.get("evidence_refs")))store.verifyPresent(ContentRef.read(proof));
        List<Object> losses=Json.array(plan.get("known_losses"));
        if("LOSSLESS".equals(pre.get("mode")))require(losses.isEmpty(),"Lossless migration carries a known loss");
        else{
            require("EXPLICIT_LOSS".equals(pre.get("mode"))&&!losses.isEmpty()&&input.exceptional()!=null,"Known migration loss requires actual independent authority");
            Map<String,Object> approved=Json.object(pre.get("authorized_loss_ref"));require("KNOWN".equals(approved.get("state")),"Actual explicit loss approval unavailable");
            ContentRef owner=ContentRef.read(approved.get("value"));store.verifyPresent(owner);
            Set<String> paths=new HashSet<>();for(Object raw:losses){Map<String,Object> loss=Json.object(raw);require(paths.add(Json.text(loss.get("source_path"))),"Duplicate known migration loss path");store.verifyPresent(ContentRef.read(loss.get("recoverable_source_ref")));ContentRef scope=ContentRef.read(loss.get("approval_ref"));store.verifyPresent(scope);input.exceptional().verifyLoss(input.migrationPlan(),loss,owner,scope,grant);}
            // This adapter always preserves the entire legacy semantic program; even approved loss cannot remove a capability or an identity.
        }
    }
    private static void verifyMaps(R8EvidenceStore store,Map<String,Object> plan,Model model){
        List<Map<String,Object>> actual=Json.array(plan.get("identity_map")).stream().map(Json::object).toList(),expected=model.identities.stream().map(Identity::wire).toList();
        require(actual.size()==expected.size()&&new HashSet<>(actual).equals(new HashSet<>(expected)),"Migration plan identity map is not the total deterministic original-to-new map");
        Map<String,Map<String,Object>> semantics=new LinkedHashMap<>();for(Object raw:Json.array(plan.get("semantic_map"))){Map<String,Object> row=Json.object(raw);require(semantics.putIfAbsent(Json.text(row.get("source_operation")),row)==null,"Duplicate migration semantic operation map");}
        List<Map<String,Object>> required=semanticEntries(model.operations);require(semantics.keySet().equals(model.operations),"Migration plan semantic map differs from actual source operation population");
        for(Map<String,Object> row:required){Map<String,Object> selected=semantics.get(row.get("source_operation"));for(String key:List.of("source_operation","target_operations","source_type","target_type","transition_rule"))require(Objects.equals(row.get(key),selected.get(key)),"Migration semantic relation differs from adopted opcode mapping: "+row.get("source_operation"));Map<String,Object> proof=Json.object(selected.get("proof_ref"));if("KNOWN".equals(proof.get("state")))store.verifyPresent(ContentRef.read(proof.get("value")));}
        List<Map<String,Object>> preserved=Json.array(plan.get("preserved_fields")).stream().map(Json::object).toList();require(new HashSet<>(preserved).containsAll(preservationFields()),"Migration plan does not record the mandatory preserved source/ABI/CFG/original evidence fields");
    }

    private static final class Model {
        final Core.Module source;final boolean candidate;final List<Identity> identities=new ArrayList<>();final Set<String> operations=new LinkedHashSet<>();final List<Edge> edges=new ArrayList<>();final Set<String> newIds=new HashSet<>();final Checkpoint check;
        Model(Core.Module source,boolean candidate,Checkpoint check){this.source=source;this.candidate=candidate;this.check=check;
            Core.Position origin=source.parameterSpan();identity("MODULE","AIC/0.2:module",MODULE,"AIC/0.2",MODULE,origin,true);identity("TYPE","u64",U64,FUNCTION,MODULE,origin,true);identity("TYPE","bool",BOOL,FUNCTION,MODULE,origin,true);
            identity("FUNCTION",FUNCTION,FUNCTION,"AIC/0.2",MODULE,origin,true);identity("SIGNATURE",FUNCTION+":signature",SIGNATURE,FUNCTION,MODULE,origin,true);
            identity("SIGNATURE_PARAMETER",FUNCTION+":param:"+source.parameter()+":signature",sigParam(),FUNCTION,SIGNATURE,origin,true);identity("VALUE",oldValue(source.parameter()),param(),FUNCTION,FUNCTION,origin,false);identity("EXPORT",FUNCTION+":export",EXPORT,FUNCTION,MODULE,origin,true);
            for(Core.Block block:source.blocks()){
                check.check();identity("BLOCK",oldBlock(block.id()),block(block.id()),FUNCTION,FUNCTION,block.span(),false);
                for(Core.Instruction instruction:block.instructions()){
                    identity("VALUE",oldValue(instruction.id()),value(instruction.id()),FUNCTION,FUNCTION,instruction.span(),false);
                    if(instruction.kind() instanceof Core.Constant){identity("CONSTANT",oldValue(instruction.id())+":literal",constant(instruction.id()),FUNCTION,MODULE,instruction.span(),true);operations.add("const.u64");}
                    else if(instruction.kind() instanceof Core.Binary binary)operations.add(binary.operation().text);else operations.add("phi.u64");
                }
                Core.Terminator term=block.terminator();identity("TERMINATOR",oldBlock(block.id())+":term",term(block.id()),FUNCTION,FUNCTION,term.span(),true);
                if(term.kind() instanceof Core.Branch branch){operations.add("br");edge(block,branch.target(),"only");}
                else if(term.kind() instanceof Core.BranchIf branch){operations.add("br.if");edge(block,branch.ifTrue(),"true");edge(block,branch.ifFalse(),"false");}else operations.add("ret.u64");
            }
        }
        void identity(String ns,String old,String next,String oldScope,String newScope,Core.Position at,boolean synthetic){require(next.matches("[A-Za-z_][A-Za-z0-9_.-]{0,127}")&&newIds.add(next),"Migrated stable ID is invalid or collides");identities.add(new Identity(ns,old,next,oldScope,newScope,at,synthetic));}
        void edge(Core.Block block,String target,String role){String id="r7.edge."+block.id()+"."+role;edges.add(new Edge(block.id(),target,role,id,block.terminator().span()));identity("EDGE",oldBlock(block.id())+":term:"+role,id,FUNCTION,FUNCTION,block.terminator().span(),true);}
        String oldValue(String id){return candidate?id:"%"+id;}String oldBlock(String id){return candidate?id:"^"+id;}
        String sigParam(){return "r7.signature.param."+source.parameter();}String param(){return "r7.param."+source.parameter();}
        String value(String old){return old.equals(source.parameter())?param():"r7.value."+old;}
        static String block(String old){return "r7.block."+old;}static String constant(String id){return "r7.const."+id;}static String term(String id){return "r7.term."+id;}
        List<Map<String,Object>> positions(byte[] bytes){int[] lineStarts=lineStarts(bytes);List<Map<String,Object>> rows=new ArrayList<>();for(Identity i:identities){check.check();Core.Position at=i.at();require(at.line()>0&&at.line()<=lineStarts.length&&at.column()>0,"Actual legacy parser position invalid");int start=Math.addExact(lineStarts[at.line()-1],at.column()-1);require(start>=0&&start<bytes.length,"Actual old source position outside retained bytes");int end=tokenEnd(bytes,start,candidate);rows.add(Json.obj("identity",i.wire(),"role",i.synthetic()?"DERIVED_LEGACY_ANCHOR":"LEGACY_PARSER_TOKEN","line",Integer.toString(at.line()),"column",Integer.toString(at.column()),"start_byte",Integer.toString(start),"end_byte",Integer.toString(end)));}return rows;}
        Map<String,Object> module(R8Product.Target target,ContentRef original,ContentRef map,Map<String,Object> conversion){
            String abi="DP09-ABI-"+target.id;List<Object> constants=new ArrayList<>(),blocks=new ArrayList<>();
            for(Core.Block old:source.blocks()){
                check.check();List<Object> phis=new ArrayList<>(),instructions=new ArrayList<>();for(Core.Instruction i:old.instructions()){
                    if(i.kind() instanceof Core.Constant literal){String c=constant(i.id());constants.add(Json.obj("id",c,"type",U64,"value",Json.obj("kind","LITERAL","literal",Json.obj("kind","INT","value",Long.toUnsignedString(literal.value())))));instructions.add(node(value(i.id()),"const.value",U64,List.of(ref("CONSTANT",c)),Map.of()));}
                    else if(i.kind() instanceof Core.Binary binary){String opcode=switch(binary.operation()){case ADD->"int.add";case SUB->"int.sub";case EQ->"int.cmp.eq";};instructions.add(node(value(i.id()),opcode,binary.operation()==Core.BinaryOp.EQ?BOOL:U64,List.of(ref("VALUE",value(binary.lhs())),ref("VALUE",value(binary.rhs()))),binary.operation()==Core.BinaryOp.EQ?Map.of():Json.obj("mode","wrap")));}
                    else if(i.kind() instanceof Core.Phi phi){Map<String,Core.Incoming> incoming=new LinkedHashMap<>();for(Core.Incoming entry:phi.incomings())require(incoming.putIfAbsent(entry.block(),entry)==null,"Duplicated original phi predecessor");List<Object> mapped=new ArrayList<>();Set<String> seen=new HashSet<>();for(Edge e:edges)if(e.target().equals(old.id())){Core.Incoming from=incoming.get(e.source());require(from!=null,"Legacy phi lacks exact mapped predecessor");seen.add(e.source());mapped.add(Json.obj("edge_id",e.id(),"value",ref("VALUE",value(from.value()))));}require(seen.equals(incoming.keySet()),"Legacy phi predecessor not represented by actual CFG edge");phis.add(Json.obj("id",value(i.id()),"result_type",U64,"incomings",mapped));}
                }
                Core.Term t=old.terminator().kind();List<Edge> out=edges.stream().filter(e->e.source().equals(old.id())).toList();List<Map<String,Object>> nativeEdges=out.stream().map(e->Json.obj("id",e.id(),"target",block(e.target()))).toList();Map<String,Object> terminal;
                if(t instanceof Core.Branch){terminal=terminator(term(old.id()),"br",List.of(),nativeEdges,Json.obj("edge",out.get(0).id()));}
                else if(t instanceof Core.BranchIf branch){require(out.size()==2&&!out.get(0).id().equals(out.get(1).id()),"Mapped conditional edge roles differ");terminal=terminator(term(old.id()),"cond_br",List.of(ref("VALUE",value(branch.condition()))),nativeEdges,Json.obj("true_edge",out.get(0).id(),"false_edge",out.get(1).id()));}
                else{Core.Return ret=(Core.Return)t;terminal=terminator(term(old.id()),"ret",List.of(some(ref("VALUE",value(ret.value())))),List.of(),Map.of());}
                blocks.add(Json.obj("id",block(old.id()),"phis",phis,"instructions",instructions,"terminator",terminal));
            }
            Map<String,Object> signature=Json.obj("id",SIGNATURE,"params",List.of(Json.obj("id",sigParam(),"type",U64,"pass_mode","COPY","borrow_policy",none())),"result_type",some(U64),"abi",abi,"calling_convention",abi,"effects",List.of(),"variadic_policy",Json.obj("kind","FIXED"),"unwind_policy",Json.obj("return_error",none(),"escaping_exception_types",List.of(),"invoke_error_payload",none(),"foreign_unwind","FORBID"));
            Map<String,Object> parameter=Json.obj("id",param(),"type",U64,"attributes",Json.obj("binding",Json.obj("kind","FIXED","signature_param_id",sigParam()),"extern_conversion_ref",some(conversion),"required_alignment",none()));
            Map<String,Object> function=Json.obj("id",FUNCTION,"signature",signature,"abi",abi,"visibility","DEFAULT","params",List.of(parameter),"entry",block(source.blocks().get(0).id()),"blocks",blocks,"effects",List.of(),"attributes",Json.obj("linkage","GLOBAL","external_name",some(FUNCTION),"extern_conversion_ref",some(conversion),"result_policy",Json.obj("kind","COPY"),"handler_scopes",List.of(),"cleanup_policies",List.of(),"inline_policy","DEFAULT","tail_call_policy","DEFAULT"));
            Map<String,Object> metadata=Json.obj("module_version","1","source_provenance_ref",some(original.wire()),"dependency_lock_ref",none(),"global_bindings",List.of(),"initializers",List.of(),"finalizers",List.of(),"source_map_ref",some(map.wire()),"source_embedding",Json.obj("kind","OMIT"),"annotations",List.of());
            List<String> capabilities=operations.stream().map(o->Json.text(opcodeRow(o).get("canonical_capability_id"))).distinct().sorted().toList();
            return Json.obj("format","AIC","version","1.0","semantic_version",SEMANTIC,"module",Json.obj("id",MODULE,"types",List.of(Json.obj("id",U64,"kind","int","definition",Json.obj("width","64","signed",false)),Json.obj("id",BOOL,"kind","bool","definition",Map.of())),"constants",constants,"globals",List.of(),"imports",List.of(),"functions",List.of(function),"exports",List.of(Json.obj("id",EXPORT,"symbol",ref("FUNCTION",FUNCTION),"visibility","DEFAULT","name",FUNCTION)),"entrypoints",List.of(),"dependencies",List.of(),"capabilities",capabilities,"metadata",metadata));
        }
    }

    private static final class LegacyRead {
        final R8EvidenceStore store;final R8Policy.Grant grant;final Origin origin;final Checkpoint check;final Map<Map<String,Object>,OldOccurrence> occurrences=new LinkedHashMap<>();final List<OldOccurrence> observed=new ArrayList<>();final Map<OldOccurrence,Map<String,Object>> actualIdentity=new LinkedHashMap<>();
        LegacyRead(R8EvidenceStore store,R8Policy.Grant grant,Origin origin,Checkpoint check){this.store=store;this.grant=grant;this.origin=origin;this.check=check;require(origin.root().isAbsolute()&&origin.root().normalize().equals(origin.root()),"Original legacy root must be exact absolute path");grant.approvedRoot(R8Policy.RootAccess.READ_ONLY,origin.root(),true);register(origin.source());for(OldOccurrence component:origin.oldComponents())register(component);if(origin.committedResult()!=null){register(origin.committedResult());register(origin.committedManifest());}}
        void register(OldOccurrence occurrence){require(Wire.present(occurrence.original()),"Legacy original reference is unavailable");store.verifyPresent(occurrence.retained());OldOccurrence prior=occurrences.putIfAbsent(occurrence.original(),occurrence);require(prior==null||prior.retained().equals(occurrence.retained()),"Ambiguous original legacy reference");}
        byte[] source(){
            if(origin.committedResult()!=null){require(root(origin.committedResult()).equals(origin.root())&&root(origin.committedManifest()).equals(origin.root())&&root(origin.source()).equals(origin.root())&&Archive.RESULT.equals(origin.committedResult().original().get("location"))&&Archive.MANIFEST.equals(origin.committedManifest().original().get("location")),"Legacy source/result/marker original root or slot differs");byte[] marker=read(origin.committedManifest().original()),result=read(origin.committedResult().original());byte[] checked=Archive.readResult(origin.root().resolve(Archive.RESULT),Wire.RECORD_BYTES);require(Arrays.equals(result,checked),"Actual committed legacy result differs from retained occurrence");Map<String,Object> manifest=Json.object(Json.parse(marker));require(Json.array(manifest.get("artifacts")).contains(origin.source().original()),"Migrated original source was not a referenced committed legacy artifact");}
            return read(origin.source().original());
        }
        void verifyContains(ContentRef retained){OldOccurrence match=occurrences.values().stream().filter(o->o.retained().equals(retained)).findFirst().orElseThrow(()->invalid("Legacy profile has no authorized original reference"));read(match.original());}
        void component(Map<String,Object> profile,String field,byte[] known){require(Arrays.equals(read(Wire.ref(profile.get(field))),known),"Exact packaged legacy format component differs: "+field);}
        Path root(OldOccurrence occurrence){return occurrence.originalRoot()==null?origin.root():occurrence.originalRoot();}
        byte[] read(Map<String,Object> reference){check.check();OldOccurrence actual=occurrences.get(reference);require(actual!=null,"Original legacy reference is not in the admitted occurrence set");Path originalRoot=root(actual),candidate=originalRoot.resolve(Json.text(reference.get("location"))).normalize();require(candidate.startsWith(originalRoot),"Original legacy reference escapes approved root");grant.approvedRoot(R8Policy.RootAccess.READ_ONLY,originalRoot,true);
            R8Policy.Root root=grant.approvedRoot(R8Policy.RootAccess.READ_ONLY,candidate,true);String before=R8Policy.stableFileIdentity(candidate);long cap=grant.profile().cap("per_file_bytes");require(actual.retained().sizeBytes()<=cap,"Original legacy reference exceeds admitted file bound");byte[] bytes=Archive.readRef(originalRoot,reference,cap),stored=store.readVerified(actual.retained());
            require(before.equals(R8Policy.stableFileIdentity(candidate))&&Arrays.equals(bytes,stored)&&reference.get("media_type").equals(actual.retained().mediaType())&&reference.get("sha256").equals(actual.retained().sha256())&&reference.get("size_bytes").equals(Long.toString(actual.retained().sizeBytes())),"Original legacy identity or retained bytes differ");R8Policy.verifyIdentity(root);
            Map<String,Object> identity=Json.obj("original_ref",actual.original(),"retained_ref",actual.retained().wire(),"absolute_path",candidate.toString(),"root_identity",root.stableIdentity(),"file_identity",before);Map<String,Object> prior=actualIdentity.putIfAbsent(actual,identity);require(prior==null||prior.equals(identity),"Original legacy file or approved root identity changed");if(!observed.contains(actual))observed.add(actual);return bytes;
        }
        void recheck(){for(OldOccurrence value:List.copyOf(observed))read(value.original());if(origin.committedResult()!=null)require(Arrays.equals(Archive.readResult(origin.root().resolve(Archive.RESULT),Wire.RECORD_BYTES),store.readVerified(origin.committedResult().retained())),"Original committed result marker or producer relation changed");}
        Map<String,Object> originWire(){List<Map<String,Object>> records=actualIdentity.values().stream().sorted(Comparator.comparing((Map<String,Object> row)->Json.text(row.get("absolute_path"))).thenComparing(row->Json.text(Json.object(row.get("original_ref")).get("artifact_id")))).toList();return Json.obj("kind",origin.committedResult()==null?"EXPLICIT_SOURCE":"COMMITTED_LEGACY_SOURCE","original_source_ref",origin.source().original(),"retained_source_ref",origin.source().retained().wire(),"original_result_ref",origin.committedResult()==null?null:origin.committedResult().original(),"retained_result_ref",origin.committedResult()==null?null:origin.committedResult().retained().wire(),"original_manifest_ref",origin.committedManifest()==null?null:origin.committedManifest().original(),"retained_manifest_ref",origin.committedManifest()==null?null:origin.committedManifest().retained().wire(),"actual_original_file_identities",records);}
    }

    private static List<Map<String,Object>> semanticEntries(Set<String> operations){List<Map<String,Object>> out=new ArrayList<>();for(String operation:operations){Map<String,Object> row=opcodeRow(operation);String oldType=switch(operation){case "br"->"control";case "br.if"->"bool";case "eq.u64"->"u64->bool";default->"u64";},newType=switch(operation){case "br"->"control";case "br.if"->BOOL;case "eq.u64"->U64+"->"+BOOL;default->U64;};out.add(Json.obj("source_operation",operation,"target_operations",List.of(row.get("target_operation")),"source_type",oldType,"target_type",newType,"transition_rule",row.get("proof_obligation"),"proof_ref",R8EvidenceStore.unknown("Independent runtime and universal equivalence proof not yet observed")));}return out;}
    private static Map<String,Object> opcodeRow(String op){return Json.object(Json.parse(R8Product.current().exactRowAsset("DP22_FinalOpcodeMigration.jsonl","source_opcode",op)));}
    private static List<Map<String,Object>> preservationFields(){return List.of(preserve("/source_ref","/module/metadata/source_provenance_ref","EXACT_ORIGINAL_RAW_REFERENCE"),preserve("/source_profile","/migration/source_profile","EXACT_LEGACY_FORMAT_SEMANTIC_TARGET_REFERENCE"),preserve("/function","/module/functions/0","TOTAL_TYPED_IDENTITY_AND_CFG"),preserve("/function/signature","/module/functions/0/signature","EXACT_U64_ARGUMENT_RETURN_AND_ABI"),preserve("/committed_archive","/migration/legacy_origin","IMMUTABLE_ORIGINAL_RESULT_REQUEST_CLAUSES_DIAGNOSTICS_AND_ARTIFACT_REFERENCES"));}
    private static Map<String,Object> preserve(String from,String to,String rule){return Json.obj("source_path",from,"target_path",to,"rule",rule);}
    private static void verifyLegacyTarget(Map<String,Object> target){Wire.record(target,"AIC.TargetProfile/1","schema id version semantic_profile isa floor endianness word_width abi os_interface object_format symbol_contract assembler_profile linker_profile consumer_profile reference_snapshots required_features status","extensions");Wire.refs(target,"semantic_profile assembler_profile linker_profile consumer_profile");RequestPlan.referenceSnapshots(target.get("reference_snapshots"));Map<String,Object> exact=Json.obj("id",OLD_TARGET,"version","1","isa","x86-64","floor","baseline","word_width","64","endianness","little","object_format","ELF64 ET_REL","abi","System V AMD64 LP64","os_interface","Linux userspace","symbol_contract","aic_main(u64)->u64","status","BASELINE","required_features",List.of());require(target.entrySet().containsAll(exact.entrySet()),"Original target profile differs from admitted legacy Linux x86-64 SysV baseline");}
    private static void verifyScalarAbi(R8AbiClassifier.Plan plan,R8Product.Target target){require(plan.hiddenReturn()==null&&plan.copies().isEmpty()&&plan.arguments().size()==1&&plan.arguments().get(0).pieces().size()==1&&plan.returns().size()==1,"Actual migrated ABI is not one scalar argument and return");R8AbiClassifier.Piece arg=plan.arguments().get(0).pieces().get(0),ret=plan.returns().get(0);for(var piece:List.of(arg,ret))require(piece.abiClass()==R8AbiClassifier.AbiClass.INTEGER&&piece.bitWidth().equals(BigInteger.valueOf(64))&&piece.location() instanceof R8AbiClassifier.Register,"Actual migrated ABI scalar representation differs");if(target==R8Product.Target.T_LX)require(((R8AbiClassifier.Register)arg.location()).registerId().equals("rdi")&&((R8AbiClassifier.Register)ret.location()).registerId().equals("rax"),"Actual legacy x86-64 SysV scalar register mapping differs");}
    private static int[] lineStarts(byte[] bytes){int count=1;for(byte b:bytes)if(b=='\n')count++;int[] lines=new int[count];int p=1;for(int i=0;i<bytes.length;i++)if(bytes[i]=='\n')lines[p++]=i+1;return lines;}
    private static int tokenEnd(byte[] bytes,int start,boolean candidate){if(candidate&&bytes[start]=='"'){boolean escaped=false;for(int p=start+1;p<bytes.length;p++){int b=bytes[p]&255;if(escaped){escaped=false;continue;}if(b=='\\'){escaped=true;continue;}if(b=='"')return p+1;}throw invalid("Legacy JSON parser anchor has no closing token");}int p=start;while(p<bytes.length){int b=bytes[p]&255;if(b==' '||b=='\t'||b=='\r'||b=='\n'||b==':'||b==','||b==')'||b=='('||b=='['||b==']'||b==';'||b=='=')break;p++;}return Math.max(start+1,p);}
    private static Map<String,Object> node(String id,String op,String result,List<?> operands,Map<String,Object> attrs){return Json.obj("id",id,"op",op,"result_type",some(result),"operands",operands,"attrs",attrs);}
    private static Map<String,Object> terminator(String id,String op,List<?> operands,List<?> edges,Map<String,Object> attrs){return Json.obj("id",id,"op",op,"operands",operands,"edges",edges,"attrs",attrs);}
    private static Map<String,Object> some(Object value){return Json.obj("kind","SOME","value",value);}private static Map<String,Object> none(){return Json.obj("kind","NONE");}private static Map<String,Object> ref(String kind,String id){return Json.obj("kind",kind,"id",id);}
    private static Map<String,Object> profileRef(R8EvidenceStore store,ContentRef actual,String identityField){Map<String,Object> p=store.readJson(actual);return Json.obj("id",Json.text(p.get(identityField)),"version",Json.text(p.get("version")),"sha256",actual.sha256());}
    private static Map<String,Object> typed(R8EvidenceStore store,ContentRef ref,String schema,String type){store.verifyPresent(ref);Map<String,Object> result=store.readJson(ref);R8Schema.ofAsset(schema).validate(type,result);return result;}
    private static ContentRef put(R8EvidenceStore store,String name,Map<String,Object> value,R8Policy.Grant grant,Checkpoint check){return store.putBytes(name,"application/json",Json.canonicalBytes(value,grant.profile().cap("per_file_bytes"),Math.toIntExact(grant.profile().cap("parse_depth")),check::check));}
    private static void require(boolean condition,String detail){if(!condition)throw invalid(detail);}
    private static AicException invalid(String detail){return new AicException("E_PROFILE_MISMATCH",detail);}
}
