package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8EvidenceStore.RunIdentity;
import aic.R8StageJournal.Diagnostic;
import aic.R8StageJournal.Operation;
import aic.R8StageJournal.Role;
import aic.R8StageJournal.Status;
import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

import static aic.R8RequestIntake.*;

/** D02 actual immutable meaning/operation graph producer, before authorization. */
final class R8IntentPlanner {
    enum Kind { MODEL_GENERATE,MODEL_EDIT,MODEL_REPAIR,PARSE_VALIDATE,EDIT_CHECK,LOWER,ENCODE,OBJECT_WRITE,LINK,EXECUTE,VERIFY,RESULT_COMMIT }
    enum Disposition { READY_FOR_AUTHORIZATION,BLOCKED,REJECTED,NOT_APPLICABLE }

    /** Stable task/revision graph identity, independent of a particular run.
     * Advanced requests may supply their actual explicit complete ID mapping. */
    record OperationIds(Map<Kind,String> ids){
        OperationIds{
            ids=Map.copyOf(ids);
            require(ids.keySet().equals(EnumSet.allOf(Kind.class))&&new HashSet<>(ids.values()).size()==Kind.values().length,
                    "E_SCHEMA","Complete unique actual operation identities required");
            ids.values().forEach(R8RequestIntake::text);
        }
        String id(Kind kind){return ids.get(kind);}
        static OperationIds stable(RunIdentity identity){
            String prefix="op-"+Archive.sha256(Json.bytes(List.of(identity.taskId(),Long.toString(identity.revision()))));
            EnumMap<Kind,String> ids=new EnumMap<>(Kind.class);
            for(Kind kind:Kind.values())ids.put(kind,prefix+"-"+kind.name().toLowerCase(Locale.ROOT).replace('_','-'));
            return new OperationIds(ids);
        }
    }

    record Emission(R8Product.ArtifactKind kind,boolean linkRequested,ContentRef evidence){
        Emission{Objects.requireNonNull(kind);present(evidence,"Actual requested emit or consumer contract required");}
    }
    /** Actual independently confirmed operation scope. A narrower required
     * population needs positive source evidence and cannot expand effects. */
    record IndependentScope(Set<String> requiredClauses,boolean requiresPrimaryGoal,ContentRef condition,ContentRef evidence,
                            Map<String,Object> effects){
        IndependentScope{
            requiredClauses=Set.copyOf(requiredClauses);present(condition,"Actual independent condition");
            present(evidence,"Actual independently admitted scope proof");effects=fixed(effects);
        }
    }
    record EffectProof(ContentRef scope,Set<String> effects,ContentRef evidence){
        EffectProof{present(scope,"Exact requested effects");effects=Set.copyOf(effects);present(evidence,"Actual effect-scope proof");effects.forEach(R8RequestIntake::text);}
    }
    /** Actual source observation and exact granted identifiers issued by the
     * planner. A declaration is not a native effect admission. */
    static final class EffectAdmission {
        private final RunIdentity identity;
        private final ContentRef requestRef,scope,evidence;
        private final String operationId;
        private final Set<String> effects,grantOperationIds;
        private final boolean declaration;
        private EffectAdmission(RunIdentity identity,ContentRef requestRef,String operationId,EffectProof proof,
                                boolean declaration,Set<String> grantOperationIds){
            this.identity=identity;this.requestRef=requestRef;this.operationId=operationId;scope=proof.scope();
            evidence=proof.evidence();effects=proof.effects();this.declaration=declaration;
            this.grantOperationIds=Set.copyOf(grantOperationIds);
        }
        RunIdentity identity(){return identity;} ContentRef requestRef(){return requestRef;}
        String operationId(){return operationId;} ContentRef scope(){return scope;} ContentRef evidence(){return evidence;}
        Set<String> effects(){return effects;} boolean declaration(){return declaration;}
        Set<String> grantOperationIds(){return grantOperationIds;}
    }
    /** Installed trusted source and effect resolver, not a raw/model authority.
     * It establishes the actual request's explicit emit/link condition and any
     * positively proven independent operation scope. An absent independent
     * scope retains all required source obligations. */
    interface ScopeAuthority {
        Emission actualEmission(R8RequestIntake.Fixed request);
        Optional<IndependentScope> independentScope(R8RequestIntake.Fixed request,Kind kind,String operationId);
        EffectProof actualEffects(R8RequestIntake.Fixed request,String operationId,ContentRef scope);
    }

    record Node(String id,Kind kind,Set<String> requiredClauses,List<String> dependencies,boolean requiresPrimaryGoal,
                ContentRef condition,ContentRef evidence,Map<String,Object> effects,Disposition disposition,String code,String cause){
        Node{
            requiredClauses=Set.copyOf(requiredClauses);dependencies=List.copyOf(dependencies);effects=fixed(effects);
        }
    }
    record Plan(ContentRef requestEnvelope,ContentRef clauseMap,ContentRef operationGraph,ContentRef intentPlan,ContentRef decision,
                R8Product.ArtifactKind emittedKind,OperationIds operationIds,List<Node> nodes,List<Diagnostic> diagnostics,
                List<Diagnostic> deferredDiagnostics,List<Map<String,Object>> questions,Status status,boolean allRequestedReady,
                Map<String,EffectAdmission> effectAdmissions) implements R8NativeCompilation.Intent {
        Plan{
            nodes=List.copyOf(nodes);diagnostics=List.copyOf(diagnostics);deferredDiagnostics=List.copyOf(deferredDiagnostics);
            questions=questions.stream().map(R8RequestIntake::fixed).toList();
            effectAdmissions=Map.copyOf(effectAdmissions);
        }
        @Override public boolean readyForAuthorization(){return status==Status.PASS&&intentPlan.present();}
    }

    private final RunIdentity identity;
    private final R8EvidenceStore store;
    private final R8StageJournal journal;
    private final R8Policy.Grant grant;
    private final R8RequestIntake intake;

    R8IntentPlanner(RunIdentity identity,R8EvidenceStore store,R8StageJournal journal,R8Policy.Grant grant,R8RequestIntake intake){
        this.identity=Objects.requireNonNull(identity);this.store=Objects.requireNonNull(store);this.journal=Objects.requireNonNull(journal);
        this.grant=Objects.requireNonNull(grant);this.intake=Objects.requireNonNull(intake);
        require(identity.equals(store.identity())&&identity.equals(journal.snapshot().identity())&&identity.equals(intake.identity())
                &&identity.taskId().equals(grant.taskId())&&identity.revision()==grant.revision()&&grant.operation()==R8Product.Operation.RUN,
                "E_PERMISSION","Actual planner run/grant identity differs");
    }

    static void checkDeclaredCapability(R8EvidenceStore store,ContentRef catalog,String kind,String id,R8Product.Target target){
        R8RequestCapabilities.checkDeclaredCapability(store,catalog,kind,id,target);
    }

    private record Claims(Map<String,List<Map<String,Object>>> byClause,Map<String,Set<String>> unavailable,Map<String,Map<String,Object>> byId){}
    private Claims checkClaims(Map<String,Object> envelope,Map<String,Map<String,Object>> clauses,OperationIds ids){
        Map<String,List<Map<String,Object>>> byClause=new LinkedHashMap<>();
        Map<String,Set<String>> unavailable=new LinkedHashMap<>();
        Map<String,Map<String,Object>> byId=new LinkedHashMap<>();
        for(Map<String,Object> claim:objects(envelope.get("capability_claims"))){
            String id=string(claim,"claim_id"),clause=string(claim,"clause_id");
            require(clauses.containsKey(clause)&&byId.putIfAbsent(id,claim)==null,"E_SCHEMA","Duplicate capability claim or absent actual clause");
            Set<String> affected=new LinkedHashSet<>();
            for(Object raw:Json.array(claim.get("affected_operation_ids")))require(affected.add(Json.text(raw)),"E_SCHEMA","Duplicate capability operation scope");
            require(!affected.isEmpty()&&ids.ids().values().containsAll(affected),"E_SCHEMA","Capability operation outside exact intent graph");
            byClause.computeIfAbsent(clause,x->new ArrayList<>()).add(claim);
            try{checkDeclaredCapability(store,ref(claim,"catalog_ref"),string(claim,"catalog_kind"),string(claim,"catalog_id"),grant.target());}
            catch(AicException e){if(!"E_CAPABILITY_UNSUPPORTED".equals(e.code()))throw e;unavailable.put(id,Set.copyOf(affected));}
        }
        return new Claims(byClause,unavailable,byId);
    }

    private void verifyOracle(R8RequestOracle.Report oracle,R8RequestIntake.Fixed source,Map<String,Object> env,Set<String> required,Set<String> optional){
        require(oracle!=null&&identity.equals(oracle.identity())&&source.acquired().rawRef().equals(oracle.context().rawRequest())
                &&required.equals(oracle.context().requiredClauses())&&optional.equals(oracle.context().optionalClauses())
                &&env.get("semantic_profile").equals(oracle.context().semanticProfile())&&env.get("verification").equals(oracle.verification())
                &&oracle.mode().name().equals(object(env.get("verification")).get("mode"))&&oracle.context().ordinaryRaw()==!source.advanced(),
                "E_INPUT","Actual fixed input/oracle report belongs to a different request or scope");
    }

    /** Selected operation order; nonselected kinds remain explicit NA graph
     * rows without corresponding physical operations or dependencies. */
    private static List<Kind> chain(Map<String,Object> env,R8RequestOracle.Mode mode,Emission emission,boolean directEdit){
        List<Kind> result=new ArrayList<>();
        Kind model=Kind.valueOf("MODEL_"+string(env,"operation"));if(!directEdit)result.add(model);result.add(Kind.PARSE_VALIDATE);
        if(model!=Kind.MODEL_GENERATE)result.add(Kind.EDIT_CHECK);
        result.addAll(List.of(Kind.LOWER,Kind.ENCODE,Kind.OBJECT_WRITE));
        if(emission.kind()!=R8Product.ArtifactKind.OBJECT||mode!=R8RequestOracle.Mode.COMPILE_ONLY||emission.linkRequested())result.add(Kind.LINK);
        if(mode!=R8RequestOracle.Mode.COMPILE_ONLY)result.add(Kind.EXECUTE);
        if(mode==R8RequestOracle.Mode.VERIFY_WITHIN_SCOPE)result.add(Kind.VERIFY);
        result.add(Kind.RESULT_COMMIT);return List.copyOf(result);
    }

    private static Set<String> closure(Set<String> start,Map<String,Map<String,Object>> clauses){
        Set<String> result=new LinkedHashSet<>(start);ArrayList<String> work=new ArrayList<>(start);
        for(int i=0;i<work.size();i++){
            Map<String,Object> c=clauses.get(work.get(i));require(c!=null,"E_SCHEMA","Operation scope references absent clause");
            for(Map<String,Object> relation:objects(c.get("relations")))if(Set.of("REQUIRES","DERIVES_FROM").contains(relation.get("relation_kind"))){
                String id=string(relation,"related_clause_id");require(clauses.containsKey(id),"E_SCHEMA","Missing required clause relation");
                if(result.add(id))work.add(id);
            }
        }
        return Set.copyOf(result);
    }


    private static R8Policy.Action action(Kind kind){
        return switch(kind){
            case MODEL_GENERATE->R8Policy.Action.MODEL_GENERATE;
            case MODEL_EDIT->R8Policy.Action.MODEL_EDIT;
            case MODEL_REPAIR->R8Policy.Action.MODEL_REPAIR;
            case LINK->R8Policy.Action.LINK;
            case EXECUTE->R8Policy.Action.EXECUTE;
            case VERIFY->R8Policy.Action.VERIFY;
            case RESULT_COMMIT->R8Policy.Action.COMMIT_ARTIFACT;
            default->R8Policy.Action.WRITE_STAGING;
        };
    }
    private record Refusal(Disposition disposition,String code,String reason){}
    private Refusal checkAuthorization(Kind kind){
        try{
            grant.require(action(kind));
            if(kind==Kind.RESULT_COMMIT)grant.require(R8Policy.Action.WRITE_STAGING);
            return null;
        }catch(AicException e){
            if("E_DEADLINE".equals(e.code()))throw e;
            if(!"E_PERMISSION".equals(e.code()))throw e;
            return new Refusal(Disposition.REJECTED,"E_PERMISSION","Actual grant prohibits "+action(kind).name());
        }
    }
    private Refusal effectAdmission(ScopeAuthority authority,R8RequestIntake.Fixed source,String opId,
                                    Map<String,Object> original,Map<String,Object> selected,List<ContentRef> provenance,
                                    boolean declaration,Set<String> grantOperationIds,Map<String,EffectAdmission> admissions){
        String state=string(selected,"state");
        if("UNKNOWN".equals(state))return new Refusal(Disposition.BLOCKED,"E_PERMISSION","Actual selected native effect scope unresolved");
        if("NOT_APPLICABLE".equals(state))return null;
        require("KNOWN".equals(state),"E_SCHEMA","Invalid actual effect-scope state");
        ContentRef scope=valueRef(selected);
        if(!scope.present())return new Refusal(Disposition.BLOCKED,"E_PERMISSION","Actual selected effect scope unavailable");
        try{
            store.verifyPresent(scope);
            EffectProof proof=authority.actualEffects(source,opId,scope);
            if(proof==null)return new Refusal(Disposition.BLOCKED,"E_PERMISSION","Actual required effect identity proof unavailable");
            require(scope.equals(proof.scope()),"E_PERMISSION","Actual effect proof concerns a different source scope");
            store.verifyPresent(proof.evidence());provenance.add(proof.evidence());
            if(!selected.equals(original)){
                require("KNOWN".equals(original.get("state")),"E_PERMISSION","Independent operation expands unresolved or absent original effect scope");
                ContentRef originalRef=valueRef(original);store.verifyPresent(originalRef);
                EffectProof full=authority.actualEffects(source,opId,originalRef);
                if(full==null)return new Refusal(Disposition.BLOCKED,"E_PERMISSION","Actual original effect scope proof unavailable");
                require(originalRef.equals(full.scope())&&full.effects().containsAll(proof.effects()),"E_PERMISSION","Independent operation expands actual original effects");
                store.verifyPresent(full.evidence());provenance.add(full.evidence());
            }
            if(declaration){
                Set<String> permitted=new HashSet<>();
                for(R8Policy.EffectPermit permit:grant.effectPermits())
                    if(permit.maxUses()>0&&!Collections.disjoint(permit.operationIds(),grantOperationIds))permitted.add(permit.effectId());
                require(permitted.containsAll(proof.effects()),"E_PERMISSION","Required declared service scope outside actual granted effect identifiers");
            }else{
                grant.requireEffectIds(opId,proof.effects());
                if(!proof.effects().isEmpty())grant.require(R8Policy.Action.OBSERVE_EFFECT);
            }
            admissions.put(opId,new EffectAdmission(identity,source.requestEnvelope(),opId,proof,declaration,grantOperationIds));
            return null;
        }catch(AicException e){
            if("E_PERMISSION".equals(e.code()))return new Refusal(Disposition.REJECTED,e.code(),e.getMessage());
            if(Set.of("E_ARTIFACT_MISSING","E_ENFORCEMENT_UNAVAILABLE").contains(e.code()))
                return new Refusal(Disposition.BLOCKED,"E_PERMISSION","Required actual effect source or authority unavailable");
            throw e;
        }
    }

    private Node evaluate(R8RequestIntake.Fixed source,Map<String,Object> env,R8RequestOracle.Report oracle,Map<String,Map<String,Object>> clauses,
                          Set<String> required,Claims claims,ScopeAuthority authority,Emission emission,Kind kind,String id,Node previous,
                          List<ContentRef> provenance,OperationIds ids,Map<String,EffectAdmission> admissions,boolean directEdit){
        boolean commit=kind==Kind.RESULT_COMMIT;
        boolean declaresEffects=kind==Kind.MODEL_GENERATE||kind==Kind.MODEL_EDIT||kind==Kind.MODEL_REPAIR||directEdit&&kind==Kind.PARSE_VALIDATE;
        Set<String> nodeRequired=new LinkedHashSet<>(commit?Set.of():required);
        boolean primary=!commit;
        ContentRef condition=source.clauseMap(),scope=source.requestEnvelope();
        Map<String,Object> originalEffects=object(env.get("required_effects_ref"));
        Map<String,Object> effects=(declaresEffects||kind==Kind.EXECUTE||kind==Kind.VERIFY)?originalEffects:na("No native effect scope for this operation");
        Optional<IndependentScope> independent=Objects.requireNonNull(authority.independentScope(source,kind,id));
        if(independent.isPresent()){
            IndependentScope s=independent.get();
            require(clauses.keySet().containsAll(s.requiredClauses()),"E_SCHEMA","Independent scope names absent source clauses");
            store.verifyPresent(s.condition());store.verifyPresent(s.evidence());
            boolean narrowed=!s.requiredClauses().containsAll(nodeRequired)||(primary&&!s.requiresPrimaryGoal());
            if(narrowed)require(!s.evidence().equals(source.requestEnvelope())&&!s.evidence().equals(source.clauseMap()),
                    "E_REQUIRED_UNRESOLVED","Narrowed operation lacks separate actual independent proof");
            nodeRequired=new LinkedHashSet<>(s.requiredClauses());primary=s.requiresPrimaryGoal();condition=s.condition();scope=s.evidence();
            R8Schema.ofAsset(R8RequestIntake.SCHEMA).validate("IntentOperationNode",Json.obj("operation_id",id,"operation_kind",kind.name(),
                    "required_clause_ids",nodeRequired.stream().sorted().toList(),"dependencies",List.of(),"condition_ref",knownRef(condition),
                    "authorization_ref",knownRef(ref(env,"authorization")),"resource_profile",R8EvidenceStore.known(env.get("resource_profile")),
                    "disposition","READY_FOR_AUTHORIZATION","requires_primary_goal",primary,"required_effects_ref",s.effects(),"scope_evidence_ref",scope.wire()));
            if(declaresEffects||kind==Kind.EXECUTE||kind==Kind.VERIFY)effects=s.effects();
            else require("NOT_APPLICABLE".equals(s.effects().get("state")),"E_PERMISSION","Operation scope introduces a native effect into a nonnative stage");
        }
        nodeRequired=new LinkedHashSet<>(closure(nodeRequired,clauses));
        List<String> deps=previous==null?List.of():List.of(previous.id());
        Refusal refused=null;
        if(primary&&(!resolved(object(env.get("subject")))||!resolved(object(env.get("goal")))))
            refused=new Refusal(Disposition.BLOCKED,"E_REQUIRED_UNRESOLVED","Primary subject or goal unresolved");
        for(String cid:nodeRequired){
            Map<String,Object> clause=clauses.get(cid);
            if("CONFLICTING".equals(object(clause.get("meaning")).get("resolution"))){
                refused=new Refusal(Disposition.REJECTED,"E_REQUEST_CONFLICT","Required original clause conflicts: "+cid);break;
            }
            if(!clauseReady(clause)&&refused==null)
                refused=new Refusal(Disposition.BLOCKED,"E_REQUIRED_UNRESOLVED","Required original clause unresolved: "+cid);
        }
        for(Map.Entry<String,Set<String>> unsupported:claims.unavailable().entrySet()){
            Map<String,Object> claim=claims.byId().get(unsupported.getKey());
            if(unsupported.getValue().contains(id)&&Boolean.TRUE.equals(claim.get("required"))){
                refused=new Refusal(Disposition.REJECTED,"E_CAPABILITY_UNSUPPORTED","Required exact capability unavailable: "+string(claim,"catalog_id"));break;
            }
        }
        if(refused==null)refused=checkAuthorization(kind);
        if(refused==null&&kind==Kind.LINK&&!emission.linkRequested())
            refused=new Refusal(Disposition.BLOCKED,"E_REQUIRED_UNRESOLVED","Actual requested linker or consumer scope unavailable");
        if(refused==null&&!commit&&previous!=null&&previous.disposition()!=Disposition.READY_FOR_AUTHORIZATION)
            refused=new Refusal(Disposition.BLOCKED,"E_REQUIRED_UNRESOLVED","Actual upstream operation is not ready: "+previous.id());

        boolean nativeRequested=oracle.mode()!=R8RequestOracle.Mode.COMPILE_ONLY;
        boolean missingBank=nativeRequested&&oracle.inputReadiness()!=R8RequestOracle.Readiness.READY;
        boolean preceding=kind!=Kind.EXECUTE&&kind!=Kind.VERIFY&&!commit;
        boolean independentCompilation=independent.isPresent()&&!independent.get().evidence().equals(source.requestEnvelope())&&!independent.get().evidence().equals(source.clauseMap());
        if(refused==null&&missingBank&&((preceding&&!independentCompilation)||kind==Kind.EXECUTE||kind==Kind.VERIFY))
            refused=new Refusal(Disposition.BLOCKED,"E_INPUT","Requested native input unavailable; no separately proved independent scope for this operation");
        if(refused==null&&kind==Kind.EXECUTE){
            if(oracle.effectReadiness()==R8RequestOracle.Readiness.UNKNOWN||oracle.effectReadiness()==R8RequestOracle.Readiness.MISSING)
                refused=new Refusal(Disposition.BLOCKED,"E_PERMISSION","Actual native effect observation scope unresolved");
            else refused=effectAdmission(authority,source,id,originalEffects,effects,provenance,false,Set.of(id),admissions);
        }
        if(refused==null&&declaresEffects){
            Set<String> allowedOperations=new LinkedHashSet<>(Set.of(id));
            if(nativeRequested)allowedOperations.add(ids.id(Kind.EXECUTE));
            refused=effectAdmission(authority,source,id,originalEffects,effects,provenance,true,allowedOperations,admissions);
        }
        if(refused==null&&kind==Kind.VERIFY&&(oracle.referenceReadiness()!=R8RequestOracle.Readiness.READY
                ||oracle.obligations().stream().anyMatch(o->o.required()&&o.readiness()!=R8RequestOracle.Readiness.READY)))
            refused=new Refusal(Disposition.BLOCKED,"E_ORACLE_UNAVAILABLE","Independent required expectation or reference evidence unresolved");
        if(refused==null)return new Node(id,kind,nodeRequired,deps,primary,condition,scope,effects,Disposition.READY_FOR_AUTHORIZATION,
                "READY_FOR_AUTHORIZATION","Actual scope admitted for later authorization");
        return new Node(id,kind,nodeRequired,deps,primary,condition,scope,effects,refused.disposition(),refused.code(),refused.reason());
    }

    private static Node notApplicable(Kind kind,String id,ContentRef envelope){
        return new Node(id,kind,Set.of(),List.of(),false,none("Operation outside requested scope"),envelope,na("No applicable effects"),
                Disposition.NOT_APPLICABLE,"NOT_APPLICABLE","Operation explicitly unrequested");
    }
    private static Map<String,Object> nodeWire(Node n,Map<String,Object> env){
        boolean na=n.disposition()==Disposition.NOT_APPLICABLE;
        return Json.obj("operation_id",n.id(),"operation_kind",n.kind().name(),"required_clause_ids",n.requiredClauses().stream().sorted().toList(),
                "dependencies",n.dependencies(),"condition_ref",na?R8EvidenceStore.na("Operation not applicable"):knownRef(n.condition()),
                "authorization_ref",na?R8EvidenceStore.na("Operation not applicable"):knownRef(ref(env,"authorization")),
                "resource_profile",na?R8EvidenceStore.na("Operation not applicable"):R8EvidenceStore.known(env.get("resource_profile")),
                "disposition",n.disposition().name(),"requires_primary_goal",n.requiresPrimaryGoal(),"required_effects_ref",n.effects(),
                "scope_evidence_ref",n.evidence().wire());
    }

    private static List<Map<String,Object>> actions(Map<String,Map<String,Object>> clauses,List<Node> nodes,Claims claims){
        List<Map<String,Object>> rows=new ArrayList<>();
        for(Map.Entry<String,Map<String,Object>> row:clauses.entrySet()){
            String id=row.getKey();Map<String,Object> clause=row.getValue();
            Set<String> affected=new LinkedHashSet<>(),claimIds=new LinkedHashSet<>(),related=new LinkedHashSet<>();
            for(Node node:nodes)if(node.disposition()!=Disposition.NOT_APPLICABLE&&node.requiredClauses().contains(id))affected.add(node.id());
            for(Map<String,Object> claim:claims.byClause().getOrDefault(id,List.of())){
                claimIds.add(string(claim,"claim_id"));for(Object raw:Json.array(claim.get("affected_operation_ids")))affected.add(Json.text(raw));
            }
            for(Map<String,Object> relation:objects(clause.get("relations")))related.add(string(relation,"related_clause_id"));
            // Optional and excluded source clauses remain in the actual model
            // provenance even if no operation treats them as mandatory.
            if(affected.isEmpty())for(Node node:nodes)if(node.kind().name().startsWith("MODEL_")&&node.disposition()!=Disposition.NOT_APPLICABLE){affected.add(node.id());break;}
            if(affected.isEmpty())for(Node node:nodes)if(node.kind()==Kind.PARSE_VALIDATE&&node.disposition()!=Disposition.NOT_APPLICABLE){affected.add(node.id());break;}
            String resolution=string(object(clause.get("meaning")),"resolution");Disposition disposition;
            boolean rejected=nodes.stream().anyMatch(n->affected.contains(n.id())&&n.disposition()==Disposition.REJECTED);
            boolean ready=nodes.stream().anyMatch(n->affected.contains(n.id())&&n.disposition()==Disposition.READY_FOR_AUTHORIZATION);
            boolean unavailable=claimIds.stream().anyMatch(claimId->claims.unavailable().containsKey(claimId)
                    &&Boolean.TRUE.equals(claims.byId().get(claimId).get("required")));
            if("CONFLICTING".equals(resolution)||rejected)disposition=Disposition.REJECTED;
            else if("UNRESOLVED".equals(resolution)||unavailable||!ready)disposition=Disposition.BLOCKED;
            else disposition=Disposition.READY_FOR_AUTHORIZATION;
            rows.add(Json.obj("clause_id",id,"resolution",resolution,"required",clause.get("required"),"related_clause_ids",List.copyOf(related),
                    "affected_operation_ids",List.copyOf(affected),"condition",clause.get("condition"),"disposition",disposition.name(),"capability_claim_ids",List.copyOf(claimIds)));
        }
        return List.copyOf(rows);
    }


    Plan plan(R8RequestIntake.Fixed source,R8RequestOracle.Report oracle,OperationIds ids,ScopeAuthority authority,
              List<ContentRef> profiles,ContentRef resource){
        return plan(source,oracle,ids,authority,profiles,resource,null);
    }
    Plan planDirectEdit(R8RequestIntake.Fixed source,R8RequestOracle.Report oracle,OperationIds ids,ScopeAuthority authority,
                        List<ContentRef> profiles,ContentRef resource,R8RequestScope.DirectEditInput directInput){
        return plan(source,oracle,ids,authority,profiles,resource,Objects.requireNonNull(directInput));
    }
    private Plan plan(R8RequestIntake.Fixed source,R8RequestOracle.Report oracle,OperationIds ids,ScopeAuthority authority,
                      List<ContentRef> profiles,ContentRef resource,R8RequestScope.DirectEditInput directInput){
        require(source!=null&&source.readyForPlan()&&journal.view(source.operation()).status()==Status.RUNNING,
                "E_PERMISSION","Actual confirmed REQUEST_CHECK occurrence required");
        Objects.requireNonNull(ids);Operation op=source.operation();ContentRef graphRef=none("No operation graph"),planRef=none("No accepted intent plan");
        List<Node> nodes=new ArrayList<>();List<Diagnostic> diagnostics=new ArrayList<>();List<Diagnostic> deferred=List.of();
        Map<String,EffectAdmission> admissions=new LinkedHashMap<>();
        List<Map<String,Object>> questions=new ArrayList<>(source.questions());R8Product.ArtifactKind emit=null;
        try{
            grant.require(R8Policy.Action.READ_INPUT);
            Map<String,Object> env=store.readJson(source.requestEnvelope()),clauseMap=store.readJson(source.clauseMap());
            validate("RequestEnvelope",env);validate("ClauseMap",clauseMap);
            require(env.equals(source.envelope())&&env.get("clauses").equals(clauseMap.get("clauses"))
                    &&env.get("subject").equals(clauseMap.get("subject"))&&env.get("goal").equals(clauseMap.get("goal"))
                    &&identity.taskId().equals(env.get("task_id"))&&Long.toString(identity.revision()).equals(env.get("request_revision"))
                    &&identity.taskId().equals(clauseMap.get("task_id"))&&Long.toString(identity.revision()).equals(clauseMap.get("request_revision"))
                    &&source.acquired().rawRef().equals(ref(clauseMap,"original_request"))&&source.acquired().rawRef().equals(ref(env,"original_request")),
                    "E_ARTIFACT_CONFLICT","Actual fixed request and clause-map identity differs");
            Set<String> required=new LinkedHashSet<>(),optional=new LinkedHashSet<>();
            Map<String,Map<String,Object>> clauses=new LinkedHashMap<>();
            for(Map<String,Object> c:objects(env.get("clauses"))){
                String id=string(c,"clause_id");require(clauses.putIfAbsent(id,c)==null,"E_SCHEMA","Duplicate fixed clause");
                (Boolean.TRUE.equals(c.get("required"))?required:optional).add(id);
            }
            require(oracle!=null,"E_ENFORCEMENT_UNAVAILABLE","Actual pre-fixed input/oracle admission report unavailable");
            verifyOracle(oracle,source,env,required,optional);deferred=oracle.diagnostics();
            require(authority!=null,"E_REQUIRED_UNRESOLVED","Actual explicit emit/operation source scope unavailable");
            Emission emission=authority.actualEmission(source);
            require(emission!=null,"E_REQUIRED_UNRESOLVED","Actual explicit artifact emission condition unresolved");
            emit=emission.kind();store.verifyPresent(emission.evidence());
            if(directInput!=null)directInput.verify(store,env);
            List<Kind> selected=chain(env,oracle.mode(),emission,directInput!=null);
            Set<String> selectedIds=new HashSet<>();for(Kind kind:selected)selectedIds.add(ids.id(kind));
            Claims claims=checkClaims(env,clauses,ids);
            for(Map<String,Object> c:claims.byId().values())if(Boolean.TRUE.equals(c.get("required")))
                require(selectedIds.containsAll(Json.array(c.get("affected_operation_ids"))),"E_REQUEST_CONFLICT","Required capability names an explicitly unrequested operation");
            List<ContentRef> provenance=new ArrayList<>(List.of(emission.evidence()));
            Map<Kind,Node> actualNodes=new EnumMap<>(Kind.class);
            Node previous=null;
            for(Kind kind:selected){
                Node n=evaluate(source,env,oracle,clauses,required,claims,authority,emission,kind,ids.id(kind),previous,provenance,ids,admissions,directInput!=null);
                if(directInput!=null&&kind==Kind.PARSE_VALIDATE){
                    // Retain the editor's input declaration in the existing operation scope evidence, including the prior actual condition/proof.
                    Map<String,Object> binding=Json.obj("operation_id",n.id(),"direct_editor_input",directInput.wire(),"request_ref",source.requestEnvelope().wire(),
                            "authorization_ref",ref(env,"authorization").wire(),"original_condition_ref",n.condition().wire(),"original_scope_evidence_ref",n.evidence().wire());
                    ContentRef directEvidence=store.putBytes(id(op,"direct-editor-input"),"application/json",Json.canonicalBytes(binding,grant.profile().cap("per_file_bytes")));
                    provenance.addAll(parents(n.condition(),n.evidence(),directInput.payload(),directInput.causalDiagnostic(),directEvidence));
                    n=new Node(n.id(),n.kind(),n.requiredClauses(),n.dependencies(),n.requiresPrimaryGoal(),directInput.payload(),directEvidence,n.effects(),n.disposition(),n.code(),n.cause());
                }
                actualNodes.put(kind,n);previous=n;
            }
            for(Kind kind:Kind.values())nodes.add(actualNodes.getOrDefault(kind,notApplicable(kind,ids.id(kind),source.requestEnvelope())));
            Map<String,Set<String>> dependencies=new LinkedHashMap<>();nodes.forEach(n->dependencies.put(n.id(),Set.copyOf(n.dependencies())));
            topological(dependencies);
            List<Map<String,Object>> clauseActions=actions(clauses,nodes,claims);
            questions=actualQuestions(source,questions,nodes,clauseActions,clauses);
            Node entry=actualNodes.get(selected.get(0));boolean entryReady=entry.disposition()==Disposition.READY_FOR_AUTHORIZATION;
            boolean allReady=selected.stream().allMatch(k->actualNodes.get(k).disposition()==Disposition.READY_FOR_AUTHORIZATION)
                    &&resolved(object(env.get("subject")))&&resolved(object(env.get("goal")))
                    &&clauseActions.stream().filter(a->Boolean.TRUE.equals(a.get("required")))
                        .allMatch(a->"RESOLVED".equals(a.get("resolution"))&&"READY_FOR_AUTHORIZATION".equals(a.get("disposition")));
            for(Node n:nodes)if(n.disposition()==Disposition.BLOCKED||n.disposition()==Disposition.REJECTED)
                diagnostics.add(warning(n.code(),n.id()+": "+n.cause(),source.clauseMap()));
            for(Map.Entry<String,Set<String>> unavailableClaim:claims.unavailable().entrySet()){
                Map<String,Object> c=claims.byId().get(unavailableClaim.getKey());
                if(!Boolean.TRUE.equals(c.get("required")))diagnostics.add(warning("E_CAPABILITY_UNSUPPORTED",
                        "Optional capability remains unavailable: "+string(c,"catalog_id"),source.requestEnvelope()));
            }
            for(Map<String,Object> a:clauseActions)if(Boolean.TRUE.equals(a.get("required"))&&!"RESOLVED".equals(a.get("resolution")))
                diagnostics.add(warning("CONFLICTING".equals(a.get("resolution"))?"E_REQUEST_CONFLICT":"E_REQUIRED_UNRESOLVED",
                        "Original required clause remains "+string(a,"resolution")+": "+string(a,"clause_id"),source.clauseMap()));
            if(!resolved(object(env.get("subject")))||!resolved(object(env.get("goal"))))
                diagnostics.add(warning("E_REQUIRED_UNRESOLVED","Original primary subject or goal remains unresolved in the complete request",source.clauseMap()));

            // R8RequestOracle owns the actual pre-observation FIXED_INPUT_BANK
            // and ORIGIN_RECORDS bindings. Preserve those receipts unchanged.
            Map<String,Object> graph=Json.obj("schema","AIC.IntentOperationGraph/1","task_id",identity.taskId(),"request_revision",Long.toString(identity.revision()),
                    "request_ref",source.requestEnvelope().wire(),"clause_map_ref",source.clauseMap().wire(),
                    "operations",nodes.stream().map(n->nodeWire(n,env)).toList(),"dependency_policy","EXPLICIT_ACYCLIC_GRAPH");
            graphRef=store.putJson(id(op,"intent-operation-graph"),SCHEMA,"IntentOperationGraph",graph);
            journal.bind(op,Role.CLAUSES,"INTENT_OPERATION_GRAPH",graphRef,parents(source.requestEnvelope(),source.clauseMap(),provenance,
                    nodes.stream().map(Node::condition).toList(),nodes.stream().map(Node::evidence).toList()),profiles);

            if(!entryReady){
                Status terminal=entry.code().equals("E_CAPABILITY_UNSUPPORTED")?Status.UNSUPPORTED:
                        entry.disposition()==Disposition.REJECTED?Status.REJECTED:Status.BLOCKED;
                diagnostics.add(diagnostic(failure(entry.code(),entry.cause()),source.clauseMap(),directInput==null?"MODEL_SCOPE":"DIRECT_EDIT_SCOPE"));
                ContentRef decision=intake.persistDecision(op,source.acquired(),source.candidate(),source.confirmation(),source.clauseMap(),source.requestEnvelope(),
                        graphRef,planRef,terminal==Status.BLOCKED?"BLOCKED":"REJECTED",questions,diagnostics,profiles);
                intake.finish(op,terminal,diagnostics,resource);
                return new Plan(source.requestEnvelope(),source.clauseMap(),graphRef,planRef,decision,emit,ids,nodes,diagnostics,deferred,questions,terminal,false,admissions);
            }
            Map<String,Object> plan=Json.obj("schema","AIC.IntentPlan/2","task_id",identity.taskId(),"request_revision",Long.toString(identity.revision()),
                    "request_ref",source.requestEnvelope().wire(),"clause_map_ref",source.clauseMap().wire(),"target_profile",env.get("target_profile"),
                    "format_profile",env.get("format_profile"),"semantic_profile",env.get("semantic_profile"),"operation",env.get("operation"),
                    "clause_actions",clauseActions,"verification",env.get("verification"),"authorization_ref",env.get("authorization"),
                    "operation_graph_ref",graphRef.wire(),"resource_profile",env.get("resource_profile"),"capability_claims",env.get("capability_claims"),
                    "required_effects_ref",env.get("required_effects_ref"));
            planRef=store.putJson(id(op,"intent-plan"),SCHEMA,"IntentPlan",plan);
            journal.bind(op,Role.CLAUSES,"INTENT_PLAN",planRef,parents(source.requestEnvelope(),source.clauseMap(),graphRef,ref(env,"authorization")),profiles);
            ContentRef decision=intake.persistDecision(op,source.acquired(),source.candidate(),source.confirmation(),source.clauseMap(),source.requestEnvelope(),
                    graphRef,planRef,"CONFIRMED_WITH_SCOPE",questions,diagnostics,profiles);
            intake.finish(op,Status.PASS,diagnostics,resource);
            return new Plan(source.requestEnvelope(),source.clauseMap(),graphRef,planRef,decision,emit,ids,nodes,diagnostics,deferred,questions,Status.PASS,allReady,admissions);
        }catch(AicException e){
            Status terminal=status(e);diagnostics.add(diagnostic(e,source.requestEnvelope(),"INTENT_PLAN"));
            if(terminal==Status.BLOCKED&&questions.isEmpty()){
                String entryId=ids.id(directInput==null?Kind.valueOf("MODEL_"+string(source.envelope(),"operation")):Kind.PARSE_VALIDATE);
                questions.add(question("plan-source-scope","REQUIRED_CONDITION","Confirm the actual required operation or source scope.",List.of(),List.of(entryId),
                        source.requestEnvelope(),na("No single source span"),"Actual independent source condition or required input evidence","MEANING"));
            }
            ContentRef decision=intake.persistDecision(op,source.acquired(),source.candidate(),source.confirmation(),source.clauseMap(),source.requestEnvelope(),
                    graphRef,planRef,terminal==Status.REJECTED||terminal==Status.UNSUPPORTED?"REJECTED":"BLOCKED",questions,diagnostics,profiles);
            intake.finish(op,terminal,diagnostics,resource);
            return new Plan(source.requestEnvelope(),source.clauseMap(),graphRef,planRef,decision,emit,ids,nodes,diagnostics,deferred,questions,terminal,false,admissions);
        }
    }

    private static Diagnostic warning(String code,String reason,ContentRef source){
        return Diagnostic.simple(R8Product.Stage.REQUEST_CHECK,code,"INTENT_OPERATION_SCOPE",R8StageJournal.Severity.WARNING,reason,source,R8StageJournal.Effects.NO_EFFECT);
    }
    private static List<Map<String,Object>> actualQuestions(R8RequestIntake.Fixed source,List<Map<String,Object>> initial,List<Node> nodes,
                                                             List<Map<String,Object>> actions,Map<String,Map<String,Object>> clauses){
        Set<String> blocked=new HashSet<>();Map<String,Node> table=new HashMap<>();
        for(Node n:nodes){table.put(n.id(),n);if(n.disposition()==Disposition.BLOCKED)blocked.add(n.id());}
        Set<String> unready=new HashSet<>();
        for(Map<String,Object> a:actions)if(Boolean.TRUE.equals(a.get("required"))&&!"RESOLVED".equals(a.get("resolution")))
            unready.add(string(a,"clause_id"));
        boolean unresolvedPrimary=!resolved(object(source.envelope().get("subject")))||!resolved(object(source.envelope().get("goal")));
        List<Map<String,Object>> result=new ArrayList<>();Set<String> asked=new HashSet<>(),qids=new HashSet<>();
        Set<String> askedClauses=new HashSet<>();
        for(Map<String,Object> question:initial){
            List<String> originalClauses=Json.array(question.get("clause_ids")).stream().map(Json::text).toList();
            boolean originalPortion=originalClauses.stream().anyMatch(unready::contains)
                    ||originalClauses.isEmpty()&&unresolvedPrimary&&"SUBJECT_OR_GOAL".equals(question.get("reason_kind"));
            List<String> ids=Json.array(question.get("blocked_operation_ids")).stream().map(Json::text)
                    .filter(id->blocked.contains(id)||originalPortion&&table.containsKey(id)&&table.get(id).disposition()!=Disposition.NOT_APPLICABLE).toList();
            if(ids.isEmpty())continue;
            Map<String,Object> actual=new LinkedHashMap<>(question);actual.put("blocked_operation_ids",ids);validate("MaterialQuestion",actual);
            require(qids.add(string(actual,"question_id")),"E_SCHEMA","Duplicate actual material question");
            asked.addAll(ids);askedClauses.addAll(originalClauses);result.add(fixed(actual));
        }
        for(Map<String,Object> action:actions){
            String clause=string(action,"clause_id");
            if(!unready.contains(clause)||askedClauses.contains(clause))continue;
            List<String> affected=Json.array(action.get("affected_operation_ids")).stream().map(Json::text)
                    .filter(id->table.containsKey(id)&&table.get(id).disposition()!=Disposition.NOT_APPLICABLE).toList();
            if(affected.isEmpty())continue;
            String id="original-clause-"+clause;
            if(!qids.add(id))continue;
            Map<String,Object> meaning=object(clauses.get(clause).get("meaning"));
            result.add(question(id,"REQUIRED_CONDITION","Confirm the remaining original required condition: "+clause+".",
                    List.of(clause),affected,source.clauseMap(),object(meaning.get("span")),
                    "Actual explicit source or independently confirmed original condition","MEANING"));
        }
        for(Node n:nodes){
            if(n.disposition()!=Disposition.BLOCKED||asked.contains(n.id())||n.cause().startsWith("Actual upstream"))continue;
            String reason,impact,prompt,answer;
            switch(n.code()){
                case "E_INPUT"->{reason="INPUT_OR_RESOURCE";impact="REQUIRED_EVIDENCE";prompt="Supply the actual required native input bank or independently confirm the compilation scope.";answer="Actual fixed typed input/partition or independently grounded source scope";}
                case "E_ORACLE_UNAVAILABLE"->{reason="INDEPENDENT_EXPECTATION";impact="REQUIRED_EVIDENCE";prompt="Supply independent pre-fixed expectation or reference evidence.";answer="Actual independent fixed expectation, comparison and input-domain evidence";}
                case "E_PERMISSION"->{reason="AUTHORIZATION";impact="IRREVERSIBLE_EFFECT";prompt="Establish the actual required effect scope.";answer="Actual scoped authorization and effect-identity proof";}
                default->{reason="REQUIRED_CONDITION";impact="MEANING";prompt="Confirm the actual required condition for "+n.kind().name()+".";answer="Actual explicit or independently confirmed source condition";}
            }
            Set<String> affected=new LinkedHashSet<>();affected.add(n.id());boolean changed=true;
            while(changed){changed=false;for(Node d:nodes)if(blocked.contains(d.id())&&d.dependencies().stream().anyMatch(affected::contains)&&affected.add(d.id()))changed=true;}
            String qid="plan-"+n.kind().name().toLowerCase(Locale.ROOT);
            if(!qids.add(qid))continue;
            result.add(question(qid,reason,prompt,n.requiredClauses().stream().sorted().toList(),List.copyOf(affected),source.clauseMap(),
                    na("No single original source span"),answer,impact));asked.addAll(affected);
        }
        return List.copyOf(result);
    }
}
