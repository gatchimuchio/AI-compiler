package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8EvidenceStore.RunIdentity;
import aic.R8StageJournal.ArtifactOutput;
import aic.R8StageJournal.Diagnostic;
import aic.R8StageJournal.Operation;
import aic.R8StageJournal.Role;
import aic.R8StageJournal.Status;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/** Guarded raw/advanced R8 request acquisition and confirmed meaning production. */
final class R8RequestIntake {
    static final String SCHEMA="DP02_FinalRequestEnvelope.schema.json";
    private static final String MODEL="DP03_FinalModelContracts.schema.json";
    private static final List<String> PROFILE_FIELDS=List.of("target_profile","format_profile","semantic_profile","execution_profile","model_profile","resource_profile");
    private static final Set<String> ENVELOPE_FIELDS=Set.of("operation","base_symbol","edit_contract","target_profile","format_profile","semantic_profile",
            "execution_profile","model_profile","resource_profile","verification","required_effects_ref","authorization","capability_claims");

    /** Installed actual acquisition boundary. It checks protected source identity,
     * actual actor and acquisition evidence. Bytes are independently read from the
     * guarded Store. Neither a candidate nor a path claim establishes origin. */
    interface SourceAuthority {
        SourceObservation observe(RunIdentity identity,ContentRef source,ContentRef identityEvidence);
        void verifyAdvanced(RunIdentity identity,ContentRef envelope,ContentRef acquisition,ContentRef original);
        default List<ContentRef> admittedSources(){return List.of();}
        default List<ContentRef> referenceProjection(ContentRef actual){return List.of();}
        default ContentRef prepareRawContext(Operation operation,ContentRef raw,ContentRef context){return context;}
        /** An installed authority may bind an immutable supplied envelope to this
         * run's actual guarded occurrences while preserving its original bytes. */
        default ContentRef prepareAdvanced(Operation operation,ContentRef envelope){return envelope;}
    }
    record SourceObservation(ContentRef source,ContentRef identityEvidence,Map<String,Object> actor,Instant acquiredAt){
        SourceObservation{
            present(source,"Actual source reference");present(identityEvidence,"Actual protected source evidence");
            actor=fixed(actor);Objects.requireNonNull(acquiredAt);
            R8Schema.ofAsset(R8EvidenceStore.EVIDENCE_SCHEMA).validate("TextValue",actor);
        }
    }
    record Acquired(ContentRef sourceRef,ContentRef rawRef,ContentRef contextRef,ContentRef acquisitionRef,ContentRef acquisitionEvent,
                    byte[] rawBytes,Map<String,Object> context,Set<ContentRef> authorizedContextSources,Status status,List<Diagnostic> diagnostics){
        Acquired{rawBytes=rawBytes.clone();context=fixed(context);authorizedContextSources=Set.copyOf(authorizedContextSources);diagnostics=List.copyOf(diagnostics);}
        @Override public byte[] rawBytes(){return rawBytes.clone();}
    }

    /** Actual source/context or authenticated user reply, interpreted by a
     * trusted resolver. All authority-bearing fields come from acquired source
     * evidence. The untrusted intake candidate cannot supply this capability. */
    interface ConfirmationAuthority {
        Confirmation observe(RunIdentity identity,Acquired acquired,ContentRef candidateRef,Map<String,Object> candidate);
    }
    enum ConfirmationState { CONFIRMED_WITH_SCOPE,UNRESOLVED,CONFLICTING,REJECTED }
    record Confirmation(ConfirmationState state,String kind,Map<String,Object> actor,List<ContentRef> sourceRefs,ContentRef priorEvent,
                        Instant observedAt,Map<String,Object> subject,Map<String,Object> goal,List<Map<String,Object>> clauses,
                        Set<String> confirmedIds,Set<String> unresolvedIds,Set<String> conflictingIds,Map<String,Object> envelopeFields,
                        boolean changedMeaningRequiresRevision,List<Map<String,Object>> questions){
        Confirmation{
            Objects.requireNonNull(state);text(kind);actor=fixed(actor);sourceRefs=List.copyOf(sourceRefs);Objects.requireNonNull(priorEvent);Objects.requireNonNull(observedAt);
            subject=fixed(subject);goal=fixed(goal);clauses=clauses.stream().map(R8RequestIntake::fixed).toList();
            confirmedIds=Set.copyOf(confirmedIds);unresolvedIds=Set.copyOf(unresolvedIds);conflictingIds=Set.copyOf(conflictingIds);
            envelopeFields=fixed(envelopeFields);questions=questions.stream().map(R8RequestIntake::fixed).toList();
        }
    }
    /** READY means fixed meaning only. Confirmed operation authorization follows
     * the actual IntentPlan in a distinct AUTHORIZATION stage. */
    record Fixed(Acquired acquired,ContentRef candidate,ContentRef confirmation,ContentRef clauseMap,ContentRef requestEnvelope,
                 ContentRef decision,Map<String,Object> envelope,List<Map<String,Object>> clauses,List<Map<String,Object>> questions,
                 List<Diagnostic> diagnostics,Status status,Operation operation,boolean advanced){
        Fixed{
            Objects.requireNonNull(acquired);Objects.requireNonNull(candidate);Objects.requireNonNull(confirmation);Objects.requireNonNull(clauseMap);
            Objects.requireNonNull(requestEnvelope);Objects.requireNonNull(decision);envelope=fixed(envelope);
            clauses=clauses.stream().map(R8RequestIntake::fixed).toList();questions=questions.stream().map(R8RequestIntake::fixed).toList();diagnostics=List.copyOf(diagnostics);
        }
        boolean readyForPlan(){return status==Status.RUNNING&&requestEnvelope.present()&&clauseMap.present();}
    }
    private final RunIdentity identity;
    private final R8EvidenceStore store;
    private final R8StageJournal journal;
    private final R8Policy.Grant grant;
    private final ContentRef guard,authorization,resources;
    private final Map<ContentRef,byte[]> observedSpanSources=new HashMap<>();

    R8RequestIntake(RunIdentity identity,R8EvidenceStore store,R8StageJournal journal,R8Policy.Grant grant,
                    ContentRef guard,ContentRef authorization,ContentRef resources){
        this.identity=Objects.requireNonNull(identity);this.store=Objects.requireNonNull(store);this.journal=Objects.requireNonNull(journal);this.grant=Objects.requireNonNull(grant);
        this.guard=present(guard,"Actual worker guard binding");this.authorization=present(authorization,"Actual worker authorization");this.resources=present(resources,"Actual worker resource profile");
        require(identity.equals(store.identity())&&identity.equals(journal.snapshot().identity())&&identity.taskId().equals(grant.taskId())
                &&identity.revision()==grant.revision()&&grant.operation()==R8Product.Operation.RUN,"E_PERMISSION","Actual request task/grant identity differs");
        grant.require(R8Policy.Action.READ_INPUT);
        require(grant.authorizationDigest().equals(authorization.sha256()),"E_PERMISSION","Worker authorization digest differs");
        store.requireGuardedAdmission(guard,authorization,resources);
    }
    RunIdentity identity(){return identity;}

    Acquired acquireRaw(Operation op,ContentRef source,ContentRef context,ContentRef sourceIdentityProof,SourceAuthority authority,
                        ContentRef resource,List<ContentRef> profileRefs){
        requireCheck(op);validate("RawInput",Json.obj("raw_source_ref",source.wire(),"context_ref",context.wire()));
        start(op,parents(source,context,sourceIdentityProof,authority==null?List.of():authority.admittedSources()),profileRefs,resource);
        byte[] bytes=null;ContentRef raw=none("Original source not acquired"),receipt=none("Acquisition not established"),event=none("Source event not observed");
        try{
            require(authority!=null,"E_ENFORCEMENT_UNAVAILABLE","Actual protected source authority unavailable");
            SourceObservation observation=authority.observe(identity,source,sourceIdentityProof);
            require(observation!=null,"E_ENFORCEMENT_UNAVAILABLE","Actual protected source observation unavailable");
            require(source.equals(observation.source())&&sourceIdentityProof.equals(observation.identityEvidence()),"E_PERMISSION","Protected source observation differs");
            store.verifyPresent(sourceIdentityProof);bytes=store.readVerified(source);
            require(source.sizeBytes()==bytes.length&&source.sha256().equals(Archive.sha256(bytes)),"E_INPUT","Actual original source digest differs");
            boolean validUtf8=true;try{strictUtf8(bytes);}catch(AicException invalid){validUtf8=false;}
            // The already acquired immutable guarded source is the exact stored
            // original. A second copy would make every source ref in the
            // independently supplied context/input bank denote a different occurrence.
            raw=source;
            require(raw.sha256().equals(source.sha256())&&raw.sizeBytes()==source.sizeBytes(),"E_INPUT","Original source copy differs");
            journal.bind(op,Role.RAW_REQUEST,"STORED_ORIGINAL",raw,parents(context,sourceIdentityProof),profileRefs);
            event=lastEvent(op);
            Instant observed=Instant.parse(string(object(store.readJson(event).get("observed_at")),"value"));
            require(!observation.acquiredAt().isAfter(observed),"E_INPUT","Actual acquisition occurred after its source observation event");
            Map<String,Object> acquisition=Json.obj("schema","AIC.SourceAcquisition/1","task_id",identity.taskId(),"request_revision",revision(),
                    "acquisition_kind","RAW_INTAKE","source_ref",source.wire(),"stored_original_ref",raw.wire(),
                    "source_identity_evidence_ref",sourceIdentityProof.wire(),"acquired_at",observation.acquiredAt().toString(),
                    "acquisition_event_seq",eventSeq(event),"origin_actor_ref",observation.actor());
            receipt=store.putJson(id(op,"source-acquisition"),SCHEMA,"SourceAcquisition",acquisition);
            journal.bind(op,Role.RAW_REQUEST,"SOURCE_ACQUISITION",receipt,parents(raw,sourceIdentityProof,event),profileRefs);
            require(validUtf8,"E_INPUT","Original source is not strict UTF8");
            context=authority.prepareRawContext(op,raw,context);
            Map<String,Object> contextData=readBoundedJson(context);validate("RawContext",contextData);
            Set<ContentRef> explicitSources=contextSources(context,contextData);
            validateRawCapabilities(contextData,source,raw,explicitSources);
            finish(op,Status.PASS,List.of(),resource);
            return new Acquired(source,raw,context,receipt,event,bytes,contextData,explicitSources,Status.PASS,List.of());
        }catch(AicException e){
            Diagnostic failure=diagnostic(e,raw.present()?raw:source,"Raw acquisition or source checks");
            Status terminal=status(e);finish(op,terminal,List.of(failure),resource);
            return new Acquired(source,raw,context,receipt,event,bytes==null?new byte[0]:bytes,Map.of(),Set.of(),terminal,List.of(failure));
        }
    }

    private Set<ContentRef> contextSources(ContentRef context,Map<String,Object> data){
        Set<ContentRef> result=new LinkedHashSet<>();result.add(context);
        for(ContentRef input:refs(data,"project_inputs")){store.verifyPresent(input);result.add(input);}
        ContentRef explicit=valueRef(data.get("explicit_context_ref"));
        if(explicit.present()){store.verifyPresent(explicit);result.add(explicit);}
        return Set.copyOf(result);
    }
    private void validateRawCapabilities(Map<String,Object> context,ContentRef source,ContentRef raw,Set<ContentRef> allowed){
        Set<String> seen=new HashSet<>();
        for(Map<String,Object> claim:objects(context.get("explicit_capability_claims"))){
            require(seen.add(string(claim,"claim_id")),"E_SCHEMA","Duplicate raw capability claim");
            ContentRef basis=ref(claim,"source_ref"),catalog=ref(claim,"catalog_ref");
            require(basis.equals(source)||basis.equals(raw)||allowed.contains(basis),"E_INPUT","Explicit capability has no actual admitted source");
            store.verifyPresent(basis);store.verifyPresent(catalog);
            R8IntentPlanner.checkDeclaredCapability(store,catalog,string(claim,"catalog_kind"),string(claim,"catalog_id"),grant.target());
        }
    }


    Fixed confirmCandidate(Operation op,Acquired acquired,ContentRef candidateRef,ConfirmationAuthority authority,
                           R8RequestScope.Profiles profiles,List<ContentRef> profileRefs,List<String> pendingOperationIds,ContentRef resource){
        require(acquired.status()==Status.PASS&&acquired.acquisitionRef().present(),"E_PERMISSION","Actual admitted raw acquisition required");
        requireCheck(op);present(candidateRef,"Actual IntakeCandidate/2 reference");
        start(op,parents(acquired.rawRef(),acquired.contextRef(),acquired.acquisitionRef(),candidateRef),profileRefs,resource);
        ContentRef confirmation=none("No actual confirmation"),clauseMap=none("No confirmed clause map"),envelope=none("No confirmed envelope");
        List<Map<String,Object>> finalClauses=List.of(),questions=List.of();Map<String,Object> finalEnvelope=Map.of();
        try{
            store.verifyPresent(acquired.rawRef());
            journal.bind(op,Role.RAW_REQUEST,"STORED_ORIGINAL",acquired.rawRef(),parents(acquired.acquisitionRef()),profileRefs);
            Map<String,Object> candidate=readBoundedJson(candidateRef);R8Schema.ofAsset(MODEL).validate("IntakeCandidate",candidate);
            journal.bind(op,Role.CLAUSES,"INTAKE_CANDIDATE",candidateRef,parents(acquired.rawRef(),acquired.contextRef()),profileRefs);
            List<Map<String,Object>> original=objects(candidate.get("clauses"));
            validateClauseSet(acquired,original,acquired.authorizedContextSources(),false);
            validateMeaning(acquired,object(candidate.get("subject")),acquired.authorizedContextSources(),false);
            validateMeaning(acquired,object(candidate.get("goal")),acquired.authorizedContextSources(),false);
            checkCandidateProposals(acquired,candidate,original);
            Confirmation actual=authority==null?null:authority.observe(identity,acquired,candidateRef,candidate);
            if(actual==null){
                Map<String,Object> subject=unresolvedMeaning(object(candidate.get("subject"))),goal=unresolvedMeaning(object(candidate.get("goal")));
                finalClauses=original.stream().map(c->{Map<String,Object> copy=new LinkedHashMap<>(c);copy.put("meaning",unresolvedMeaning(object(c.get("meaning"))));return fixed(copy);}).toList();
                Map<String,Object> pending=clauseMap(acquired,subject,goal,finalClauses,R8EvidenceStore.unknown("Actual independent confirmation unavailable"));
                clauseMap=store.putJson(id(op,"clause-map"),SCHEMA,"ClauseMap",pending);
                journal.bind(op,Role.CLAUSES,"CONFIRMED_CLAUSE_MAP",clauseMap,parents(acquired.rawRef(),acquired.contextRef(),candidateRef),profileRefs);
                questions=materialQuestions(acquired,candidateRef,subject,goal,finalClauses,List.of(),pendingOperationIds,acquired.authorizedContextSources());
                throw failure("E_REQUIRED_UNRESOLVED","Actual independent source confirmation unavailable");
            }
            require(!actual.changedMeaningRequiresRevision(),"E_REQUEST_CONFLICT","Actual confirmation changes immutable request revision");
            require(Set.of("EXPLICIT_CONTEXT","USER_REPLY","SCOPED_INDEPENDENT_ACTION").contains(actual.kind()),"E_SCHEMA","Invalid actual confirmation kind");
            Set<ContentRef> confirmedSources=new LinkedHashSet<>(acquired.authorizedContextSources());
            for(ContentRef r:actual.sourceRefs()){
                require(!r.equals(candidateRef)&&journal.snapshot().stages().stream().noneMatch(s->Set.of(R8Product.Stage.MODEL_PREPARE,R8Product.Stage.MODEL_INVOKE,R8Product.Stage.EXTRACT).contains(s.operation().stage())&&s.outputRefs().contains(r)),
                        "E_PERMISSION","Model produced content cannot confirm its own interpretation");
                store.verifyPresent(r);confirmedSources.add(r);
            }
            finalClauses=applyConfirmation(original,actual);
            validateClauseSet(acquired,finalClauses,confirmedSources,true);
            Map<String,Object> subject=actual.subject(),goal=actual.goal();
            validateMeaning(acquired,subject,confirmedSources,true);validateMeaning(acquired,goal,confirmedSources,true);
            boolean accepted=actual.state()==ConfirmationState.CONFIRMED_WITH_SCOPE&&resolved(subject)&&resolved(goal)
                    &&actual.priorEvent().present()&&!actual.sourceRefs().isEmpty()&&"KNOWN".equals(actual.actor().get("state"));
            if(actual.priorEvent().present()){
                verifyConfirmationEvent(actual,op);
                ContentRef pair=none("Primary subject or goal unconfirmed");
                if(resolved(subject)&&resolved(goal)){
                    pair=store.putJson(id(op,"confirmed-meaning-pair"),SCHEMA,"ConfirmedMeaningPair",
                            Json.obj("schema","AIC.ConfirmedMeaningPair/1","task_id",identity.taskId(),"request_revision",revision(),
                                    "source_request_ref",acquired.rawRef().wire(),"subject",subject,"goal",goal));
                }
                Map<String,Object> receipt=Json.obj("schema","AIC.IntakeConfirmation/1","task_id",identity.taskId(),"request_revision",revision(),
                        "raw_ref",acquired.rawRef().wire(),"context_ref",knownRef(acquired.contextRef()),"candidate_ref",knownRef(candidateRef),
                        "confirmation_actor_ref",actual.actor(),"confirmation_source_refs",wires(actual.sourceRefs()),
                        "confirmed_subject_goal_ref",valueRefWire(pair),"confirmed_clause_ids",orderedIds(finalClauses,actual.confirmedIds()),
                        "unresolved_clause_ids",orderedIds(finalClauses,actual.unresolvedIds()),
                        "conflicting_clause_ids",orderedIds(finalClauses,actual.conflictingIds()),
                        "state",accepted?"CONFIRMED_WITH_SCOPE":actual.state()==ConfirmationState.CONFIRMED_WITH_SCOPE?"UNRESOLVED":actual.state().name(),
                        "confirmed_at",actual.observedAt().toString(),"confirmation_event_seq",eventSeq(actual.priorEvent()),"confirmation_kind",actual.kind());
                confirmation=store.putJson(id(op,"intake-confirmation"),SCHEMA,"IntakeConfirmation",receipt);
                journal.bind(op,Role.CLAUSES,"INTAKE_CONFIRMATION",confirmation,parents(acquired.rawRef(),acquired.contextRef(),candidateRef,pair,actual.priorEvent(),actual.sourceRefs()),profileRefs);
            }
            Map<String,Object> clauseData=clauseMap(acquired,subject,goal,finalClauses,valueRefWire(confirmation));
            clauseMap=store.putJson(id(op,"clause-map"),SCHEMA,"ClauseMap",clauseData);
            journal.bind(op,Role.CLAUSES,"CONFIRMED_CLAUSE_MAP",clauseMap,parents(acquired.rawRef(),acquired.contextRef(),candidateRef,confirmation),profileRefs);
            boolean requiredConflict=requiredConflict(finalClauses)||"CONFLICTING".equals(subject.get("resolution"))||"CONFLICTING".equals(goal.get("resolution"));
            boolean requiredUnresolved=finalClauses.stream().anyMatch(c->Boolean.TRUE.equals(c.get("required"))&&!clauseReady(c));
            questions=materialQuestions(acquired,candidateRef,subject,goal,finalClauses,actual.questions(),pendingOperationIds,confirmedSources);
            if(requiredConflict||actual.state()==ConfirmationState.CONFLICTING||actual.state()==ConfirmationState.REJECTED)
                throw failure("E_REQUEST_CONFLICT","Actual required source interpretation conflicts");
            if(!accepted||requiredUnresolved&&!"SCOPED_INDEPENDENT_ACTION".equals(actual.kind()))
                throw failure("E_REQUIRED_UNRESOLVED","Material source condition or confirmation unresolved");
            require(actual.envelopeFields().keySet().equals(ENVELOPE_FIELDS),"E_REQUIRED_UNRESOLVED","Actual confirmed operation/profile/effect scope incomplete");
            finalEnvelope=buildEnvelope(acquired,subject,goal,finalClauses,actual.envelopeFields());
            checkContextConsistency(acquired,finalEnvelope);
            verifyEnvelope(acquired,finalEnvelope,profiles,confirmedSources);
            envelope=store.putJson(id(op,"request-envelope"),SCHEMA,"RequestEnvelope",finalEnvelope);
            List<ContentRef> projected=authority instanceof SourceAuthority actualSource?actualSource.referenceProjection(acquired.contextRef()):List.of();
            journal.bind(op,Role.CLAUSES,"REQUEST_ENVELOPE",envelope,parents(acquired.rawRef(),acquired.acquisitionRef(),acquired.contextRef(),clauseMap,confirmation,projected),profileRefs);
            return new Fixed(acquired,candidateRef,confirmation,clauseMap,envelope,none("Decision follows actual plan"),finalEnvelope,
                    finalClauses,questions,List.of(),Status.RUNNING,op,false);
        }catch(AicException e){
            Status terminal=status(e,profiles);Diagnostic reason=diagnostic(e,candidateRef,"Candidate interpretation");
            if(questions.isEmpty()&&terminal==Status.BLOCKED)
                questions=List.of(question("required-condition","REQUIRED_CONDITION","Confirm the necessary request interpretation or profile condition.",
                        List.of(),pendingOperationIds,candidateRef,na("No single source span"),"Actual explicit user source or accepted profile/authority evidence","MEANING"));
            ContentRef decision=persistDecision(op,acquired,candidateRef,confirmation,clauseMap,envelope,none("No operation graph"),none("No IntentPlan"),
                    terminal==Status.REJECTED||terminal==Status.UNSUPPORTED?"REJECTED":"BLOCKED",questions,List.of(reason),profileRefs);
            finish(op,terminal,List.of(reason),resource);
            return new Fixed(acquired,candidateRef,confirmation,clauseMap,envelope,decision,finalEnvelope,finalClauses,questions,List.of(reason),terminal,op,false);
        }
    }

    /** Prepared /2 retains its original actual envelope and acquisition. It is
     * checked under the current guarded operation without synthetic intake. */
    Fixed readAdvanced(Operation op,ContentRef envelope,SourceAuthority authority,R8RequestScope.Profiles profiles,
                       List<ContentRef> profileRefs,ContentRef resource){
        requireCheck(op);present(envelope,"Actual advanced /2 envelope");
        start(op,parents(envelope,authority==null?List.of():authority.admittedSources()),profileRefs,resource);
        ContentRef raw=none("Advanced original unavailable"),acqRef=none("Advanced acquisition unavailable"),context=none("No declared context"),clauseRef=none("No clause map");
        Acquired acquired=null;Map<String,Object> value=Map.of();List<Map<String,Object>> clauses=List.of();
        try{
            require(authority!=null,"E_ENFORCEMENT_UNAVAILABLE","Actual advanced source authority unavailable");
            envelope=authority.prepareAdvanced(op,envelope);
            value=readBoundedJson(envelope);validate("RequestEnvelope",value);sameIdentity(value);
            raw=ref(value,"original_request");Map<String,Object> origin=object(value.get("origin"));acqRef=ref(origin,"acquisition_ref");
            Map<String,Object> acquisition=readBoundedJson(acqRef);validate("SourceAcquisition",acquisition);sameIdentity(acquisition);
            ContentRef source=ref(acquisition,"source_ref");
            require(raw.equals(ref(acquisition,"stored_original_ref"))&&origin.get("acquired_at").equals(acquisition.get("acquired_at"))
                    &&origin.get("intake_kind").equals(acquisition.get("acquisition_kind"))&&origin.get("requester_ref").equals(acquisition.get("origin_actor_ref")),
                    "E_INPUT","Advanced original acquisition lineage differs");
            require(authority!=null,"E_ENFORCEMENT_UNAVAILABLE","Actual advanced source authority unavailable");
            authority.verifyAdvanced(identity,envelope,acqRef,raw);store.verifyPresent(ref(acquisition,"source_identity_evidence_ref"));
            byte[] bytes=store.readVerified(raw);byte[] original=source.equals(raw)?bytes:store.readVerified(source);
            require(java.util.Arrays.equals(bytes,original)&&raw.sha256().equals(source.sha256())&&raw.sizeBytes()==source.sizeBytes(),
                    "E_INPUT","Advanced original bytes differ");
            strictUtf8(bytes);context=valueRef(origin.get("context_ref"));Map<String,Object> data=Map.of();Set<ContentRef> explicit=Set.of();
            if(context.present()){data=readBoundedJson(context);validate("RawContext",data);explicit=contextSources(context,data);}
            acquired=new Acquired(source,raw,context,acqRef,none("Original acquisition event retained by actual source authority"),bytes,data,explicit,Status.PASS,List.of());
            if(!journal.view(op).outputRefs().contains(raw))journal.bind(op,Role.RAW_REQUEST,"STORED_ORIGINAL",raw,source.equals(raw)?parents(acqRef):parents(acqRef,source),profileRefs);
            else require(raw.equals(journal.actualBoundOutput(op,Role.RAW_REQUEST,"STORED_ORIGINAL")),"E_ARTIFACT_CONFLICT","Advanced source authority bound another original");
            journal.bind(op,Role.RAW_REQUEST,"SOURCE_ACQUISITION",acqRef,parents(source,raw,ref(acquisition,"source_identity_evidence_ref")),profileRefs);
            clauses=objects(value.get("clauses"));verifyEnvelope(acquired,value,profiles,explicit);
            if(context.present())checkContextConsistency(acquired,value);
            Map<String,Object> clauseData=clauseMap(acquired,object(value.get("subject")),object(value.get("goal")),clauses,
                    na("Actual advanced prepared interpretation, no intake confirmation fabricated"));
            clauseData.put("context_ref",origin.get("context_ref"));
            clauseRef=store.putJson(id(op,"clause-map"),SCHEMA,"ClauseMap",clauseData);
            journal.bind(op,Role.CLAUSES,"CONFIRMED_CLAUSE_MAP",clauseRef,parents(envelope,raw,acqRef,context),profileRefs);
            journal.bind(op,Role.CLAUSES,"REQUEST_ENVELOPE",envelope,parents(raw,acqRef,context,authority.referenceProjection(envelope)),profileRefs);
            return new Fixed(acquired,none("Advanced route has no intake candidate"),none("Advanced route has no new intake confirmation"),clauseRef,envelope,
                    none("Decision follows actual plan"),value,clauses,List.of(),List.of(),Status.RUNNING,op,true);
        }catch(AicException e){
            Diagnostic d=diagnostic(e,envelope,"Advanced prepared request");
            Status terminal=status(e,profiles);ContentRef decision=none("Advanced request cannot produce identified intake decision");
            if(acquired!=null)decision=persistDecision(op,acquired,none("No intake candidate"),none("No synthetic intake confirmation"),clauseRef,
                    none("No accepted advanced envelope"),none("No operation graph"),none("No IntentPlan"),terminal==Status.BLOCKED?"BLOCKED":"REJECTED",List.of(),List.of(d),profileRefs);
            finish(op,terminal,List.of(d),resource);
            if(acquired==null)acquired=new Acquired(raw,raw,context,acqRef,none("No actual acquisition event"),new byte[0],Map.of(),Set.of(),terminal,List.of(d));
            return new Fixed(acquired,none("Advanced route"),none("Advanced route"),clauseRef,none("No accepted advanced envelope"),decision,value,clauses,List.of(),List.of(d),terminal,op,true);
        }
    }


    private List<Map<String,Object>> applyConfirmation(List<Map<String,Object>> original,Confirmation actual){
        Map<String,Map<String,Object>> previous=new LinkedHashMap<>();for(Map<String,Object> c:original)previous.put(string(c,"clause_id"),c);
        List<Map<String,Object>> out=new ArrayList<>();Set<String> ids=new HashSet<>();
        Set<String> states=new HashSet<>();
        for(Set<String> state:List.of(actual.confirmedIds(),actual.unresolvedIds(),actual.conflictingIds()))
            for(String id:state)require(states.add(id),"E_SCHEMA","Confirmation disposition sets overlap");
        if(!actual.confirmedIds().isEmpty())require(actual.priorEvent().present()&&!actual.sourceRefs().isEmpty()&&"KNOWN".equals(actual.actor().get("state")),
                "E_PERMISSION","Actual confirmed clauses lack authenticated source evidence");
        for(Map<String,Object> current:actual.clauses()){
            validate("Clause",current);String id=string(current,"clause_id");
            require(ids.add(id)&&states.contains(id),"E_SCHEMA","Duplicate or unclassified confirmation clause");
            String expected=actual.confirmedIds().contains(id)?"RESOLVED":actual.conflictingIds().contains(id)?"CONFLICTING":"UNRESOLVED";
            Map<String,Object> copy=new LinkedHashMap<>(current),meaning=new LinkedHashMap<>(object(current.get("meaning")));
            if(!actual.confirmedIds().contains(id)&&previous.containsKey(id)){
                Map<String,Object> before=new LinkedHashMap<>(previous.get(id)),beforeMeaning=new LinkedHashMap<>(object(before.get("meaning")));
                beforeMeaning.remove("resolution");before.put("meaning",beforeMeaning);
                Map<String,Object> comparison=new LinkedHashMap<>(copy),cm=new LinkedHashMap<>(meaning);cm.remove("resolution");comparison.put("meaning",cm);
                require(before.equals(comparison),"E_REQUEST_CONFLICT","Unconfirmed candidate clause meaning changed without actual confirmation");
            }
            meaning.put("resolution",expected);copy.put("meaning",meaning);out.add(fixed(copy));
        }
        require(ids.equals(states)&&ids.containsAll(previous.keySet()),"E_SCHEMA","Confirmation omitted candidate obligations or disposition IDs");
        return List.copyOf(out);
    }

    private void verifyConfirmationEvent(Confirmation actual,Operation current){
        require(journal.snapshot().eventRefs().contains(actual.priorEvent()),"E_PERMISSION","Actual confirmation observation event not in current run journal");
        Map<String,Object> event=store.readJson(actual.priorEvent());R8Schema.ofAsset(R8EvidenceStore.EVIDENCE_SCHEMA).validate("EventRecord",event);
        require(identity.equals(RunIdentity.read(event.get("identity")))&&"ARTIFACT_OBSERVED".equals(event.get("event_kind")),"E_PERMISSION","Actual confirmation source acquisition event differs");
        Instant observed=Instant.parse(string(object(event.get("observed_at")),"value"));
        require(!actual.observedAt().isAfter(observed),"E_PERMISSION","Confirmation timestamp precedes no actual event");
        ContentRef cause=ref(event,"causal_ref");boolean matched=actual.sourceRefs().contains(cause);
        if(!matched&&cause.present()){
            try{
                Map<String,Object> binding=store.readJson(cause);
                if("AIC.ArtifactBinding/2".equals(binding.get("schema"))){
                    R8Schema.ofAsset(R8EvidenceStore.EVIDENCE_SCHEMA).validate("ArtifactBinding",binding);
                    matched=identity.equals(RunIdentity.read(binding.get("identity")))&&(actual.sourceRefs().contains(ref(binding,"content"))
                            ||refs(binding,"parent_refs").stream().anyMatch(actual.sourceRefs()::contains));
                }
            }catch(AicException unavailable){matched=false;}
        }
        require(matched,"E_PERMISSION","Confirmation event lacks actual authenticated source reference");
    }

    private Map<String,Object> buildEnvelope(Acquired source,Map<String,Object> subject,Map<String,Object> goal,
                                             List<Map<String,Object>> clauses,Map<String,Object> admitted){
        Map<String,Object> acquisition=store.readJson(source.acquisitionRef());
        Map<String,Object> origin=Json.obj("requester_ref",acquisition.get("origin_actor_ref"),"intake_kind","RAW_INTAKE",
                "context_ref",knownRef(source.contextRef()),"acquired_at",acquisition.get("acquired_at"),"acquisition_ref",source.acquisitionRef().wire());
        Map<String,Object> envelope=new LinkedHashMap<>();
        envelope.put("schema","AIC.Request/2");envelope.put("task_id",identity.taskId());envelope.put("request_revision",revision());
        envelope.put("original_request",source.rawRef().wire());envelope.put("origin",origin);
        envelope.put("subject",subject);envelope.put("goal",goal);envelope.put("clauses",clauses);
        for(String field:List.of("operation","base_symbol","edit_contract","target_profile","format_profile","semantic_profile","execution_profile",
                "model_profile","verification","authorization","capability_claims","resource_profile","required_effects_ref"))envelope.put(field,admitted.get(field));
        validate("RequestEnvelope",envelope);return fixed(envelope);
    }

    private Map<String,Object> clauseMap(Acquired source,Map<String,Object> subject,Map<String,Object> goal,List<Map<String,Object>> clauses,Map<String,Object> confirmation){
        return Json.obj("schema","AIC.ClauseMap/2","task_id",identity.taskId(),"request_revision",revision(),"original_request",source.rawRef().wire(),
                "context_ref",valueRefWire(source.contextRef()),"subject",subject,"goal",goal,"clauses",clauses,"confirmation_ref",confirmation);
    }

    private void checkContextConsistency(Acquired source,Map<String,Object> envelope){
        Map<String,Object> context=source.context();
        if(context.isEmpty())return;
        compareKnown(context.get("operation"),envelope.get("operation"),"operation");
        for(String profile:PROFILE_FIELDS)compareKnown(context.get(profile),envelope.get(profile),profile);
        for(String field:List.of("base_symbol","edit_contract","required_effects_ref")){
            Map<String,Object> raw=object(context.get(field));
            if(!"UNKNOWN".equals(raw.get("state")))require(raw.equals(envelope.get(field)),"E_REQUEST_CONFLICT","Confirmed "+field+" differs from explicit context");
        }
        compareKnown(context.get("authorization_ref"),envelope.get("authorization"),"authorization");
        Map<String,Object> raw=object(context.get("verification")),fin=object(envelope.get("verification"));
        compareKnown(raw.get("mode"),fin.get("mode"),"verification mode");
        for(String field:List.of("input_bank_ref","symbol_reference_plan_ref"))
            if(ref(raw,field).present())require(raw.get(field).equals(fin.get(field)),"E_REQUEST_CONFLICT","Confirmed "+field+" differs from actual context");
        for(String field:List.of("oracle_set_ref","effect_scope"))
            if(!"UNKNOWN".equals(object(raw.get(field)).get("state")))require(raw.get(field).equals(fin.get(field)),"E_REQUEST_CONFLICT","Confirmed "+field+" differs from actual context");
        if(!refs(raw,"independent_expected_refs").isEmpty())require(raw.get("independent_expected_refs").equals(fin.get("independent_expected_refs")),
                "E_REQUEST_CONFLICT","Confirmed independent expectations differ from supplied context");
        Map<String,Map<String,Object>> claims=new HashMap<>();
        for(Map<String,Object> c:objects(envelope.get("capability_claims")))claims.put(string(c,"claim_id"),c);
        for(Map<String,Object> rawClaim:objects(context.get("explicit_capability_claims"))){
            Map<String,Object> c=claims.get(string(rawClaim,"claim_id"));require(c!=null,"E_REQUEST_CONFLICT","Explicit capability claim omitted");
            for(String key:List.of("catalog_kind","catalog_id","catalog_ref","source_ref"))require(rawClaim.get(key).equals(c.get(key)),
                    "E_REQUEST_CONFLICT","Explicit capability claim identity changed");
        }
    }

    private void verifyEnvelope(Acquired source,Map<String,Object> envelope,R8RequestScope.Profiles profiles,Set<ContentRef> explicit){
        validate("RequestEnvelope",envelope);sameIdentity(envelope);
        require(source.rawRef().equals(ref(envelope,"original_request"))&&source.acquisitionRef().equals(ref(object(envelope.get("origin")),"acquisition_ref")),
                "E_INPUT","Confirmed envelope raw/acquisition lineage differs");
        validateMeaning(source,object(envelope.get("subject")),explicit,true);validateMeaning(source,object(envelope.get("goal")),explicit,true);
        List<Map<String,Object>> clauses=objects(envelope.get("clauses"));validateClauseSet(source,clauses,explicit,true);
        R8RequestScope.checkEnvelopeProfiles(store,envelope,profiles,grant);
        String operation=string(envelope,"operation");
        if(operation.equals("EDIT")||operation.equals("REPAIR")){
            ContentRef base=present(valueRef(envelope.get("base_symbol")),"Actual original edit base required"),
                    edit=present(valueRef(envelope.get("edit_contract")),"Actual original edit contract required");
            store.verifyPresent(base);Map<String,Object> contract=readBoundedJson(edit);
            R8Schema.ofAsset("DP17_FinalEditContract.schema.json").validate("EditContract",contract);
            require(base.equals(ref(contract,"base_symbol"))&&envelope.get("semantic_profile").equals(contract.get("target_semantics"))
                    &&ref(envelope,"authorization").equals(ref(contract,"authorization_ref")),"E_REQUEST_CONFLICT","Original edit contract base, semantics or authority differs");
            Map<String,Object> format=object(contract.get("base_format"));R8Product.Format.from(string(format,"id"));
        }
        Set<String> clauseIds=new HashSet<>(),claims=new HashSet<>();for(Map<String,Object> c:clauses)clauseIds.add(string(c,"clause_id"));
        for(Map<String,Object> claim:objects(envelope.get("capability_claims"))){
            require(claims.add(string(claim,"claim_id"))&&clauseIds.contains(string(claim,"clause_id")),"E_SCHEMA","Duplicate capability claim or foreign clause");
            ContentRef basis=ref(claim,"source_ref"),catalog=ref(claim,"catalog_ref");
            require(basis.equals(source.rawRef())||basis.equals(source.sourceRef())||explicit.contains(basis),"E_INPUT","Capability claim lacks admitted actual source");
            store.verifyPresent(basis);store.verifyPresent(catalog);
            try{R8IntentPlanner.checkDeclaredCapability(store,catalog,string(claim,"catalog_kind"),string(claim,"catalog_id"),grant.target());}
            catch(AicException unsupported){
                if(!"E_CAPABILITY_UNSUPPORTED".equals(unsupported.code()))throw unsupported;
            }
        }
        store.verifyPresent(ref(envelope,"authorization"));
        Map<String,Object> verification=object(envelope.get("verification"));validate("Verification",verification);
        // Independent D02 oracle/source admission resolves execution,
        // expectation and effect references. Preserve missing material and the
        // declared mode for its exact downstream disposition.
    }

    private void validateClauseSet(Acquired source,List<Map<String,Object>> clauses,Set<ContentRef> explicit,boolean authoritative){
        Map<String,Map<String,Object>> table=new LinkedHashMap<>();
        for(Map<String,Object> clause:clauses){
            validate("Clause",clause);String id=string(clause,"clause_id");
            require(table.putIfAbsent(id,clause)==null,"E_SCHEMA","Duplicate clause identity");
            validateMeaning(source,object(clause.get("meaning")),explicit,authoritative);
        }
        Map<String,Set<String>> dependencies=new LinkedHashMap<>();Map<String,Set<String>> conflicts=new HashMap<>();
        table.keySet().forEach(id->{dependencies.put(id,new LinkedHashSet<>());conflicts.put(id,new HashSet<>());});
        for(Map.Entry<String,Map<String,Object>> row:table.entrySet()){
            String id=row.getKey();
            for(Map<String,Object> relation:objects(row.getValue().get("relations"))){
                String target=string(relation,"related_clause_id"),kind=string(relation,"relation_kind");
                require(table.containsKey(target),"E_SCHEMA","Dangling actual clause relation");
                if(Set.of("REQUIRES","DERIVES_FROM").contains(kind)){
                    require(!id.equals(target),"E_SCHEMA","Self-dependent clause");dependencies.get(id).add(target);
                }else if("CONFLICTS_WITH".equals(kind)){require(!id.equals(target),"E_SCHEMA","Self-conflicting clause");conflicts.get(id).add(target);}
            }
        }
        for(Map.Entry<String,Set<String>> item:conflicts.entrySet())
            for(String other:item.getValue())require(conflicts.get(other).contains(item.getKey()),"E_SCHEMA","Asymmetric clause conflict");
        topological(dependencies);
    }

    private void validateMeaning(Acquired source,Map<String,Object> meaning,Set<ContentRef> explicit,boolean authoritative){
        validate("Meaning",meaning);String kind=string(meaning,"source_kind");Map<String,Object> span=object(meaning.get("span"));
        if("KNOWN".equals(span.get("state"))){
            Map<String,Object> s=object(span.get("value"));ContentRef basis=ref(s,"source_ref");
            if("RAW_ORIGINAL".equals(kind))require(basis.equals(source.rawRef()),"E_INPUT","Original textual span is not anchored in retained original bytes");
            else if("EXPLICIT_CONTEXT".equals(kind))require(!basis.equals(source.rawRef())&&explicit.contains(basis),"E_INPUT","Explicit context span is not from actual admitted context");
            else require(basis.equals(source.rawRef())||explicit.contains(basis),"E_INPUT","Derived span lacks actual source");
            checkSpan(spanBytes(source,basis),s);
        }
        ContentRef evidence=valueRef(meaning.get("evidence"));
        if(evidence.present()){
            require(evidence.equals(source.rawRef())||evidence.equals(source.sourceRef())||evidence.equals(source.acquisitionRef())||explicit.contains(evidence),
                    "E_INPUT","Meaning evidence is not from actual admitted original/context/confirmation source");
            store.verifyPresent(evidence);
        }
        if(authoritative&&resolved(meaning)&&"INFERRED".equals(meaning.get("provenance")))
            require(evidence.present(),"E_REQUIRED_UNRESOLVED","Confirmed inferred meaning lacks actual independent source evidence");
    }


    private void checkCandidateProposals(Acquired source,Map<String,Object> candidate,List<Map<String,Object>> clauses){
        Set<String> ids=new HashSet<>(),needs=new HashSet<>();for(Map<String,Object> c:clauses)ids.add(string(c,"clause_id"));
        for(Map<String,Object> q:objects(candidate.get("unresolved_questions")))
            require(ids.containsAll(Json.array(q.get("clause_ids"))),"E_SCHEMA","Candidate material question refers to absent clause");
        for(Map<String,Object> need:objects(candidate.get("semantic_needs"))){
            require(needs.add(string(need,"need_id"))&&("PRIMARY_GOAL".equals(need.get("obligation_kind"))
                    ?"PRIMARY_GOAL".equals(need.get("obligation_id")):ids.contains(string(need,"obligation_id"))),
                    "E_SCHEMA","Candidate semantic need obligation identity differs");
            ContentRef basis=ref(need,"source_ref");
            require(basis.equals(source.rawRef())||source.authorizedContextSources().contains(basis),"E_INPUT","Candidate semantic need source not admitted");
            Map<String,Object> span=object(need.get("source_span"));
            if("KNOWN".equals(span.get("state"))){
                Map<String,Object> s=object(span.get("value"));require(basis.equals(ref(s,"source_ref")),"E_INPUT","Candidate semantic need span source differs");
                checkSpan(spanBytes(source,basis),s);
            }
        }
    }

    private List<Map<String,Object>> materialQuestions(Acquired source,ContentRef candidate,Map<String,Object> subject,Map<String,Object> goal,
                                                       List<Map<String,Object>> clauses,List<Map<String,Object>> actual,List<String> operations,Set<ContentRef> admittedSources){
        List<Map<String,Object>> result=new ArrayList<>();Set<String> questionIds=new HashSet<>(),clauseIds=new HashSet<>();
        for(Map<String,Object> c:clauses)clauseIds.add(string(c,"clause_id"));
        for(Map<String,Object> q:actual){
            validate("MaterialQuestion",q);require(questionIds.add(string(q,"question_id"))
                    &&clauseIds.containsAll(Json.array(q.get("clause_ids")))&&operations.containsAll(Json.array(q.get("blocked_operation_ids"))),
                    "E_SCHEMA","Actual material question references absent operation or clause");
            store.verifyPresent(ref(q,"basis_ref"));
            Map<String,Object> span=object(q.get("span"));
            if("KNOWN".equals(span.get("state"))){Map<String,Object> s=object(span.get("value"));ContentRef basis=ref(s,"source_ref");
                require(basis.equals(source.rawRef())||admittedSources.contains(basis),"E_INPUT","Material question source span lacks admitted original evidence");checkSpan(spanBytes(source,basis),s);}
            result.add(q);
        }
        if(!resolved(subject)||!resolved(goal)){
            if(actual.stream().noneMatch(q->"SUBJECT_OR_GOAL".equals(q.get("reason_kind"))))
                result.add(question("primary-goal","SUBJECT_OR_GOAL","Confirm the requested subject and primary goal.",List.of(),operations,candidate,
                        !resolved(subject)?object(subject.get("span")):object(goal.get("span")),"Actual explicit subject and goal meaning","MEANING"));
        }
        for(Map<String,Object> clause:clauses){
            if(!Boolean.TRUE.equals(clause.get("required"))||clauseReady(clause))continue;
            String clauseId=string(clause,"clause_id");
            if(actual.stream().anyMatch(q->Json.array(q.get("clause_ids")).contains(clauseId)))continue;
            Map<String,Object> meaning=object(clause.get("meaning"));
            result.add(question("clause-condition-"+clauseId,"CONFLICTING".equals(meaning.get("resolution"))?"CONFLICT":"REQUIRED_CONDITION",
                    "Confirm the required source condition for clause "+clauseId+".",List.of(clauseId),operations,candidate,object(meaning.get("span")),
                    "Actual explicit condition, scope and expected meaning for this original clause","MEANING"));
        }
        Set<String> unique=new HashSet<>();for(Map<String,Object> q:result)require(unique.add(string(q,"question_id")),"E_SCHEMA","Duplicate material question identity");
        return List.copyOf(result);
    }
    static Map<String,Object> question(String id,String reason,String question,List<String> clauses,List<String> operations,ContentRef basis,
                                       Map<String,Object> span,String answer,String impact){
        Map<String,Object> value=Json.obj("question_id",id,"reason_kind",reason,"question",question,"clause_ids",List.copyOf(new LinkedHashSet<>(clauses)),
                "blocked_operation_ids",List.copyOf(new LinkedHashSet<>(operations)),"basis_ref",present(basis,"Actual material question basis").wire(),
                "span",span,"answer_contract",answer,"impact",impact);
        validate("MaterialQuestion",value);return value;
    }

    ContentRef persistDecision(Operation op,Acquired acquired,ContentRef candidate,ContentRef confirmation,ContentRef clauseMap,ContentRef envelope,
                               ContentRef graph,ContentRef plan,String state,List<Map<String,Object>> questions,List<Diagnostic> diagnostics,List<ContentRef> profiles){
        ContentRef diagnostic=none("No diagnostic");
        if(!diagnostics.isEmpty()){
            Diagnostic primary=diagnostics.get(0);
            diagnostic=store.putJson(id(op,"decision-diagnostic"),R8EvidenceStore.EVIDENCE_SCHEMA,"Diagnostic",primary.wire());
            journal.bind(op,Role.DIAGNOSTIC,R8Product.Stage.REQUEST_CHECK.name(),diagnostic,parents(primary.cause()),profiles);
        }
        Map<String,Object> data=Json.obj("schema","AIC.IntakeDecisionRecord/1","task_id",identity.taskId(),"request_revision",revision(),
                "raw_ref",present(acquired.rawRef(),"Actual original input").wire(),"context_ref",valueRefWire(acquired.contextRef()),
                "candidate_ref",valueRefWire(candidate),"confirmation_ref",valueRefWire(confirmation),"clause_map_ref",valueRefWire(clauseMap),
                "request_envelope_ref",valueRefWire(envelope),"operation_graph_ref",valueRefWire(graph),"intent_plan_ref",valueRefWire(plan),
                "diagnostics_ref",diagnostics.isEmpty()?na("No diagnostic"):knownRef(diagnostic),"state",state,"questions",questions,
                "acquisition_ref",present(acquired.acquisitionRef(),"Actual source acquisition").wire());
        ContentRef decision=store.putJson(id(op,"intake-decision"),SCHEMA,"IntakeDecisionRecord",data);
        journal.bind(op,Role.CLAUSES,"INTAKE_DECISION",decision,parents(acquired.rawRef(),acquired.contextRef(),acquired.acquisitionRef(),candidate,confirmation,clauseMap,envelope,graph,plan,diagnostic),profiles);
        return decision;
    }

    void finish(Operation op,Status terminal,List<Diagnostic> diagnostics,ContentRef resource){journal.finishWithBindings(op,terminal,List.of(),diagnostics,resource);}
    private void start(Operation op,List<ContentRef> inputs,List<ContentRef> profiles,ContentRef resource){
        grant.require(R8Policy.Action.READ_INPUT);store.requireGuardedAdmission(guard,authorization,resources);
        List<ContentRef> admitted=parents(inputs,profiles);journal.ready(op,admitted,resource);journal.startLocal(op,resource);
    }
    private void requireCheck(Operation op){require(op!=null&&op.stage()==R8Product.Stage.REQUEST_CHECK,"E_SCHEMA","Actual REQUEST_CHECK occurrence required");}
    private ContentRef lastEvent(Operation op){
        List<ContentRef> events=journal.snapshot().eventRefs();require(!events.isEmpty(),"E_ARTIFACT_CONFLICT","Actual acquisition event unavailable");
        ContentRef ref=events.get(events.size()-1);Map<String,Object> event=store.readJson(ref);
        require(op.id().equals(event.get("operation_id"))&&"ARTIFACT_OBSERVED".equals(event.get("event_kind")),
                "E_ARTIFACT_CONFLICT","Actual acquired source event differs");return ref;
    }
    private String eventSeq(ContentRef event){return string(store.readJson(event),"event_seq");}
    private void sameIdentity(Map<String,Object> body){
        require(identity.taskId().equals(body.get("task_id"))&&revision().equals(body.get("request_revision")),"E_SCHEMA","Task or request revision differs");
    }
    String revision(){return Long.toString(identity.revision());}


    private static void compareKnown(Object raw,Object actual,String field){
        Map<String,Object> value=object(raw);
        if("KNOWN".equals(value.get("state")))require(Objects.equals(value.get("value"),actual),"E_REQUEST_CONFLICT","Actual confirmed "+field+" differs from explicit source");
    }
    static List<String> topological(Map<String,Set<String>> dependencies){
        Map<String,Integer> indegree=new LinkedHashMap<>();Map<String,List<String>> reverse=new HashMap<>();
        dependencies.forEach((id,deps)->{indegree.put(id,deps.size());for(String dep:deps){
            require(dependencies.containsKey(dep),"E_SCHEMA","Unknown operation or clause dependency");reverse.computeIfAbsent(dep,k->new ArrayList<>()).add(id);}});
        ArrayDeque<String> ready=new ArrayDeque<>();indegree.forEach((id,n)->{if(n==0)ready.add(id);});
        List<String> order=new ArrayList<>();
        while(!ready.isEmpty()){String id=ready.remove();order.add(id);for(String child:reverse.getOrDefault(id,List.of()))
            if(indegree.merge(child,-1,Math::addExact)==0)ready.add(child);}
        require(order.size()==dependencies.size(),"E_SCHEMA","Cyclic actual dependency graph");return List.copyOf(order);
    }
    private static boolean requiredConflict(List<Map<String,Object>> clauses){
        Map<String,Map<String,Object>> table=new HashMap<>();clauses.forEach(c->table.put(string(c,"clause_id"),c));
        for(Map<String,Object> c:clauses)if(Boolean.TRUE.equals(c.get("required"))){
            if("CONFLICTING".equals(object(c.get("meaning")).get("resolution")))return true;
            for(Map<String,Object> r:objects(c.get("relations")))
                if("CONFLICTS_WITH".equals(r.get("relation_kind"))&&Boolean.TRUE.equals(table.get(string(r,"related_clause_id")).get("required")))return true;
        }return false;
    }
    private static List<String> orderedIds(List<Map<String,Object>> clauses,Set<String> selection){
        return clauses.stream().map(c->string(c,"clause_id")).filter(selection::contains).toList();
    }
    static boolean resolved(Map<String,Object> meaning){return "RESOLVED".equals(meaning.get("resolution"));}
    private static Map<String,Object> unresolvedMeaning(Map<String,Object> meaning){Map<String,Object> copy=new LinkedHashMap<>(meaning);copy.put("resolution","UNRESOLVED");return fixed(copy);}
    /** The actual trusted confirmation resolves material conditions; other
     * explicitly retained UNKNOWN fields never become invented values. */
    static boolean clauseReady(Map<String,Object> clause){return resolved(object(clause.get("meaning")));}
    private byte[] spanBytes(Acquired source,ContentRef basis){
        if(basis.equals(source.rawRef()))return source.rawBytes;
        return observedSpanSources.computeIfAbsent(basis,r->{byte[] bytes=store.readVerified(r);strictUtf8(bytes);return bytes;});
    }
    private static void checkSpan(byte[] source,Map<String,Object> span){
        long begin=R8Budget.unsigned(span.get("start_byte")),end=R8Budget.unsigned(span.get("end_byte"));
        require(begin<end&&end<=source.length&&boundary(source,(int)begin)&&boundary(source,(int)end),"E_INPUT","Source span outside exact UTF8 character boundaries");
    }
    private static boolean boundary(byte[] bytes,int index){return index>=0&&index<=bytes.length&&(index==bytes.length||(bytes[index]&0xc0)!=0x80);}
    private static void strictUtf8(byte[] bytes){
        try{StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes));}
        catch(CharacterCodingException e){throw failure("E_INPUT","Original source is not strict UTF8");}
    }
    private Map<String,Object> readBoundedJson(ContentRef ref){
        byte[] bytes=store.readVerified(ref);long depth=0,records=0;boolean quoted=false,escaped=false;
        long maxDepth=grant.profile().cap("parse_depth"),maxRecords=grant.profile().cap("record_count");
        // Check actual object records and structural nesting before object allocation.
        for(byte b:bytes){
            if(quoted){if(escaped)escaped=false;else if(b=='\\')escaped=true;else if(b=='"')quoted=false;continue;}
            if(b=='"'){quoted=true;continue;}
            if(b=='{'||b=='['){require(++depth<=maxDepth,"E_LIMIT","Request JSON nesting exceeds admitted depth");
                if(b=='{')require(++records<=maxRecords,"E_LIMIT","Request JSON record count exceeds admitted ceiling");}
            else if(b=='}'||b==']'){depth--;if(depth<0)throw failure("E_SCHEMA","Malformed JSON structure");}
        }
        try{return fixed(object(Json.parse(bytes)));}
        catch(AicException invalid){if("E_LIMIT".equals(invalid.code()))throw invalid;throw failure("E_SCHEMA","Strict /2 JSON decoding failed: "+invalid.getMessage());}
    }
    static void validate(String def,Object body){R8Schema.ofAsset(SCHEMA).validate(def,body);}
    static Status status(AicException e){
        return switch(e.code()){
            case "E_CAPABILITY_UNSUPPORTED"->Status.UNSUPPORTED;
            case "E_REQUIRED_UNRESOLVED","E_ARTIFACT_MISSING","E_ENFORCEMENT_UNAVAILABLE"->Status.BLOCKED;
            case "E_DEADLINE"->Status.TIMEOUT;
            case "E_EXTERNAL_OUTCOME_UNKNOWN"->Status.UNKNOWN;
            default->Status.REJECTED;
        };
    }
    private static Status status(AicException e,R8RequestScope.Profiles profiles){
        if("E_PROFILE_UNKNOWN".equals(e.code())&&(profiles==null||java.util.Arrays.stream(R8RequestScope.ProfileKind.values()).anyMatch(k->profiles.forKind(k)==null||!profiles.forKind(k).present())))return Status.BLOCKED;
        return status(e);
    }
    static Diagnostic diagnostic(AicException e,ContentRef cause,String condition){
        return Diagnostic.simple(R8Product.Stage.REQUEST_CHECK,e.code(),condition,R8StageJournal.Severity.ERROR,e.getMessage(),cause,R8StageJournal.Effects.NO_EFFECT);
    }
    static String id(Operation op,String suffix){return "request-"+op.id()+"-"+suffix;}
    static ContentRef none(String reason){return ContentRef.notCreated(reason);}
    static ContentRef ref(Map<String,Object> value,String key){return ContentRef.read(value.get(key));}
    static ContentRef valueRef(Object value){Map<String,Object> state=object(value);return "KNOWN".equals(state.get("state"))?ContentRef.read(state.get("value")):none(string(state,"reason"));}
    static Map<String,Object> knownRef(ContentRef ref){return R8EvidenceStore.known(present(ref,"Actual content reference").wire());}
    static Map<String,Object> valueRefWire(ContentRef ref){return ref.present()?knownRef(ref):R8EvidenceStore.unknown(ref.reason()==null?"Actual reference unavailable":ref.reason());}
    static Map<String,Object> na(String reason){return R8EvidenceStore.na(reason);}
    static ContentRef present(ContentRef ref,String reason){require(ref!=null&&ref.present(),"E_ARTIFACT_MISSING",reason);return ref;}
    static List<ContentRef> refs(Map<String,Object> data,String key){return Json.array(data.get(key)).stream().map(ContentRef::read).toList();}
    static List<Map<String,Object>> wires(List<ContentRef> refs){return refs.stream().map(ContentRef::wire).toList();}
    static List<ContentRef> parents(Object... values){
        Set<ContentRef> refs=new LinkedHashSet<>();
        for(Object value:values){if(value instanceof ContentRef r){if(r.present())refs.add(r);}else if(value instanceof Iterable<?> list)
            for(Object item:list)if(item instanceof ContentRef r&&r.present())refs.add(r);}
        return List.copyOf(refs);
    }
    static List<Map<String,Object>> objects(Object value){return Json.array(value).stream().map(R8RequestIntake::object).toList();}
    static Map<String,Object> object(Object value){return Json.object(value);}
    static String string(Map<String,Object> value,String key){return Json.text(value.get(key));}
    static void text(String value){require(value!=null&&!value.isBlank(),"E_SCHEMA","Actual textual identity missing");}
    static void require(boolean allow,String code,String message){if(!allow)throw failure(code,message);}
    static AicException failure(String code,String message){return new AicException(code,message);}
    static Map<String,Object> fixed(Map<String,Object> value){return object(freeze(value));}
    private static Object freeze(Object value){
        if(value instanceof Map<?,?> map){Map<String,Object> copy=new LinkedHashMap<>();map.forEach((k,v)->copy.put((String)k,freeze(v)));return Collections.unmodifiableMap(copy);}
        if(value instanceof List<?> list)return list.stream().map(R8RequestIntake::freeze).toList();return value;
    }
}
