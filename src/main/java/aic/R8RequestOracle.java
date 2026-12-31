package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8EvidenceStore.RunIdentity;
import java.time.Instant;
import java.util.*;

/** Immutable D02 input and independent expectation admission. Evaluation is D16's responsibility. */
final class R8RequestOracle {
    private static final String D02="DP02_FinalRequestEnvelope.schema.json";
    private static final String D19="DP19_Evidence.draft.schema.json";
    private static final String D04="AIC_1_0.strict.candidate.schema.json";
    private static final String D16="DP16_FinalVerdictArtifacts.schema.json";
    private static final String POLICY="DP16_VerdictContract.candidate.schema.json";
    private R8RequestOracle(){}

    enum Mode { COMPILE_ONLY,EXECUTE_UNVERIFIED,VERIFY_WITHIN_SCOPE }
    enum Readiness { READY,MISSING,UNKNOWN,NOT_APPLICABLE }
    enum Independence { SUPPORTED,UNKNOWN,UNSUITABLE }
    enum Method { EXACT_VALUE,EXACT_BYTES,EXACT_STATE,PROPERTY,REFERENCE_EXECUTION,EXPECTED_FAILURE }
    enum ProfileUse { SEMANTIC,COMPARISON,INDEPENDENT_EVALUATOR,PROPERTY_REGISTRY,RESOURCE }
    enum ValueUse { INPUT,INDEPENDENT_EXPECTED }
    enum ObligationKind { PRIMARY_GOAL,CLAUSE }

    record Context(ContentRef rawRequest,Set<String> requiredClauses,Set<String> optionalClauses,
                   Set<String> relevantAttemptIds,Map<String,Object> semanticProfile,boolean ordinaryRaw){
        Context {
            present(rawRequest);requiredClauses=Set.copyOf(requiredClauses);optionalClauses=Set.copyOf(optionalClauses);
            relevantAttemptIds=Set.copyOf(relevantAttemptIds);semanticProfile=immutable(semanticProfile);
            schema(D02,"ProfileRef",semanticProfile);require(Collections.disjoint(requiredClauses,optionalClauses),"Required and optional clauses overlap");
        }
        Set<String> allClauses(){Set<String> ids=new LinkedHashSet<>(requiredClauses);ids.addAll(optionalClauses);return Set.copyOf(ids);}
    }
    /** The real typed/profile/host producer returns retained evidence, never an untrusted boolean. */
    record Check(Readiness state,List<ContentRef> evidence,String reason){
        Check { Objects.requireNonNull(state);evidence=List.copyOf(evidence);nonempty(reason);
            if(state==Readiness.READY)require(!evidence.isEmpty(),"Actual ready check requires retained proof"); }
    }
    record Parameter(String id,String typeId){Parameter{nonempty(id);nonempty(typeId);}}
    record SignatureProof(ContentRef signatureRef,ContentRef canonicalRef,String entryId,Map<String,Object> canonicalSignature,
                          List<Parameter> actualArguments,Check check,Map<String,Map<String,Object>> typeDeclarations,
                          Map<String,Map<String,Object>> nestedSignatures){
        SignatureProof{present(signatureRef);present(canonicalRef);nonempty(entryId);canonicalSignature=immutable(canonicalSignature);
            actualArguments=List.copyOf(actualArguments);Objects.requireNonNull(check);typeDeclarations=immutableDeclarations(typeDeclarations);nestedSignatures=immutableDeclarations(nestedSignatures);}
        SignatureProof(ContentRef signatureRef,ContentRef canonicalRef,String entryId,Map<String,Object> canonicalSignature,List<Parameter> actualArguments,Check check){
            this(signatureRef,canonicalRef,entryId,canonicalSignature,actualArguments,check,Map.of(),Map.of());}
        private static Map<String,Map<String,Object>> immutableDeclarations(Map<String,Map<String,Object>> declarations){
            Map<String,Map<String,Object>> result=new LinkedHashMap<>();declarations.forEach((id,body)->result.put(id,immutable(body)));return Map.copyOf(result);}
    }
    record ProfileProof(Map<String,Object> profile,ContentRef actualProfile,Check check){
        ProfileProof{profile=immutable(profile);Objects.requireNonNull(actualProfile);Objects.requireNonNull(check);}
    }
    /** Known incompatible typed/profile/source facts must be rejected by the trusted resolver. */
    interface TypedInputResolver {
        Check inputDomain(ContentRef domain,Context context);
        SignatureProof signature(ContentRef signature,String entryId,ContentRef domain,Map<String,Object> semanticProfile);
        default SignatureProof signature(ContentRef signature,String entryId,ContentRef domain,Map<String,Object> semanticProfile,List<Map<String,Object>> arguments){
            return signature(signature,entryId,domain,semanticProfile);
        }
        Check typedValue(ContentRef actualValue,String typeId,ValueUse use,SignatureProof signature,ContentRef domain);
        Check initialState(Map<String,Object> declaredState,SignatureProof signature,ContentRef domain);
        default Check initialState(Map<String,Object> declaredState,SignatureProof signature,ContentRef domain,List<Map<String,Object>> arguments){
            return initialState(declaredState,signature,domain);
        }
        Check inputOrigin(String originKind,ContentRef origin,ContentRef rawRequest,String inputId,boolean ordinaryRaw);
        ProfileProof profile(Map<String,Object> exactProfile,ProfileUse use);
        Check referenceContract(ContentRef interpreter,Map<String,Object> semanticProfile,Map<String,Object> effectModel);
        Check stateProjection(ContentRef stateSchema,ContentRef expectedState,SignatureProof signature,ContentRef domain);
        Check oracleScope(ContentRef validityScope,Partition partition,List<String> validityConditions,String precisionScope,Map<String,Object> comparisonPolicy);
        Check property(ContentRef contract,ContentRef registry,ContentRef domain,Map<String,Object> comparisonPolicy);
        Check independentAlgorithm(ContentRef algorithm,Map<String,Object> executionProfile,Map<String,Object> priorObservation);
        Check failureContract(R8Product.Stage stage,Set<String> diagnosticIds,ContentRef effectContract);
        /** Keep the exact approved policy bytes/hash, while using the actual
         * guarded occurrences of its embedded external content declarations. */
        default Map<String,Object> actualComparison(Map<String,Object> original){return original;}
    }
    record OriginClaim(String oracleId,String originKind,Map<String,Object> claimedAuthor,ContentRef rawRequest,
                       List<ContentRef> sourceRefs,List<ContentRef> independenceRefs,List<String> independentOf,
                       ContentRef expectation,ContentRef partition,ContentRef validityScope,ContentRef fixedReceipt){
        OriginClaim{nonempty(oracleId);nonempty(originKind);claimedAuthor=immutable(claimedAuthor);present(rawRequest);
            sourceRefs=List.copyOf(sourceRefs);independenceRefs=List.copyOf(independenceRefs);independentOf=List.copyOf(independentOf);
            present(expectation);present(partition);present(validityScope);present(fixedReceipt);}
    }
    /** Supplied by the actual independently authenticated owner/source registry. */
    record OriginProof(String originKind,String actualActorId,Map<String,Object> actualSourceAuthor,List<ContentRef> sourceRefs,List<ContentRef> evidenceRefs,
                       Set<String> excludedProducerIds,Independence state,String reason){
        OriginProof{nonempty(originKind);actualSourceAuthor=immutable(actualSourceAuthor);sourceRefs=List.copyOf(sourceRefs);evidenceRefs=List.copyOf(evidenceRefs);
            excludedProducerIds=Set.copyOf(excludedProducerIds);Objects.requireNonNull(state);nonempty(reason);
            if(state==Independence.SUPPORTED){nonempty(actualActorId);require(!sourceRefs.isEmpty()&&!evidenceRefs.isEmpty(),"Independent source proof absent");}}
    }
    interface IndependentSourceResolver { OriginProof resolve(OriginClaim claim); }

    record Input(String inputId,String entryId,ContentRef signature,List<Map<String,Object>> arguments,
                 Map<String,Object> initialState,ContentRef origin,SignatureProof signatureProof,Readiness readiness){
        Input{arguments=arguments.stream().map(R8RequestOracle::immutable).toList();initialState=immutable(initialState);}
    }
    record Bank(ContentRef ref,ContentRef domain,List<Input> entries,Readiness readiness){
        Bank{entries=List.copyOf(entries);}
        Input input(String id){return entries.stream().filter(x->x.inputId().equals(id)).findFirst().orElseThrow(()->invalid("Input outside fixed bank: "+id));}
    }
    record Partition(ContentRef ref,String id,String domainKind,ContentRef domain,List<String> members,List<String> boundaries,
                     List<String> validity,String coverage){
        Partition{members=List.copyOf(members);boundaries=List.copyOf(boundaries);validity=List.copyOf(validity);}
        Set<String> inputIds(){Set<String> ids=new LinkedHashSet<>(members);ids.addAll(boundaries);return Set.copyOf(ids);}
    }
    record OracleFact(String id,Method method,ContentRef expectation,ContentRef origin,Partition partition,
                      boolean primary,Set<String> clauses,Map<String,Object> policy,String precision,List<String> validity,
                      Independence independence,Readiness readiness,Set<String> uncoveredInputs){
        OracleFact{clauses=Set.copyOf(clauses);policy=immutable(policy);validity=List.copyOf(validity);uncoveredInputs=Set.copyOf(uncoveredInputs);}
        /** No expected payload, property contract, evaluator, private input, or origin evidence is disclosed. */
        Map<String,Object> methodScope(){return Json.obj("oracle_id",id,"oracle_kind",method.name(),"applies_to_primary_goal",primary,
                "applies_to_clauses",clauses.stream().sorted().toList(),"partition_id",partition==null?null:partition.id(),"domain_kind",partition==null?null:partition.domainKind());}
    }
    record Obligation(ObligationKind kind,String id,boolean required,String partitionId,Readiness readiness,List<String> oracleIds){
        Obligation{oracleIds=List.copyOf(oracleIds);}
    }
    static final class Report {
        private final RunIdentity identity;private final Context context;private final Map<String,Object> verification;
        private final Mode mode;private final Bank bank;private final Readiness inputReadiness,referenceReadiness,effectReadiness;
        private final List<OracleFact> oracles;private final List<Obligation> obligations;private final List<R8StageJournal.Diagnostic> diagnostics;
        private Report(RunIdentity identity,Context context,Map<String,Object> verification,Mode mode,Bank bank,
                       Readiness inputReadiness,Readiness referenceReadiness,Readiness effectReadiness,List<OracleFact> oracles,List<Obligation> obligations,List<R8StageJournal.Diagnostic> diagnostics){
            this.identity=identity;this.context=context;this.verification=immutable(verification);this.mode=mode;this.bank=bank;
            this.inputReadiness=inputReadiness;this.referenceReadiness=referenceReadiness;this.effectReadiness=effectReadiness;this.oracles=List.copyOf(oracles);this.obligations=List.copyOf(obligations);this.diagnostics=List.copyOf(diagnostics);
        }
        RunIdentity identity(){return identity;} Context context(){return context;} Map<String,Object> verification(){return immutable(verification);}
        Mode mode(){return mode;} Bank bank(){return bank;} Readiness inputReadiness(){return inputReadiness;} Readiness referenceReadiness(){return referenceReadiness;}
        Readiness effectReadiness(){return effectReadiness;}
        List<OracleFact> oracles(){return oracles;} List<Obligation> obligations(){return obligations;} List<R8StageJournal.Diagnostic> diagnostics(){return diagnostics;}
        List<Map<String,Object>> methodScope(){return oracles.stream().map(OracleFact::methodScope).toList();}
    }

    private static AicException invalid(String message){return new AicException("E_INPUT",message);}
    private static void require(boolean condition,String message){if(!condition)throw invalid(message);}
    private static void equal(Object expected,Object actual,String message){require(Objects.equals(expected,actual),message);}
    private static void nonempty(String text){require(text!=null&&!text.isBlank(),"Exact identity absent");}
    private static void present(ContentRef ref){require(ref!=null&&ref.present(),"Actual PRESENT source occurrence required");}
    private static Map<String,Object> immutable(Map<String,Object> value){return Collections.unmodifiableMap(Json.object(Json.parse(Json.bytes(value))));}
    private static void schema(String asset,String def,Object value){R8Schema.ofAsset(asset).validate(def,value);}
    private static ContentRef reference(Object value){return ContentRef.read(value);}
    private static ContentRef ref(Map<String,Object> map,String field){return reference(map.get(field));}
    private static Map<String,Object> map(Map<String,Object> value,String field){return Json.object(value.get(field));}
    private static String text(Map<String,Object> value,String field){return Json.text(value.get(field));}
    private static List<Map<String,Object>> rows(Object value){return Json.array(value).stream().map(Json::object).toList();}
    private static List<String> ids(Object value){return Json.array(value).stream().map(Json::text).toList();}
    private static List<ContentRef> refs(Object value){return Json.array(value).stream().map(R8RequestOracle::reference).toList();}
    private static Set<String> uniqueIds(List<String> ids,String description){Set<String> set=new LinkedHashSet<>(ids);require(set.size()==ids.size(),description);return set;}
    private static void verify(R8EvidenceStore store,ContentRef ref){present(ref);store.verifyPresent(ref);}
    private static Map<String,Object> read(R8EvidenceStore store,ContentRef ref,String asset,String def){verify(store,ref);Map<String,Object> result=store.readJson(ref);schema(asset,def,result);return result;}
    private static void bindIdentity(R8EvidenceStore store,Context context,Map<String,Object> row){
        equal(store.identity().taskId(),text(row,"task_id"),"Input/oracle belongs to another task");
        equal(store.identity().revision(),R8Budget.unsigned(row.get("request_revision")),"Input/oracle belongs to another revision");
        equal(context.rawRequest(),ref(row,"source_request_ref"),"Input/oracle source request differs");
    }
    private static Readiness availability(ContentRef ref){return ref.present()?Readiness.READY:
            ref.availability()==R8EvidenceStore.Availability.NOT_CREATED||ref.availability()==R8EvidenceStore.Availability.MISSING?Readiness.MISSING:Readiness.UNKNOWN;}
    private static Readiness merge(Readiness left,Readiness right){
        if(left==Readiness.MISSING||right==Readiness.MISSING)return Readiness.MISSING;
        if(left==Readiness.UNKNOWN||right==Readiness.UNKNOWN)return Readiness.UNKNOWN;
        return left==Readiness.READY||right==Readiness.READY?Readiness.READY:Readiness.NOT_APPLICABLE;
    }
    private static Readiness check(R8EvidenceStore store,Check result){
        if(result==null)return Readiness.UNKNOWN;
        for(ContentRef evidence:result.evidence())try{verify(store,evidence);}catch(AicException unavailable){return Readiness.UNKNOWN;}
        return result.state();
    }
    private static Readiness requiredCheck(R8EvidenceStore store,Check result){Readiness r=check(store,result);return r==Readiness.NOT_APPLICABLE?Readiness.UNKNOWN:r;}
    private static Readiness occurrence(R8EvidenceStore store,ContentRef ref){
        Readiness state=availability(ref);if(state!=Readiness.READY)return state;
        if(!store.references().contains(ref))return Readiness.UNKNOWN;
        try{store.verifyPresent(ref);return Readiness.READY;}catch(AicException unavailable){return Readiness.UNKNOWN;}
    }
    private static Readiness profile(R8EvidenceStore store,Map<String,Object> requested,ProfileUse use,TypedInputResolver resolver){
        schema(D02,"ProfileRef",requested);if(resolver==null)return Readiness.UNKNOWN;
        ProfileProof actual=resolver.profile(requested,use);if(actual==null)return Readiness.UNKNOWN;
        equal(requested,actual.profile(),"Actual approved profile identity differs");
        if(actual.actualProfile().present()){
            equal(text(requested,"sha256"),actual.actualProfile().sha256(),"Actual approved profile bytes differ");verify(store,actual.actualProfile());
        }else return availability(actual.actualProfile());
        return requiredCheck(store,actual.check());
    }
    private static R8StageJournal.Diagnostic diagnostic(R8Product.Stage stage,String code,String category,String message,ContentRef cause){
        return R8StageJournal.Diagnostic.simple(stage,code,category,R8StageJournal.Severity.ERROR,message,cause,R8StageJournal.Effects.NO_EFFECT);
    }
    private static Readiness signature(R8EvidenceStore store,ContentRef ref,String entry,SignatureProof proof,List<Map<String,Object>> arguments){
        if(proof==null)return Readiness.UNKNOWN;
        equal(ref,proof.signatureRef(),"Signature proof refers to a different actual occurrence");equal(entry,proof.entryId(),"Input entry identity differs");
        Readiness readiness=requiredCheck(store,proof.check());if(readiness!=Readiness.READY)return readiness;
        Map<String,Object> canonical=read(store,proof.canonicalRef(),D04,"Signature");equal(canonical,proof.canonicalSignature(),"Canonical signature proof differs from actual bytes");
        List<Map<String,Object>> fixed=rows(canonical.get("params"));List<Parameter> plan=proof.actualArguments();
        require(plan.size()>=fixed.size(),"Actual signature argument plan omits fixed parameters");
        for(int i=0;i<fixed.size();i++){
            Map<String,Object> parameter=fixed.get(i);equal(new Parameter(text(parameter,"id"),text(parameter,"type")),plan.get(i),"Canonical fixed parameter plan differs");
        }
        Map<String,Object> variadic=map(canonical,"variadic_policy");String kind=text(variadic,"kind");
        if(kind.equals("FIXED"))require(plan.size()==fixed.size(),"Fixed signature argument count differs");
        else{
            Set<String> permitted=Set.copyOf(ids(variadic.get("extra_types")));Map<String,Object> maximum=map(variadic,"max_extra_args");
            if("SOME".equals(maximum.get("kind")))require(plan.size()-fixed.size()<=R8Budget.unsigned(maximum.get("value")),"Variadic argument count exceeds declared signature");
            for(int i=fixed.size();i<plan.size();i++)require(permitted.contains(plan.get(i).typeId()),"Variadic argument type outside declared signature");
        }
        require(plan.size()==arguments.size(),"Input argument count differs from exact entry signature");Set<String> actualIds=new HashSet<>();
        for(int i=0;i<arguments.size();i++){
            Map<String,Object> argument=arguments.get(i);Parameter expected=plan.get(i);
            require(actualIds.add(text(argument,"parameter_id")),"Duplicate input parameter ID");
            equal(expected.id(),text(argument,"parameter_id"),"Input argument order/parameter differs");
            equal(expected.typeId(),text(argument,"type_id"),"Input argument TypeId differs");
        }
        return Readiness.READY;
    }
    private static Bank bank(R8EvidenceStore store,Context context,ContentRef bankRef,TypedInputResolver resolver){
        Readiness current=occurrence(store,bankRef);
        if(current!=Readiness.READY)return new Bank(bankRef,ContentRef.notCreated("Actual input domain unavailable"),List.of(),current);
        Map<String,Object> wire=read(store,bankRef,D02,"InputBank");bindIdentity(store,context,wire);
        ContentRef domain=ref(wire,"domain_ref");Readiness readiness=occurrence(store,domain);
        readiness=merge(readiness,profile(store,context.semanticProfile(),ProfileUse.SEMANTIC,resolver));
        if(resolver==null)readiness=merge(readiness,Readiness.UNKNOWN);
        else if(readiness==Readiness.READY)readiness=requiredCheck(store,resolver.inputDomain(domain,context));
        Readiness domainReadiness=readiness;Set<String> seen=new HashSet<>();List<Input> entries=new ArrayList<>();
        for(Map<String,Object> row:rows(wire.get("entries"))){
            String id=text(row,"input_id"),entry=text(row,"entry_id"),originKind=text(row,"origin_kind");require(seen.add(id),"Duplicate input bank input ID");
            ContentRef sig=ref(row,"signature_ref"),origin=ref(row,"origin_ref");Map<String,Object> state=map(row,"initial_state_ref");
            List<Map<String,Object>> args=rows(row.get("arguments"));Set<String> argumentIds=new HashSet<>();
            for(Map<String,Object> arg:args)require(argumentIds.add(text(arg,"parameter_id")),"Duplicate input argument parameter ID");
            Readiness inputReady=merge(occurrence(store,sig),occurrence(store,origin));SignatureProof proof=null;
            if(resolver!=null&&inputReady==Readiness.READY&&domainReadiness==Readiness.READY){
                inputReady=merge(inputReady,requiredCheck(store,resolver.inputOrigin(originKind,origin,context.rawRequest(),id,context.ordinaryRaw())));
                proof=resolver.signature(sig,entry,domain,context.semanticProfile(),args);inputReady=merge(inputReady,signature(store,sig,entry,proof,args));
            }else inputReady=merge(inputReady,Readiness.UNKNOWN);
            for(Map<String,Object> arg:args){
                ContentRef value=ref(arg,"typed_value_ref");Readiness v=occurrence(store,value);
                if(v==Readiness.READY)v=resolver==null||proof==null?Readiness.UNKNOWN:requiredCheck(store,resolver.typedValue(value,text(arg,"type_id"),ValueUse.INPUT,proof,domain));
                inputReady=merge(inputReady,v);
            }
            String stateKind=text(state,"state");
            if("UNKNOWN".equals(stateKind))inputReady=merge(inputReady,Readiness.UNKNOWN);
            else{
                if("KNOWN".equals(stateKind))inputReady=merge(inputReady,occurrence(store,reference(state.get("value"))));
                inputReady=merge(inputReady,resolver==null||proof==null?Readiness.UNKNOWN:requiredCheck(store,resolver.initialState(state,proof,domain,args)));
            }
            entries.add(new Input(id,entry,sig,args,state,origin,proof,inputReady));readiness=merge(readiness,inputReady);
        }
        return new Bank(bankRef,domain,entries,readiness);
    }
    private static Partition partition(R8EvidenceStore store,Context context,Bank bank,ContentRef ref){
        Map<String,Object> row=read(store,ref,D02,"InputPartition");bindIdentity(store,context,row);
        equal(bank.ref(),reference(row.get("input_bank_ref")),"Partition changed the fixed input bank");equal(bank.domain(),reference(row.get("domain_ref")),"Partition changed the input domain");
        List<String> members=ids(row.get("input_ids")),boundaries=ids(row.get("boundary_input_ids"));
        uniqueIds(members,"Duplicate partition input ID");uniqueIds(boundaries,"Duplicate partition boundary ID");
        Set<String> bankIds=new HashSet<>();for(Input entry:bank.entries())bankIds.add(entry.inputId());
        require(bankIds.containsAll(members)&&bankIds.containsAll(boundaries),"Partition refers to an input outside the fixed bank");
        return new Partition(ref,text(row,"partition_id"),text(row,"domain_kind"),bank.domain(),members,boundaries,ids(row.get("validity_conditions")),text(row,"coverage_scope"));
    }

    record Fixation(ContentRef receipt,ContentRef event,long eventSequence,Instant observedAt,ContentRef bank){
        Fixation{present(receipt);present(event);present(bank);Objects.requireNonNull(observedAt);require(eventSequence>=0,"Invalid actual fixation event sequence");}
    }
    private record JournalEntry(ContentRef ref,Map<String,Object> wire){}
    /** The immutable producer history supplies actual event order and content lineage. */
    private static final class Timeline {
        private static final String D03="DP03_FinalModelContracts.schema.json";
        private final R8EvidenceStore store;
        private final Context context;
        private final Map<ContentRef,Map<String,Object>> bindings=new LinkedHashMap<>(),stages=new HashMap<>();
        private final Map<ContentRef,List<Map<String,Object>>> byContent=new HashMap<>();
        private final Map<Long,JournalEntry> events=new LinkedHashMap<>();
        private boolean complete=true;
        private long earliestObservation=Long.MAX_VALUE;
        Timeline(R8EvidenceStore store,R8StageJournal.JournalSnapshot journal,Context context){
            this.store=store;this.context=context;equal(store.identity(),journal.identity(),"Oracle event history belongs to another run");
            complete=!journal.poisoned();
            for(ContentRef stage:journal.stageRefs())try{
                Map<String,Object> s=read(store,stage,D19,"StageRecord");equal(store.identity().wire(),s.get("identity"),"Oracle stage history identity differs");
                require(stages.putIfAbsent(stage,s)==null,"Duplicate actual stage record");
            }catch(AicException unavailable){complete=false;}
            for(ContentRef ref:journal.bindingRefs())try{
                Map<String,Object> b=read(store,ref,D19,"ArtifactBinding");equal(store.identity().wire(),b.get("identity"),"Oracle binding history identity differs");
                Map<String,Object> stage=stages.get(reference(b.get("producer_stage_ref")));
                require(stage!=null&&Objects.equals(stage.get("operation_id"),b.get("operation_id")),"Oracle binding lacks its actual producer stage");
                require(bindings.putIfAbsent(ref,b)==null,"Duplicate actual binding record");
                byContent.computeIfAbsent(reference(b.get("content")),k->new ArrayList<>()).add(b);
            }catch(AicException unavailable){complete=false;}
            long previous=0;
            for(ContentRef ref:journal.eventRefs())try{
                Map<String,Object> e=read(store,ref,D19,"EventRecord");equal(store.identity().wire(),e.get("identity"),"Oracle event history identity differs");
                long seq=R8Budget.unsigned(e.get("event_seq"));if(seq!=previous+1)complete=false;previous=Math.max(previous,seq);
                Map<String,Object> stage=stages.get(reference(e.get("stage_ref")));
                require(stage!=null&&Objects.equals(stage.get("operation_id"),e.get("operation_id"))&&Objects.equals(stage.get("stage"),e.get("stage")),"Oracle event lacks its actual stage");
                require(events.putIfAbsent(seq,new JournalEntry(ref,e))==null,"Duplicate actual event sequence");
                if(observesResult(e))earliestObservation=Math.min(earliestObservation,seq);
            }catch(AicException unavailable){complete=false;}
        }
        private boolean isIntake(Map<String,Object> binding){
            Map<String,Object> stage=stages.get(reference(binding.get("producer_stage_ref")));if(stage==null)return false;
            Map<String,Object> attempt=map(stage,"attempt_id");
            if(!"KNOWN".equals(attempt.get("state")))return false;
            String id=Json.text(attempt.get("value"));if(context.relevantAttemptIds().contains(id))return false;
            List<ContentRef> candidates=new ArrayList<>(refs(binding.get("parent_refs")));candidates.addAll(refs(stage.get("input_refs")));
            for(ContentRef ref:candidates)try{
                if(!ref.present())continue;Map<String,Object> wire=store.readJson(ref);String schemaName=String.valueOf(wire.get("schema"));
                if(schemaName.equals("AIC.PreparedPrompt/3"))schema(D03,"PreparedPrompt",wire);
                else if(schemaName.equals("AIC.ModelRequest/2"))schema(D03,"ModelRequest",wire);
                else if(schemaName.equals("AIC.ModelInvocation/2"))schema(D03,"Invocation",wire);
                else if(schemaName.equals("AIC.RawModelResponse/2"))schema(D03,"RawResponse",wire);
                else continue;
                Map<String,Object> identity=map(wire,"identity");
                if(store.identity().wire().equals(identity.get("identity"))&&id.equals(identity.get("attempt_id"))&&"INTAKE".equals(identity.get("phase")))return true;
            }catch(AicException unavailable){/* no invented phase evidence */}
            return false;
        }
        private boolean observesResult(Map<String,Object> event){
            String stage=text(event,"stage"),kind=text(event,"event_kind");
            if(kind.equals("ARTIFACT_OBSERVED")){
                Map<String,Object> binding=bindings.get(reference(event.get("causal_ref")));if(binding==null){complete=false;return false;}
                String role=text(binding,"role");
                if(Set.of("RAW_RESPONSE","EXTRACTED").contains(role))return !isIntake(binding);
                return Set.of("LINK_OUTPUT","STDOUT","STDERR","EXIT","EFFECTS","VERDICT").contains(role);
            }
            return kind.equals("EFFECT_OBSERVED")&&Set.of("LINK","EXECUTE","VERIFY").contains(stage);
        }
        Fixation fixation(ContentRef evidence,ContentRef bank){
            Map<String,Object> binding=bindings.get(evidence);ContentRef receipt=evidence;JournalEntry actualEvent=null;
            if(binding==null){
                for(JournalEntry e:events.values())if(e.ref().equals(evidence)){
                    receipt=reference(e.wire().get("causal_ref"));binding=bindings.get(receipt);actualEvent=e;break;
                }
            }
            if(binding==null)return null;
            require("ORACLE".equals(binding.get("role"))&&"FIXED_INPUT_BANK".equals(binding.get("slot_id")),"Oracle fixation receipt has another producing role");
            equal(bank,reference(binding.get("content")),"Oracle fixation belongs to another input bank");
            for(JournalEntry event:events.values())if("ARTIFACT_OBSERVED".equals(event.wire().get("event_kind"))&&receipt.equals(reference(event.wire().get("causal_ref")))){
                if(actualEvent!=null)equal(actualEvent.ref(),event.ref(),"Conflicting actual fixation events");actualEvent=event;
            }
            if(actualEvent==null)return null;
            long sequence=R8Budget.unsigned(actualEvent.wire().get("event_seq"));require(sequence<earliestObservation,"Independent expectation was fixed after a relevant observation");
            if(!complete)return null;
            Map<String,Object> time=map(actualEvent.wire(),"observed_at");if(!"KNOWN".equals(time.get("state")))return null;
            return new Fixation(receipt,actualEvent.ref(),sequence,Instant.parse(Json.text(time.get("value"))),bank);
        }
        boolean covers(Fixation fixation,Collection<ContentRef> required,ContentRef policy){
            if(fixation==null)return false;Map<String,Object> b=bindings.get(fixation.receipt());if(b==null)return false;
            return new HashSet<>(refs(b.get("parent_refs"))).containsAll(required)&&refs(b.get("profile_refs")).contains(policy);
        }
        Fixation referenceFixation(ContentRef bank,ContentRef plan,ContentRef policy){
            Fixation selected=null;
            for(var entry:bindings.entrySet()){
                Map<String,Object> b=entry.getValue();
                if(!"ORACLE".equals(b.get("role"))||!"FIXED_INPUT_BANK".equals(b.get("slot_id"))||!bank.equals(reference(b.get("content")))
                        ||!refs(b.get("parent_refs")).contains(plan)||!refs(b.get("profile_refs")).contains(policy))continue;
                Fixation actual=fixation(entry.getKey(),bank);if(actual==null)continue;
                if(selected!=null&&!selected.receipt().equals(actual.receipt()))return null;
                selected=actual;
            }
            return selected;
        }
        /** Exact artifact/ref lineage only. Coincidentally equal independent value bytes are legal. */
        boolean dependent(Collection<ContentRef> sources){
            Set<ContentRef> seen=new HashSet<>();ArrayDeque<ContentRef> work=new ArrayDeque<>(sources);
            while(!work.isEmpty()){
                ContentRef ref=work.removeFirst();if(!seen.add(ref))continue;
                for(Map<String,Object> binding:byContent.getOrDefault(ref,List.of())){
                    String role=text(binding,"role"),slot=text(binding,"slot_id");
                    if(Set.of("RAW_RESPONSE","EXTRACTED","EDIT_DIFF","IR","MIR","MACHINE_BYTES","OBJECT","LINK_OUTPUT","STDOUT","STDERR","EXIT","EFFECTS","VERDICT").contains(role)
                            ||role.equals("SYMBOL")&&!slot.equals("DIRECT_INPUT")&&!slot.equals("ORIGINAL_BASE")
                            ||role.equals("ORACLE")&&Set.of("SYMBOL_REFERENCE_REPORT","INDEPENDENT_REQUEST_REPORT").contains(slot))return true;
                    work.addAll(refs(binding.get("parent_refs")));
                }
            }
            return false;
        }
    }

    /** Persist the exact pre-result receipt using the adopted D19 role; its automatic event supplies the order. */
    static Fixation fixInputAndExpectations(R8EvidenceStore store,R8StageJournal journal,R8StageJournal.Operation operation,Context context,
                                             ContentRef bank,List<ContentRef> independentPrerequisites,List<ContentRef> comparisonProfiles){
        require(operation.stage()==R8Product.Stage.REQUEST_CHECK,"Independent fixation belongs in REQUEST_CHECK");
        verify(store,bank);Map<String,Object> b=read(store,bank,D02,"InputBank");bindIdentity(store,context,b);
        Timeline before=new Timeline(store,journal.snapshot(),context);require(before.complete&&before.earliestObservation==Long.MAX_VALUE,"Cannot prove fixation before related observation");
        LinkedHashSet<ContentRef> parents=new LinkedHashSet<>(independentPrerequisites);parents.add(context.rawRequest());parents.add(ref(b,"domain_ref"));parents.remove(bank);
        for(ContentRef p:parents)verify(store,p);for(ContentRef p:comparisonProfiles)verify(store,p);
        require(!before.dependent(parents),"Independent fixation derives from a compiler/model result");
        ContentRef receipt=journal.bind(operation,R8StageJournal.Role.ORACLE,"FIXED_INPUT_BANK",bank,List.copyOf(parents),comparisonProfiles);
        Fixation fixed=new Timeline(store,journal.snapshot(),context).fixation(receipt,bank);require(fixed!=null,"Actual independent fixation event unavailable");return fixed;
    }

    static ContentRef putInputBank(R8EvidenceStore store,Context context,String artifactId,Map<String,Object> exact){
        schema(D02,"InputBank",exact);bindIdentity(store,context,exact);verify(store,context.rawRequest());verify(store,ref(exact,"domain_ref"));
        Set<String> inputIds=new HashSet<>();
        for(Map<String,Object> entry:rows(exact.get("entries"))){
            require(inputIds.add(text(entry,"input_id")),"Duplicate fixed input ID");verify(store,ref(entry,"signature_ref"));verify(store,ref(entry,"origin_ref"));
            Set<String> params=new HashSet<>();for(Map<String,Object> argument:rows(entry.get("arguments"))){
                require(params.add(text(argument,"parameter_id")),"Duplicate fixed parameter ID");verify(store,ref(argument,"typed_value_ref"));
            }
            Map<String,Object> initial=map(entry,"initial_state_ref");if("KNOWN".equals(initial.get("state")))verify(store,reference(initial.get("value")));
        }
        return store.putJson(artifactId,D02,"InputBank",exact);
    }
    static ContentRef putPartition(R8EvidenceStore store,Context context,String artifactId,Map<String,Object> exact){
        schema(D02,"InputPartition",exact);bindIdentity(store,context,exact);ContentRef bank=ref(exact,"input_bank_ref");
        Map<String,Object> b=read(store,bank,D02,"InputBank");bindIdentity(store,context,b);equal(ref(b,"domain_ref"),ref(exact,"domain_ref"),"Partition domain differs from fixed bank");
        Set<String> inputs=new HashSet<>();for(Map<String,Object> entry:rows(b.get("entries")))inputs.add(text(entry,"input_id"));
        require(inputs.containsAll(ids(exact.get("input_ids")))&&inputs.containsAll(ids(exact.get("boundary_input_ids"))),"Fixed partition contains foreign input IDs");
        return store.putJson(artifactId,D02,"InputPartition",exact);
    }
    static ContentRef putExpectation(R8EvidenceStore store,Context context,String artifactId,Map<String,Object> exact){
        schema(D02,"OracleExpectation",exact);bindIdentity(store,context,exact);verify(store,context.rawRequest());
        Map<String,Object> p=read(store,ref(exact,"input_partition_ref"),D02,"InputPartition");bindIdentity(store,context,p);
        Set<String> inputs=new HashSet<>(ids(p.get("input_ids")));inputs.addAll(ids(p.get("boundary_input_ids")));
        if(exact.containsKey("values")){
            Set<String> actual=new HashSet<>();for(Map<String,Object> value:rows(exact.get("values"))){
                String id=text(value,"input_id");require(inputs.contains(id)&&actual.add(id),"Independent expected input absent from fixed partition or duplicated");
                for(String key:List.of("typed_expected_ref","expected_bytes_ref","state_schema_ref","expected_state_ref"))if(value.containsKey(key))verify(store,ref(value,key));
            }
        }
        for(String key:List.of("property_contract_ref","property_registry_ref","declared_observation_domain_ref","independent_algorithm_ref","expected_effect_contract_ref"))if(exact.containsKey(key))verify(store,ref(exact,key));
        if(exact.containsKey("expected_observation_ref")){
            Map<String,Object> prior=map(exact,"expected_observation_ref");if("KNOWN".equals(prior.get("state")))verify(store,reference(prior.get("value")));
        }
        return store.putJson(artifactId,D02,"OracleExpectation",exact);
    }
    static ContentRef putSymbolReferencePlan(R8EvidenceStore store,Context context,String artifactId,Map<String,Object> exact){
        schema(D02,"SymbolReferencePlan",exact);bindIdentity(store,context,exact);
        equal(context.semanticProfile(),map(exact,"semantic_profile"),"Fixed reference plan semantic profile differs");
        verify(store,context.rawRequest());verify(store,ref(exact,"input_bank_ref"));verify(store,ref(exact,"interpreter_contract_ref"));
        Map<String,Object> effects=map(exact,"effect_model_ref");if("KNOWN".equals(effects.get("state")))verify(store,reference(effects.get("value")));
        return store.putJson(artifactId,D02,"SymbolReferencePlan",exact);
    }
    static ContentRef putOrigin(R8EvidenceStore store,R8StageJournal.JournalSnapshot journal,Context context,String artifactId,String originId,
                                OriginClaim claim,Map<String,Object> comparisonPolicy,ContentRef approvedPolicy,ContentRef bank,IndependentSourceResolver resolver){
        equal(context.rawRequest(),claim.rawRequest(),"Independent source claim belongs to another raw request");nonempty(originId);
        schema(D02,"ProfileRef",comparisonPolicy);verify(store,approvedPolicy);equal(text(comparisonPolicy,"sha256"),approvedPolicy.sha256(),"Fixed comparison profile bytes differ");
        Map<String,Object> expected=read(store,claim.expectation(),D02,"OracleExpectation");bindIdentity(store,context,expected);
        equal(claim.oracleId(),text(expected,"oracle_id"),"Fixed independent expectation oracle differs");equal(claim.partition(),ref(expected,"input_partition_ref"),"Fixed independent expectation partition differs");
        Timeline timeline=new Timeline(store,journal,context);Fixation fixed=timeline.fixation(claim.fixedReceipt(),bank);
        require(fixed!=null,"Independent origin requires an actual pre-observation fixation receipt");
        Set<ContentRef> required=new LinkedHashSet<>(claim.sourceRefs());required.addAll(claim.independenceRefs());
        required.addAll(List.of(claim.rawRequest(),claim.expectation(),claim.partition(),claim.validityScope()));
        for(ContentRef r:required)verify(store,r);require(timeline.covers(fixed,required,approvedPolicy),"Actual fixation receipt omitted independent source, expectation, policy, or domain evidence");
        require(!timeline.dependent(required),"Independent expected source depends on a produced result");
        Independence state=independent(store,timeline,claim,resolver);Map<String,Object> author=state==Independence.SUPPORTED?claim.claimedAuthor():R8GuardChannel.unknown("Source author independence unobserved");
        Map<String,Object> origin=Json.obj("schema","AIC.OracleOrigin/1","origin_id",originId,"oracle_id",claim.oracleId(),"task_id",store.identity().taskId(),
                "request_revision",Long.toString(store.identity().revision()),"origin_kind",claim.originKind(),"source_author",author,
                "actual_source_refs",claim.sourceRefs().stream().map(ContentRef::wire).toList(),"independent_of_ids",claim.independentOf(),
                "independence_evidence_refs",claim.independenceRefs().stream().map(ContentRef::wire).toList(),"expected_ref",claim.expectation().wire(),
                "input_partition_ref",claim.partition().wire(),"comparison_policy",comparisonPolicy,"fixed_at",fixed.observedAt().toString(),
                "independence_state",state.name(),"source_request_ref",context.rawRequest().wire(),"independence_event_seq",Long.toString(fixed.eventSequence()),
                "fixed_before_observation_evidence_ref",fixed.receipt().wire(),"validity_scope_ref",claim.validityScope().wire());
        return store.putJson(artifactId,D02,"OracleOriginRecord",origin);
    }
    static ContentRef putOracleSet(R8EvidenceStore store,R8StageJournal journal,R8StageJournal.Operation operation,Context context,String artifactId,
                                   ContentRef bank,ContentRef fixedReceipt,List<Map<String,Object>> oracles,List<ContentRef> comparisonProfiles){
        require(operation.stage()==R8Product.Stage.REQUEST_CHECK,"Independent oracle set belongs to REQUEST_CHECK");
        Timeline timeline=new Timeline(store,journal.snapshot(),context);Fixation fixed=timeline.fixation(fixedReceipt,bank);
        require(fixed!=null,"Actual fixed oracle set receipt unavailable");Set<String> oracleIds=new HashSet<>();Set<ContentRef> parents=new LinkedHashSet<>();
        parents.add(fixed.receipt());parents.add(bank);parents.add(context.rawRequest());
        for(Map<String,Object> row:oracles){
            schema(D02,"Oracle",row);String id=text(row,"oracle_id");require(oracleIds.add(id),"Duplicate oracle ID");
            require(context.allClauses().containsAll(ids(row.get("applies_to_clauses"))),"Oracle clause is outside confirmed source");
            for(String key:List.of("source_ref","expected","input_partition","origin_record_ref")){ContentRef ref=ref(row,key);verify(store,ref);parents.add(ref);}
            Map<String,Object> o=read(store,ref(row,"origin_record_ref"),D02,"OracleOriginRecord");bindIdentity(store,context,o);equal(id,text(o,"oracle_id"),"Oracle fixed origin identity differs");
            equal(ref(row,"expected"),ref(o,"expected_ref"),"Oracle expected occurrence differs from origin");
            equal(ref(row,"input_partition"),ref(o,"input_partition_ref"),"Oracle input partition differs from origin");
            equal(fixed.receipt(),ref(o,"fixed_before_observation_evidence_ref"),"Oracle origin fixed receipt differs");
        }
        Map<String,Object> body=Json.obj("schema","AIC.OracleSet/2","task_id",store.identity().taskId(),"request_revision",Long.toString(store.identity().revision()),
                "source_request_ref",context.rawRequest().wire(),"fixed_evidence_ref",fixed.receipt().wire(),"oracles",List.copyOf(oracles));
        ContentRef set=store.putJson(artifactId,D02,"OracleSet",body);
        journal.bind(operation,R8StageJournal.Role.ORACLE,"ORIGIN_RECORDS",set,List.copyOf(parents),comparisonProfiles);return set;
    }

    private record Comparison(Readiness readiness,ContentRef ref,Map<String,Object> body){}
    private static Comparison comparison(R8EvidenceStore store,Map<String,Object> requested,Method method,TypedInputResolver resolver){
        schema(D02,"ProfileRef",requested);
        if(resolver==null)return new Comparison(Readiness.UNKNOWN,ContentRef.notCreated("Comparison resolver unavailable"),Map.of());
        ProfileProof actual=resolver.profile(requested,ProfileUse.COMPARISON);
        if(actual==null)return new Comparison(Readiness.UNKNOWN,ContentRef.notCreated("Comparison profile unobserved"),Map.of());
        equal(requested,actual.profile(),"Actual comparison policy identity differs");Readiness state=occurrence(store,actual.actualProfile());
        if(state!=Readiness.READY)return new Comparison(state,actual.actualProfile(),Map.of());
        equal(text(requested,"sha256"),actual.actualProfile().sha256(),"Actual comparison policy hash differs");
        Map<String,Object> policy=resolver.actualComparison(read(store,actual.actualProfile(),POLICY,"ComparisonPolicy"));String kind=text(policy,"kind");
        require(method.name().equals(kind)||method==Method.EXACT_VALUE&&kind.equals("FP_EXPLICIT_TOLERANCE"),"Comparison method differs from fixed oracle kind");
        state=requiredCheck(store,actual.check());
        for(String key:List.of("type_ref","state_schema_ref","projection_ref","predicate_ref","input_domain_ref","independent_evaluator_ref","comparison_ref","expected_outcome","predeclared_policy_ref"))
            if(policy.containsKey(key))state=merge(state,occurrence(store,ref(policy,key)));
        if(kind.equals("FP_EXPLICIT_TOLERANCE")&&occurrence(store,ref(policy,"predeclared_policy_ref"))==Readiness.READY)
            read(store,ref(policy,"predeclared_policy_ref"),D16,"TolerancePolicy");
        return new Comparison(state,actual.actualProfile(),policy);
    }
    private record MethodCheck(Readiness readiness,Set<String> uncovered,List<ContentRef> sourceRefs){}
    private static MethodCheck expectation(R8EvidenceStore store,Context context,Bank bank,Partition partition,
                                           Map<String,Object> row,Method method,Comparison comparison,TypedInputResolver resolver,ContentRef originRef){
        List<ContentRef> sources=new ArrayList<>();Set<String> missing=new LinkedHashSet<>(partition.inputIds());Readiness ready=Readiness.READY;
        switch(method){
            case EXACT_VALUE,EXACT_BYTES,EXACT_STATE -> {
                Set<String> actual=new HashSet<>();
                for(Map<String,Object> value:rows(row.get("values"))){
                    String id=text(value,"input_id");require(actual.add(id),"Duplicate independent expected input ID");require(partition.inputIds().contains(id),"Independent expected input outside its fixed partition");
                    Input input=bank.input(id);Readiness one=Readiness.READY;
                    if(method==Method.EXACT_VALUE){
                        ContentRef expected=ref(value,"typed_expected_ref");sources.add(expected);one=occurrence(store,expected);
                        if(one==Readiness.READY)one=resolver==null||input.signatureProof()==null?Readiness.UNKNOWN:
                                requiredCheck(store,resolver.typedValue(expected,text(value,"type_id"),ValueUse.INDEPENDENT_EXPECTED,input.signatureProof(),partition.domain()));
                    }else if(method==Method.EXACT_BYTES){
                        ContentRef expected=ref(value,"expected_bytes_ref");sources.add(expected);one=occurrence(store,expected);
                    }else{
                        ContentRef state=ref(value,"state_schema_ref"),expected=ref(value,"expected_state_ref");sources.add(state);sources.add(expected);
                        if(!comparison.body().isEmpty())equal(state,ref(comparison.body(),"state_schema_ref"),"Independent state schema and comparison policy differ");
                        one=merge(occurrence(store,state),occurrence(store,expected));
                        if(one==Readiness.READY)one=resolver==null||input.signatureProof()==null?Readiness.UNKNOWN:
                                requiredCheck(store,resolver.stateProjection(state,expected,input.signatureProof(),partition.domain()));
                    }
                    if(one==Readiness.READY)missing.remove(id);ready=merge(ready,one);
                }
                if(!actual.containsAll(partition.inputIds()))ready=merge(ready,Readiness.MISSING);
            }
            case PROPERTY -> {
                ContentRef contract=ref(row,"property_contract_ref"),registry=ref(row,"property_registry_ref"),domain=ref(row,"declared_observation_domain_ref");
                sources.addAll(List.of(contract,registry,domain));ready=merge(occurrence(store,contract),merge(occurrence(store,registry),occurrence(store,domain)));
                if(ready==Readiness.READY){
                    Map<String,Object> p=read(store,contract,D16,"PropertyContract");equal(domain,ref(p,"observation_domain_ref"),"Property contract observation domain differs");
                    equal(registry.sha256(),text(map(p,"registry_ref"),"sha256"),"Property registry content hash differs");
                    ready=merge(ready,profile(store,map(p,"registry_ref"),ProfileUse.PROPERTY_REGISTRY,resolver));
                    ready=merge(ready,profile(store,map(p,"evaluator_ref"),ProfileUse.INDEPENDENT_EVALUATOR,resolver));
                    ready=merge(ready,profile(store,map(p,"resource_profile"),ProfileUse.RESOURCE,resolver));
                    ContentRef priorOrigin=ref(p,"fixed_oracle_origin_ref");require(!priorOrigin.equals(originRef),"Property contract would recursively depend on its current origin");
                    for(String key:List.of("immutable_contract_ref","fixed_oracle_origin_ref","dependency_ref","scope_ref")){
                        ContentRef source=ref(p,key);sources.add(source);ready=merge(ready,occurrence(store,source));
                    }
                    if(!comparison.body().isEmpty())equal(domain,ref(comparison.body(),"input_domain_ref"),"Property comparison domain differs");
                    if(ready==Readiness.READY)ready=resolver==null?Readiness.UNKNOWN:requiredCheck(store,resolver.property(contract,registry,domain,comparison.body()));
                }
                if(ready==Readiness.READY)missing.clear();
            }
            case REFERENCE_EXECUTION -> {
                ContentRef algorithm=ref(row,"independent_algorithm_ref");sources.add(algorithm);ready=occurrence(store,algorithm);
                Map<String,Object> executionProfile=map(row,"independent_execution_profile"),prior=map(row,"expected_observation_ref");
                ready=merge(ready,profile(store,executionProfile,ProfileUse.INDEPENDENT_EVALUATOR,resolver));
                if("KNOWN".equals(prior.get("state"))){
                    ContentRef observed=reference(prior.get("value"));sources.add(observed);Readiness observation=occurrence(store,observed);ready=merge(ready,observation);
                    if(observation==Readiness.READY){
                        Map<String,Object> actual=store.readJson(observed);
                        if("AIC.TypedObservation/1".equals(actual.get("schema"))){
                            schema(D16,"TypedObservation",actual);require("INDEPENDENT_EVALUATOR".equals(actual.get("origin")),"Independent reference expectation cites a non-independent typed observation");
                            require(partition.inputIds().contains(text(actual,"input_id")),"Independent observation input is outside its fixed partition");
                        }
                    }
                }
                // An independently fixed evaluator may be run later by D16; absence of a prior result is explicit.
                if(ready==Readiness.READY)ready=resolver==null?Readiness.UNKNOWN:requiredCheck(store,resolver.independentAlgorithm(algorithm,executionProfile,prior));
                if(ready==Readiness.READY)missing.clear();
            }
            case EXPECTED_FAILURE -> {
                R8Product.Stage stage=R8Product.Stage.valueOf(text(row,"failure_stage"));Set<String> codes=uniqueIds(ids(row.get("diagnostic_ids")),"Duplicate expected diagnostic ID");
                ContentRef effects=ref(row,"expected_effect_contract_ref");sources.add(effects);ready=occurrence(store,effects);
                if(!comparison.body().isEmpty()){
                    equal(stage.name(),text(comparison.body(),"expected_stage"),"Expected failure stage differs from comparison policy");
                    require(codes.contains(text(comparison.body(),"expected_code")),"Comparison failure code outside expected diagnostic IDs");
                }
                if(ready==Readiness.READY)ready=resolver==null?Readiness.UNKNOWN:requiredCheck(store,resolver.failureContract(stage,codes,effects));
                if(ready==Readiness.READY)missing.clear();
            }
        }
        return new MethodCheck(ready,Set.copyOf(missing),List.copyOf(new LinkedHashSet<>(sources)));
    }

    private static Independence independent(R8EvidenceStore store,Timeline timeline,OriginClaim claim,IndependentSourceResolver resolver){
        if(resolver==null)return Independence.UNKNOWN;
        OriginProof actual=resolver.resolve(claim);if(actual==null)return Independence.UNKNOWN;
        equal(claim.originKind(),actual.originKind(),"Independent source kind differs from trusted producer");
        if(actual.state()==Independence.UNSUITABLE)throw invalid("Known incompatible oracle producer: "+actual.reason());
        if(actual.state()==Independence.UNKNOWN)return Independence.UNKNOWN;
        String claimState=text(claim.claimedAuthor(),"state"),actualState=text(actual.actualSourceAuthor(),"state");
        if(claimState.equals("UNKNOWN")||actualState.equals("UNKNOWN"))return Independence.UNKNOWN;
        equal(claimState,actualState,"Oracle author applicability differs from independently authenticated source");
        if(claimState.equals("KNOWN"))equal(claim.claimedAuthor().get("value"),actual.actualSourceAuthor().get("value"),"Oracle source author differs from independently authenticated author");
        else require(claimState.equals("NOT_APPLICABLE"),"Invalid actual oracle author applicability state");
        equal(new HashSet<>(claim.sourceRefs()),new HashSet<>(actual.sourceRefs()),"Independent actual source population differs");
        equal(new HashSet<>(claim.independenceRefs()),new HashSet<>(actual.evidenceRefs()),"Independent actual proof population differs");
        require(actual.excludedProducerIds().containsAll(claim.independentOf()),"Claimed independent producer exclusion differs from actual proof");
        for(ContentRef ref:actual.sourceRefs())if(occurrence(store,ref)!=Readiness.READY)return Independence.UNKNOWN;
        for(ContentRef ref:actual.evidenceRefs())if(occurrence(store,ref)!=Readiness.READY)return Independence.UNKNOWN;
        if(timeline.dependent(actual.sourceRefs())||timeline.dependent(actual.evidenceRefs()))throw invalid("Oracle source depends on a candidate/reference/native result");
        return Independence.SUPPORTED;
    }
    private static OracleFact oracle(R8EvidenceStore store,Context context,Bank bank,Timeline timeline,Fixation setFixation,
                                     Map<String,Object> row,Partition partition,TypedInputResolver types,IndependentSourceResolver sourceResolver){
        String id=text(row,"oracle_id");Method method=Method.valueOf(text(row,"oracle_kind"));Set<String> clauses=uniqueIds(ids(row.get("applies_to_clauses")),"Duplicate applied oracle clause");
        require(context.allClauses().containsAll(clauses),"Oracle refers to a clause outside the actual confirmed request");
        ContentRef expected=ref(row,"expected"),origin=ref(row,"origin_record_ref"),source=ref(row,"source_ref");
        Map<String,Object> policy=map(row,"comparison_policy");Comparison comparison=comparison(store,policy,method,types);
        Readiness ready=merge(comparison.readiness(),merge(occurrence(store,expected),merge(occurrence(store,origin),occurrence(store,source))));
        Set<String> uncovered=new LinkedHashSet<>(partition.inputIds());Independence independence=Independence.UNKNOWN;
        if(occurrence(store,expected)==Readiness.READY&&occurrence(store,origin)==Readiness.READY){
            Map<String,Object> e=read(store,expected,D02,"OracleExpectation"),o=read(store,origin,D02,"OracleOriginRecord");
            bindIdentity(store,context,e);bindIdentity(store,context,o);equal(id,text(e,"oracle_id"),"Expected oracle identity differs");equal(id,text(o,"oracle_id"),"Independent origin oracle identity differs");
            equal(method.name(),text(e,"oracle_kind"),"Oracle expectation discriminant differs");
            equal(partition.ref(),ref(e,"input_partition_ref"),"Oracle expectation changed input partition");equal(partition.ref(),ref(o,"input_partition_ref"),"Oracle origin changed input partition");
            equal(expected,ref(o,"expected_ref"),"Oracle expected bytes differ from fixed origin");equal(policy,map(o,"comparison_policy"),"Oracle comparison policy differs from fixed origin");
            List<String> excluded=ids(row.get("independent_of")),originExcluded=ids(o.get("independent_of_ids"));
            equal(uniqueIds(excluded,"Duplicate oracle independence ID"),uniqueIds(originExcluded,"Duplicate origin independence ID"),"Oracle independence population differs from origin");
            List<ContentRef> sourceRefs=refs(o.get("actual_source_refs")),independenceRefs=refs(o.get("independence_evidence_refs"));
            require(new HashSet<>(sourceRefs).size()==sourceRefs.size()&&new HashSet<>(independenceRefs).size()==independenceRefs.size(),"Duplicate independent source/evidence occurrence");
            require(sourceRefs.contains(source),"Oracle source is absent from its actual independent origin");
            ContentRef validity=ref(o,"validity_scope_ref"),fixed=ref(o,"fixed_before_observation_evidence_ref");
            MethodCheck methodCheck=expectation(store,context,bank,partition,e,method,comparison,types,origin);ready=merge(ready,methodCheck.readiness());uncovered=new LinkedHashSet<>(methodCheck.uncovered());
            LinkedHashSet<ContentRef> lineage=new LinkedHashSet<>(sourceRefs);lineage.addAll(independenceRefs);lineage.addAll(methodCheck.sourceRefs());lineage.add(expected);lineage.add(validity);
            if(comparison.ref().present())lineage.add(comparison.ref());
            for(String key:List.of("type_ref","state_schema_ref","projection_ref","predicate_ref","input_domain_ref","independent_evaluator_ref","comparison_ref","expected_outcome","predeclared_policy_ref"))
                if(comparison.body().containsKey(key))lineage.add(ref(comparison.body(),key));
            if(timeline.dependent(lineage))throw invalid("Independent expectation depends on actual model/compiler/native output");
            for(ContentRef item:lineage)ready=merge(ready,occurrence(store,item));
            if(occurrence(store,validity)==Readiness.READY)ready=merge(ready,types==null?Readiness.UNKNOWN:
                    requiredCheck(store,types.oracleScope(validity,partition,ids(row.get("validity_conditions")),text(row,"precision_scope"),comparison.body())));
            if("UNSUITABLE".equals(o.get("independence_state")))throw invalid("Oracle origin records known unsuitable independence");
            Fixation actual=timeline.fixation(fixed,bank.ref());Set<ContentRef> prerequisites=new LinkedHashSet<>(sourceRefs);
            prerequisites.addAll(independenceRefs);prerequisites.addAll(List.of(context.rawRequest(),partition.ref(),expected,validity));
            boolean fixedKnown=actual!=null&&setFixation!=null&&actual.receipt().equals(setFixation.receipt())&&actual.eventSequence()==R8Budget.unsigned(o.get("independence_event_seq"))
                    &&!Instant.parse(text(o,"fixed_at")).isAfter(actual.observedAt())&&comparison.ref().present()&&timeline.covers(actual,prerequisites,comparison.ref());
            if(actual!=null&&setFixation!=null){
                equal(setFixation.receipt(),actual.receipt(),"Oracle origin changed the fixed set receipt");
                equal(actual.eventSequence(),R8Budget.unsigned(o.get("independence_event_seq")),"Oracle fixation event sequence differs");
                require(!Instant.parse(text(o,"fixed_at")).isAfter(actual.observedAt()),"Oracle origin claims fixation after its actual receipt");
            }
            OriginClaim claim=new OriginClaim(id,text(o,"origin_kind"),map(o,"source_author"),context.rawRequest(),sourceRefs,independenceRefs,excluded,expected,partition.ref(),validity,fixed);
            Independence actualIndependent=independent(store,timeline,claim,sourceResolver);
            if(fixedKnown&&actualIndependent==Independence.SUPPORTED&&"SUPPORTED".equals(o.get("independence_state")))independence=Independence.SUPPORTED;
            else ready=merge(ready,Readiness.UNKNOWN);
        }else ready=merge(ready,Readiness.UNKNOWN);
        return new OracleFact(id,method,expected,origin,partition,Boolean.TRUE.equals(row.get("applies_to_primary_goal")),clauses,policy,
                text(row,"precision_scope"),ids(row.get("validity_conditions")),independence,ready,uncovered);
    }

    private static Readiness referencePlan(R8EvidenceStore store,Context context,Bank bank,ContentRef plan,Timeline timeline,TypedInputResolver resolver){
        Readiness readiness=occurrence(store,plan);if(readiness!=Readiness.READY)return readiness;
        Map<String,Object> r=read(store,plan,D02,"SymbolReferencePlan");bindIdentity(store,context,r);
        if(!bank.ref().present())return merge(Readiness.UNKNOWN,bank.readiness());
        equal(bank.ref(),ref(r,"input_bank_ref"),"Reference plan changed the actual input bank");
        equal(context.semanticProfile(),map(r,"semantic_profile"),"Reference plan semantic profile differs");
        readiness=merge(profile(store,context.semanticProfile(),ProfileUse.SEMANTIC,resolver),profile(store,map(r,"comparison_policy"),ProfileUse.COMPARISON,resolver));
        if(resolver!=null){
            Map<String,Object> requested=map(r,"comparison_policy");ProfileProof policy=resolver.profile(requested,ProfileUse.COMPARISON);
            if(policy!=null&&occurrence(store,policy.actualProfile())==Readiness.READY){
                equal(requested,policy.profile(),"Actual reference comparator profile differs");equal(text(requested,"sha256"),policy.actualProfile().sha256(),"Actual reference comparator hash differs");
                Map<String,Object> body=resolver.actualComparison(read(store,policy.actualProfile(),POLICY,"ComparisonPolicy"));String kind=text(body,"kind");
                require(Set.of("EXACT_VALUE","EXACT_BYTES","EXACT_STATE","EXPECTED_FAILURE").contains(kind),"Symbol/native reference comparison must use an exact policy");
                if(kind.equals("EXACT_VALUE"))equal("EXACT_BITS",text(body,"float_rule"),"Symbol/native reference comparison requires exact floating bits");
                if(timeline.referenceFixation(bank.ref(),plan,policy.actualProfile())==null)readiness=merge(readiness,Readiness.UNKNOWN);
            }else readiness=merge(readiness,Readiness.UNKNOWN);
        }
        ContentRef interpreter=ref(r,"interpreter_contract_ref");Map<String,Object> effects=map(r,"effect_model_ref");readiness=merge(readiness,occurrence(store,interpreter));
        if("KNOWN".equals(effects.get("state")))readiness=merge(readiness,occurrence(store,reference(effects.get("value"))));
        else if("UNKNOWN".equals(effects.get("state")))readiness=merge(readiness,Readiness.UNKNOWN);
        if(readiness==Readiness.READY)readiness=resolver==null?Readiness.UNKNOWN:requiredCheck(store,resolver.referenceContract(interpreter,context.semanticProfile(),effects));
        return readiness;
    }
    private static Readiness valueReadiness(R8EvidenceStore store,Map<String,Object> value){
        return switch(text(value,"state")){
            case "KNOWN" -> occurrence(store,reference(value.get("value")));
            case "UNKNOWN" -> Readiness.UNKNOWN;
            case "NOT_APPLICABLE" -> Readiness.NOT_APPLICABLE;
            default -> throw invalid("Unknown exact Value state");
        };
    }
    private static List<Obligation> obligations(Context context,Mode mode,Readiness setState,List<OracleFact> facts){
        List<Obligation> rows=new ArrayList<>();
        addObligations(rows,ObligationKind.PRIMARY_GOAL,"PRIMARY_GOAL",true,mode,setState,facts.stream().filter(OracleFact::primary).toList());
        for(String id:context.requiredClauses().stream().sorted().toList())addObligations(rows,ObligationKind.CLAUSE,id,true,mode,setState,facts.stream().filter(o->o.clauses().contains(id)).toList());
        for(String id:context.optionalClauses().stream().sorted().toList())addObligations(rows,ObligationKind.CLAUSE,id,false,mode,setState,facts.stream().filter(o->o.clauses().contains(id)).toList());
        return List.copyOf(rows);
    }
    private static void addObligations(List<Obligation> result,ObligationKind kind,String id,boolean required,Mode mode,Readiness setState,List<OracleFact> facts){
        if(mode!=Mode.VERIFY_WITHIN_SCOPE){result.add(new Obligation(kind,id,required,null,Readiness.NOT_APPLICABLE,List.of()));return;}
        if(facts.isEmpty()){result.add(new Obligation(kind,id,required,null,setState==Readiness.UNKNOWN?Readiness.UNKNOWN:Readiness.MISSING,List.of()));return;}
        Map<String,List<OracleFact>> byPartition=new LinkedHashMap<>();for(OracleFact fact:facts)byPartition.computeIfAbsent(fact.partition()==null?null:fact.partition().id(),k->new ArrayList<>()).add(fact);
        for(var entry:byPartition.entrySet()){
            Readiness ready=Readiness.READY;for(OracleFact fact:entry.getValue())ready=merge(ready,fact.readiness());
            result.add(new Obligation(kind,id,required,entry.getKey(),ready,entry.getValue().stream().map(OracleFact::id).toList()));
        }
    }

    private static OracleFact unavailableOracle(R8EvidenceStore store,Context context,Map<String,Object> row,Readiness readiness){
        String id=text(row,"oracle_id");Set<String> clauses=uniqueIds(ids(row.get("applies_to_clauses")),"Duplicate oracle clause ID");
        require(context.allClauses().containsAll(clauses),"Oracle refers to a clause outside the actual confirmed request");
        ContentRef expected=ref(row,"expected"),origin=ref(row,"origin_record_ref");
        if(occurrence(store,expected)==Readiness.READY){Map<String,Object> actual=read(store,expected,D02,"OracleExpectation");bindIdentity(store,context,actual);equal(id,text(actual,"oracle_id"),"Expected oracle identity differs");equal(text(row,"oracle_kind"),text(actual,"oracle_kind"),"Expected oracle method differs");}
        if(occurrence(store,origin)==Readiness.READY){Map<String,Object> actual=read(store,origin,D02,"OracleOriginRecord");bindIdentity(store,context,actual);equal(id,text(actual,"oracle_id"),"Independent origin oracle identity differs");require(!"UNSUITABLE".equals(actual.get("independence_state")),"Oracle origin is known unsuitable");}
        return new OracleFact(id,Method.valueOf(text(row,"oracle_kind")),expected,origin,null,Boolean.TRUE.equals(row.get("applies_to_primary_goal")),clauses,
                map(row,"comparison_policy"),text(row,"precision_scope"),ids(row.get("validity_conditions")),Independence.UNKNOWN,readiness,Set.of());
    }

    /** Structural and independent source admission only. No reference/native evaluation is performed. */
    static Report validate(R8EvidenceStore store,R8StageJournal.JournalSnapshot journal,Context context,Map<String,Object> verification,
                           TypedInputResolver types,IndependentSourceResolver independence){
        verify(store,context.rawRequest());schema(D02,"Verification",verification);
        Mode mode=Mode.valueOf(text(verification,"mode"));
        ContentRef bankRef=ref(verification,"input_bank_ref"),referenceRef=ref(verification,"symbol_reference_plan_ref");
        List<R8StageJournal.Diagnostic> diagnostics=new ArrayList<>();List<OracleFact> facts=new ArrayList<>();
        Bank bank=null;Readiness input=Readiness.NOT_APPLICABLE,reference=Readiness.NOT_APPLICABLE;
        Readiness effect=valueReadiness(store,map(verification,"effect_scope")),setState=Readiness.NOT_APPLICABLE;
        if(mode!=Mode.COMPILE_ONLY){
            bank=bank(store,context,bankRef,types);input=bank.readiness();
            if(input!=Readiness.READY)diagnostics.add(diagnostic(R8Product.Stage.REQUEST_CHECK,"E_INPUT","INPUT_BANK_UNAVAILABLE","Actual requested execution input bank or typed input proof unavailable",bankRef));
        }
        if(mode==Mode.VERIFY_WITHIN_SCOPE){
            Timeline timeline=new Timeline(store,journal,context);reference=referencePlan(store,context,bank,referenceRef,timeline,types);
            if(reference!=Readiness.READY)diagnostics.add(diagnostic(R8Product.Stage.VERIFY,"E_ORACLE_UNAVAILABLE","REQUIRED_EVIDENCE_UNAVAILABLE","Fixed independent symbol reference plan unavailable",referenceRef));
            Map<String,Object> setValue=map(verification,"oracle_set_ref");
            setState=valueReadiness(store,setValue);
            List<ContentRef> declared=refs(verification.get("independent_expected_refs"));require(new HashSet<>(declared).size()==declared.size(),"Duplicate declared independent expected ref");
            if(setState==Readiness.READY){
                ContentRef setRef=reference(setValue.get("value"));Map<String,Object> set=read(store,setRef,D02,"OracleSet");bindIdentity(store,context,set);
                ContentRef fixed=ref(set,"fixed_evidence_ref");Fixation setFixation=bank.ref().present()?timeline.fixation(fixed,bank.ref()):null;
                Set<String> oracleIds=new HashSet<>(),originIds=new HashSet<>();Set<ContentRef> actualExpected=new LinkedHashSet<>();
                Map<String,ContentRef> partitionIds=new HashMap<>();Map<ContentRef,Partition> partitions=new HashMap<>();
                for(Map<String,Object> row:rows(set.get("oracles"))){
                    String id=text(row,"oracle_id");require(oracleIds.add(id),"Duplicate independent oracle ID");actualExpected.add(ref(row,"expected"));
                    ContentRef origin=ref(row,"origin_record_ref");
                    if(occurrence(store,origin)==Readiness.READY){Map<String,Object> o=read(store,origin,D02,"OracleOriginRecord");require(originIds.add(text(o,"origin_id")),"Duplicate independent origin ID");}
                    ContentRef partitionRef=ref(row,"input_partition");Readiness partitionReady=occurrence(store,partitionRef);
                    if(partitionReady!=Readiness.READY||bank.entries().isEmpty()){
                        facts.add(unavailableOracle(store,context,row,merge(partitionReady,bank.readiness())));continue;
                    }
                    Partition p=partitions.get(partitionRef);if(p==null){p=partition(store,context,bank,partitionRef);partitions.put(partitionRef,p);}
                    ContentRef previous=partitionIds.putIfAbsent(p.id(),partitionRef);require(previous==null||previous.equals(partitionRef),"Same input partition ID denotes different fixed occurrences");
                    facts.add(oracle(store,context,bank,timeline,setFixation,row,p,types,independence));
                }
                equal(new HashSet<>(declared),actualExpected,"Declared independent expectation population differs from fixed OracleSet");
                if(setFixation==null)setState=Readiness.UNKNOWN;
            }else if(setState==Readiness.NOT_APPLICABLE)setState=Readiness.MISSING;
        }
        List<Obligation> obligations=obligations(context,mode,setState,facts);
        if(mode==Mode.VERIFY_WITHIN_SCOPE){
            for(Obligation obligation:obligations)if(obligation.required()&&obligation.readiness()!=Readiness.READY){
                String category=obligation.kind()==ObligationKind.PRIMARY_GOAL?"PRIMARY_GOAL_UNOBSERVED":"REQUIRED_EVIDENCE_UNAVAILABLE";
                diagnostics.add(diagnostic(R8Product.Stage.VERIFY,"E_ORACLE_UNAVAILABLE",category,
                        "Independent pre-fixed expectation unavailable for "+obligation.kind()+" "+obligation.id()+(obligation.partitionId()==null?"":" partition "+obligation.partitionId()),context.rawRequest()));
            }
        }
        return new Report(store.identity(),context,verification,mode,bank,input,reference,effect,facts,obligations,diagnostics);
    }
}
