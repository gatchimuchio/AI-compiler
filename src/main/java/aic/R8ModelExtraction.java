package aic;

import aic.R8EvidenceStore.ContentRef;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/** D03 actual provider/fixture content boundary. Inner symbols retain exact bytes. */
final class R8ModelExtraction {
    private static final String MODEL="DP03_FinalModelContracts.schema.json";
    private static final String EDIT="DP17_EditContract.candidate.schema.json";
    private static final String EVIDENCE="DP19_Evidence.draft.schema.json";
    enum Representation { INTAKE_CANDIDATE,SYMBOL,EDIT_PATCH }
    record Result(R8StageJournal.Status status,Representation representation,ContentRef payload,
                  ContentRef wrapper,ContentRef relations,ContentRef diagnosticClaims,List<R8StageJournal.Diagnostic> diagnostics){
        Result{diagnostics=List.copyOf(diagnostics);}
        boolean accepted(){return status==R8StageJournal.Status.PASS;}
    }
    private final R8EvidenceStore store;
    private final R8StageJournal journal;
    R8ModelExtraction(R8EvidenceStore store,R8StageJournal journal){this.store=Objects.requireNonNull(store);this.journal=Objects.requireNonNull(journal);}

    Result extract(R8StageJournal.Operation extraction,R8RequestScope.Matched scope,
                   ContentRef preparedRef,ContentRef invocationRef,ContentRef responseRef,
                   ContentRef formatRef,ContentRef semanticRef,Set<Representation> permitted,String prefix){
        if(extraction.stage()!=R8Product.Stage.EXTRACT||journal.view(extraction).status()!=R8StageJournal.Status.RUNNING)
            throw new AicException("E_ARTIFACT_CONFLICT","Extraction requires actual running EXTRACT occurrence");
        scope.requireCurrent(store);
        Map<String,Object> prepared=read(preparedRef,"PreparedPrompt"),invocation=read(invocationRef,"Invocation"),raw=read(responseRef,"RawResponse");
        Map<String,Object> identity=Json.object(prepared.get("identity"));
        same(store.identity().wire(),identity.get("identity"));same(extraction.attemptId(),identity.get("attempt_id"));same(scope.operationId(),identity.get("operation_id"));
        R8Product.ModelPhase phase=R8Product.ModelPhase.valueOf(Json.text(identity.get("phase")));
        same(phase==R8Product.ModelPhase.INTAKE?R8RequestScope.Phase.RAW_INTAKE:R8RequestScope.Phase.CONFIRMED_OPERATION,scope.phase());
        same(identity,invocation.get("identity"));same(identity,raw.get("identity"));same(prepared.get("model"),invocation.get("model"));same(prepared.get("model"),raw.get("model"));
        same(preparedRef.wire(),invocation.get("prepared_prompt_ref"));same(invocationRef.wire(),raw.get("invocation_ref"));
        same(invocation.get("invocation_id"),raw.get("invocation_id"));same(scope.recordRef().wire(),prepared.get("scope_binding_ref"));
        same(scope.recordRef().wire(),invocation.get("scope_binding_ref"));same("PASS",invocation.get("state"));same("COMPLETE",raw.get("outcome"));
        ContentRef adapter=ContentRef.read(raw.get("adapter_content_ref"));ContentRef wire=ContentRef.read(raw.get("wire_response_ref"));
        ContentRef visibleRef=ContentRef.read(prepared.get("request_content_ref"));store.verifyPresent(visibleRef);
        Map<String,Object> visible=store.readJson(visibleRef);Set<Representation> declared=new java.util.LinkedHashSet<>();
        for(Object kind:Json.array(visible.get("allowed_representation_kinds")))declared.add(Representation.valueOf(Json.text(kind)));
        same(declared,permitted);
        List<ContentRef> profiles=new ArrayList<>();if(formatRef!=null&&formatRef.present())profiles.add(formatRef);if(semanticRef!=null&&semanticRef.present())profiles.add(semanticRef);
        long cap=scope.grant().profile().cap("per_file_bytes");int depth=Math.toIntExact(scope.grant().profile().cap("parse_depth"));
        return extractContent(extraction,scope,phase,prepared,responseRef,adapter,wire,formatRef,semanticRef,profiles,permitted,prefix,cap,depth);
    }
    private Result extractContent(R8StageJournal.Operation extraction,R8RequestScope.Matched scope,R8Product.ModelPhase phase,Map<String,Object> prepared,
                                  ContentRef response,ContentRef adapter,ContentRef wire,ContentRef formatRef,ContentRef semanticRef,
                                  List<ContentRef> profiles,Set<Representation> permitted,String prefix,long cap,int depth){
        ContentRef missing=ContentRef.notCreated("Not applicable to this extraction");
        try{
            store.verifyPresent(wire);
            if(!adapter.present())throw new AicException("E_SCHEMA","Completed provider result has no single supported assistant text");
            byte[] exact=store.readVerified(adapter);Map<String,Object> body=strictObject(exact,cap,depth);
            if(phase==R8Product.ModelPhase.INTAKE){
                same("INTAKE_CANDIDATE/2",prepared.get("extraction_rule"));
                if(!permitted.equals(Set.of(Representation.INTAKE_CANDIDATE)))throw new AicException("E_PERMISSION","Invalid intake representation authorization");
                R8Schema.ofAsset(MODEL).validate("IntakeCandidate",body);
                ContentRef candidate=store.putJson(prefix+"-intake-candidate",MODEL,"IntakeCandidate",body);
                journal.bind(extraction,R8StageJournal.Role.EXTRACTED,"PAYLOAD_BYTES",adapter,List.of(response,wire),profiles);
                journal.bind(extraction,R8StageJournal.Role.CLAUSES,"INTAKE_CANDIDATE",candidate,List.of(adapter,response),profiles);
                return new Result(R8StageJournal.Status.PASS,Representation.INTAKE_CANDIDATE,adapter,candidate,missing,missing,List.of());
            }
            same("MODEL_RESPONSE/1",prepared.get("extraction_rule"));R8Schema.ofAsset(MODEL).validate("ModelResponse",body);
            if(formatRef==null||semanticRef==null)throw new AicException("E_PROFILE_UNKNOWN","Selected format and semantic profile are required");
            R8RequestScope.validateProfile(store,Json.object(body.get("format_profile")),R8RequestScope.ProfileKind.FORMAT,formatRef,scope.grant());
            R8RequestScope.validateProfile(store,Json.object(body.get("semantic_profile")),R8RequestScope.ProfileKind.SEMANTIC,semanticRef,scope.grant());
            Representation representation=Representation.valueOf(Json.text(body.get("representation_kind")));
            if(!permitted.contains(representation)||phase==R8Product.ModelPhase.GENERATE&&representation!=Representation.SYMBOL)
                throw new AicException("E_SCHEMA","Model representation outside the actual authorized phase");
            byte[] payload=Json.text(body.get("symbol_or_patch")).getBytes(StandardCharsets.UTF_8);
            if(payload.length>cap)throw new AicException("E_MODEL_RESPONSE","Extracted payload exceeds admitted byte limit");
            if(representation==Representation.EDIT_PATCH){
                try{R8Schema.ofAsset(EDIT).validate("Patch",strictObject(payload,cap,depth));}
                catch(R8SymbolJson.Fault invalidPatch){
                    ContentRef patch=store.putBytes(prefix+"-invalid-patch","application/json",payload);
                    journal.bind(extraction,R8StageJournal.Role.EXTRACTED,"PAYLOAD_BYTES",patch,List.of(adapter,response),profiles);
                    return refusal(extraction,response,patch,profiles,prefix,"E_MODEL_RESPONSE",invalidPatch.getMessage(),invalidPatch.span());
                }
            }
            return publish(extraction,phase,response,adapter,profiles,prefix,cap,depth,body,payload,representation);
        }catch(R8SymbolJson.Fault fault){return refusal(extraction,response,adapter,profiles,prefix,"E_MODEL_RESPONSE",fault.getMessage(),fault.span());}
        catch(AicException fault){String code=Set.of("E_SCHEMA","E_PROFILE_UNKNOWN").contains(fault.code())?"E_MODEL_RESPONSE":fault.code();return refusal(extraction,response,adapter,profiles,prefix,code,fault.getMessage(),null);}
    }
    private Result publish(R8StageJournal.Operation op,R8Product.ModelPhase phase,ContentRef response,ContentRef adapter,List<ContentRef> profiles,
                           String prefix,long cap,int depth,Map<String,Object> body,byte[] payload,Representation representation){
        ContentRef payloadRef=store.putBytes(prefix+"-payload","application/json",payload);
        ContentRef wrapper=store.putJson(prefix+"-model-wrapper",MODEL,"ModelResponse",body);
        ContentRef relations=store.putBytes(prefix+"-relation-claims","application/json",Json.canonicalBytes(body.get("clause_relations"),cap,depth,store::checkpointGuarded));
        ContentRef claims=store.putBytes(prefix+"-diagnostic-claims","application/json",Json.canonicalBytes(body.get("diagnostics"),cap,depth,store::checkpointGuarded));
        journal.bind(op,R8StageJournal.Role.EXTRACTED,"PAYLOAD_BYTES",payloadRef,List.of(adapter,wrapper),profiles);
        journal.bind(op,R8StageJournal.Role.EXTRACTED,"SYMBOL_OR_PATCH_BYTES",payloadRef,List.of(adapter,wrapper),profiles);
        journal.bind(op,R8StageJournal.Role.EXTRACTED,"MODEL_CLAIMS",wrapper,List.of(adapter,response),profiles);
        if(phase!=R8Product.ModelPhase.GENERATE)
            journal.bind(op,R8StageJournal.Role.EXTRACTED,"PATCH_WRAPPER",wrapper,List.of(adapter,response),profiles);
        journal.bind(op,R8StageJournal.Role.CLAUSES,"MODEL_RELATION_CLAIMS",relations,List.of(wrapper,adapter),profiles);
        journal.bind(op,R8StageJournal.Role.DIAGNOSTIC,"MODEL_DIAGNOSTIC_CLAIMS",claims,List.of(wrapper,adapter),profiles);
        return new Result(R8StageJournal.Status.PASS,representation,payloadRef,wrapper,relations,claims,List.of());
    }
    private Map<String,Object> strictObject(byte[] bytes,long cap,int depth){
        R8SymbolJson.Node root=R8SymbolJson.parse(bytes,cap,depth,store::checkpointGuarded);
        if(!(root instanceof R8SymbolJson.Obj))throw new R8SymbolJson.Fault("E_SCHEMA","OUTER_OBJECT_REQUIRED",root.span(),null,"Response requires one exact JSON object");
        return Json.object(Json.parse(bytes));
    }
    private Map<String,Object> read(ContentRef ref,String definition){
        store.verifyPresent(ref);Map<String,Object> value=store.readJson(ref);R8Schema.ofAsset(MODEL).validate(definition,value);return value;
    }
    private static void same(Object a,Object b){if(!Objects.equals(a,b))throw new AicException("E_ARTIFACT_CONFLICT","Actual model occurrence identity mismatch");}
    private Result refusal(R8StageJournal.Operation extraction,ContentRef response,ContentRef adapter,
                           List<ContentRef> profiles,String prefix,String code,String message,R8SymbolJson.Span span){
        Map<String,Object> source=adapter.present()&&span!=null?R8StageJournal.known(Json.obj("source_ref",adapter.wire(),"start_byte",Integer.toString(span.startByte()),"end_byte",Integer.toString(span.endByte()))):R8StageJournal.unknown("No exact outer response byte interval established");
        R8StageJournal.Diagnostic d=new R8StageJournal.Diagnostic(code,"MODEL_EXTRACTION",R8Product.Stage.EXTRACT,R8StageJournal.Severity.ERROR,source,
                R8StageJournal.na("No accepted candidate node"),R8StageJournal.na("No accepted profile"),R8StageJournal.unknown("No typed expected value"),
                R8StageJournal.unknown("No typed observed value"),R8StageJournal.na("No native operation"),message,response,R8StageJournal.Effects.NO_EFFECT,
                R8StageJournal.unknown("Repair requires separate exact admission"));
        ContentRef diagnostic=store.putJson(prefix+"-extract-diagnostic",EVIDENCE,"Diagnostic",d.wire());
        journal.bind(extraction,R8StageJournal.Role.DIAGNOSTIC,"EXTRACT",diagnostic,adapter.present()?List.of(response,adapter):List.of(response),profiles);
        R8StageJournal.Status result=switch(code){case "E_LIMIT","E_RESOURCE_LIMIT","E_PERMISSION","E_ENFORCEMENT_UNAVAILABLE"->R8StageJournal.Status.BLOCKED;case "E_DEADLINE"->R8StageJournal.Status.TIMEOUT;case "E_ARTIFACT_CONFLICT"->R8StageJournal.Status.CONFLICT;case "E_MODEL_RESPONSE"->R8StageJournal.Status.FAIL;default->R8StageJournal.Status.REJECTED;};
        ContentRef none=ContentRef.notCreated("Extraction refused");return new Result(result,null,none,none,none,none,List.of(d));
    }
}
