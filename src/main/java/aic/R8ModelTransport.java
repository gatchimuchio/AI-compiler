package aic;

import aic.R8EvidenceStore.ContentRef;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.math.BigDecimal;
import java.math.RoundingMode;
import java.net.Proxy;
import java.net.ProxySelector;
import java.net.SocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.Flow;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

/** Actual counted OpenAI Responses transport. No network operation is possible before a measured effect admission. */
final class R8ModelTransport {
    static final String SCHEMA="DP03_FinalModelContracts.schema.json";
    static final String PROVIDER="openai",MODEL="gpt-6-luna",ADAPTER="openai-responses";
    static final String COUNT_ENDPOINT="https://api.openai.com/v1/responses/input_tokens",GENERATION_ENDPOINT="https://api.openai.com/v1/responses";
    static final int MAX_REMOTE_BODY=16_777_216;
    private static final Set<String> ROLES=Set.of("system","developer","user");
    private static final ProxySelector DIRECT=new ProxySelector(){
        @Override public List<Proxy> select(URI uri){return List.of(Proxy.NO_PROXY);}
        @Override public void connectFailed(URI uri,SocketAddress address,IOException failure){}
    };
    private R8ModelTransport(){}
    enum Purpose { COUNT_INPUT_TOKENS, INVOKE_MODEL }
    enum TokenDomain { INPUT, OUTPUT }
    enum TransportState { NOT_STARTED, START_OBSERVED, COMPLETED, UNKNOWN, LIMIT_REACHED }
    enum CountState { OBSERVED_VALID, INVALID, LIMIT_EXCEEDED, UNKNOWN, NOT_RUN }
    enum Outcome { COMPLETE, PROVIDER_REJECTED, PROVIDER_INCOMPLETE, PROVIDER_FAILED, PROVIDER_REFUSAL,
        MALFORMED_PROVIDER_RESPONSE, TRANSPORT_FAILURE, TIMEOUT, UNKNOWN, NOT_CREATED }
    record Message(String role,String content){Message{if(!ROLES.contains(role)||content==null)throw invalid("E_SCHEMA","Unsupported exact prepared message role/content");}}
    record TokenField(TokenDomain domain,List<String> usagePath,List<List<String>> subtractPaths){
        TokenField{Objects.requireNonNull(domain);usagePath=List.copyOf(usagePath);subtractPaths=subtractPaths.stream().map(List::copyOf).toList();if(usagePath.isEmpty())throw invalid("E_SCHEMA","Actual billing token path unavailable");}
    }
    /** Only a trusted independently approved provider resolver constructs this. The model cannot issue qualifications. */
    record Qualification(ContentRef capabilitySnapshot,ContentRef dispatchContract,ContentRef billingContract,ContentRef qualificationEvidence,
                         Map<String,Object> modelProfile,Set<String> generationFields,Set<String> countFields,
                         Set<String> reasoningEfforts,boolean omittedReasoningProved,String standardTierWire,boolean standardTierOmissionProved,
                         int minimumOutputTokens,Set<String> admittedObservedModelIds,Map<String,TokenField> tokenFields,
                         boolean billingCategoriesComplete,boolean countKnownUncharged,long countBillableInputUpper,long countBillableOutputUpper){
        Qualification{
            present(capabilitySnapshot);present(dispatchContract);present(billingContract);present(qualificationEvidence);
            modelProfile=Map.copyOf(modelProfile);generationFields=Set.copyOf(generationFields);countFields=Set.copyOf(countFields);
            reasoningEfforts=Set.copyOf(reasoningEfforts);admittedObservedModelIds=Set.copyOf(admittedObservedModelIds);tokenFields=Map.copyOf(tokenFields);
            if(minimumOutputTokens<1||minimumOutputTokens>8192)throw invalid("E_MODEL_CONFIG","Actual provider output bound unavailable");
            if(countBillableInputUpper<0||countBillableOutputUpper<0||!countKnownUncharged&&countBillableInputUpper==0)
                throw invalid("E_MODEL_CONFIG","Actual paid count request billing ceiling unavailable");
        }
    }
    static final class RequestBytes {
        private final ContentRef prepared,settings,requestRef,authorizationRef,resourceProfileRef,scopeRef,countRef,generationRef,projectionRef;
        private final byte[] count,generation;private final long inputAllowance,outputAllowance;
        private final Map<String,Object> identity,model,settingsWire;private final Qualification qualification;
        private RequestBytes(ContentRef prepared,ContentRef settings,ContentRef requestRef,ContentRef authorizationRef,ContentRef resourceProfileRef,ContentRef scopeRef,ContentRef countRef,ContentRef generationRef,ContentRef projectionRef,
                             byte[] count,byte[] generation,long inputAllowance,long outputAllowance,Map<String,Object> identity,
                             Map<String,Object> model,Map<String,Object> settingsWire,Qualification qualification){
            this.prepared=prepared;this.settings=settings;this.requestRef=requestRef;this.authorizationRef=authorizationRef;this.resourceProfileRef=resourceProfileRef;this.scopeRef=scopeRef;this.countRef=countRef;this.generationRef=generationRef;this.projectionRef=projectionRef;
            this.count=count.clone();this.generation=generation.clone();this.inputAllowance=inputAllowance;this.outputAllowance=outputAllowance;
            this.identity=immutable(identity);this.model=immutable(model);this.settingsWire=immutable(settingsWire);this.qualification=qualification;
        }
        ContentRef prepared(){return prepared;} ContentRef settings(){return settings;} ContentRef requestRef(){return requestRef;} ContentRef authorizationRef(){return authorizationRef;} ContentRef resourceProfileRef(){return resourceProfileRef;} ContentRef scopeRef(){return scopeRef;} ContentRef projectionRef(){return projectionRef;}
        ContentRef bodyRef(Purpose purpose){return purpose==Purpose.COUNT_INPUT_TOKENS?countRef:generationRef;}
        byte[] body(Purpose purpose){return (purpose==Purpose.COUNT_INPUT_TOKENS?count:generation).clone();}
        long bodyBytes(Purpose purpose){return purpose==Purpose.COUNT_INPUT_TOKENS?count.length:generation.length;}
        long inputAllowance(){return inputAllowance;} long outputAllowance(){return outputAllowance;}
        Map<String,Object> identity(){return identity;} Map<String,Object> model(){return model;} Map<String,Object> settingsWire(){return settingsWire;}
        Qualification qualification(){return qualification;}
    }
    private static AicException invalid(String code,String message){return new AicException(code,message);}
    private static void require(boolean condition,String code,String message){if(!condition)throw invalid(code,message);}
    private static void same(Object expected,Object actual,String label){require(Objects.equals(expected,actual),"E_MODEL_CONFIG",label+" differs");}
    private static Map<String,Object> immutable(Map<String,Object> m){return Collections.unmodifiableMap(Json.object(Json.parse(Json.bytes(m))));}
    private static void present(ContentRef ref){require(ref!=null&&ref.present(),"E_MODEL_CONFIG","Actual model evidence occurrence unavailable");}
    private static void verify(R8EvidenceStore store,ContentRef ref){present(ref);store.verifyPresent(ref);}
    private static Map<String,Object> map(Map<String,Object> m,String k){return Json.object(m.get(k));}
    private static String text(Map<String,Object> m,String k){return Json.text(m.get(k));}
    private static ContentRef ref(Map<String,Object> m,String k){return ContentRef.read(m.get(k));}
    private static List<Map<String,Object>> rows(Object v){return Json.array(v).stream().map(Json::object).toList();}
    private static List<ContentRef> refs(Object v){return Json.array(v).stream().map(ContentRef::read).toList();}
    private static Map<String,Object> read(R8EvidenceStore store,ContentRef ref,String definition){verify(store,ref);Map<String,Object> wire=store.readJson(ref);R8Schema.ofAsset(SCHEMA).validate(definition,wire);return wire;}
    static Map<String,Object> known(Object v){return R8GuardChannel.known(v);}
    static Map<String,Object> unknown(String r){return R8GuardChannel.unknown(r);}
    static Map<String,Object> na(String r){return R8GuardChannel.na(r);}
    static String endpoint(Purpose purpose){return purpose==Purpose.COUNT_INPUT_TOKENS?COUNT_ENDPOINT:GENERATION_ENDPOINT;}
    private static String knownText(Object v){Map<String,Object> m=Json.object(v);return "KNOWN".equals(m.get("state"))?Json.text(m.get("value")):null;}

    /** Prepare the exact paired request bytes from the retained ordered prompt. */
    static RequestBytes prepare(R8EvidenceStore store,ContentRef preparedRef,ContentRef settingsRef,Qualification q,
                                long remainingInput,long remainingOutput,long maximumRequestBytes,SecretAccess secretAccess,R8SymbolJson.Checkpoint checkpoint){
        require(remainingInput>0&&remainingInput<=16384&&remainingOutput>=q.minimumOutputTokens()&&remainingOutput<=8192
                &&maximumRequestBytes>0&&maximumRequestBytes<=MAX_REMOTE_BODY,"E_LIMIT","Actual model request reservation unavailable");
        checkpoint.check();for(ContentRef proof:List.of(q.capabilitySnapshot(),q.dispatchContract(),q.billingContract(),q.qualificationEvidence()))verify(store,proof);
        Map<String,Object> prepared=read(store,preparedRef,"PreparedPrompt"),settings=read(store,settingsRef,"ProviderSettings");
        Map<String,Object> identity=map(prepared,"identity"),model=map(prepared,"model");same(store.identity().wire(),identity.get("identity"),"Actual prepared run identity");
        same("REAL_REMOTE",model.get("origin_kind"),"Real remote adapter source");same(ADAPTER,model.get("adapter_id"),"Actual adapter");
        same(PROVIDER,knownText(model.get("provider_id")),"Actual provider");same(MODEL,knownText(model.get("model_id")),"Actual requested model");
        same(settingsRef,ref(model,"configuration_ref"),"Actual model settings reference");same(q.modelProfile(),map(settings,"profile"),"Approved model profile");
        Map<String,Object> requested=read(store,ref(prepared,"request_ref"),"ModelRequest");same(identity,requested.get("identity"),"Actual prepared model request identity");
        same(model,requested.get("model"),"Actual prepared model identity");same(q.modelProfile(),map(requested,"model_profile"),"Actual requested model profile");
        same("STANDARD",settings.get("service_tier"),"Selected service tier");same(COUNT_ENDPOINT,settings.get("input_count_endpoint"),"Token count endpoint");
        same(GENERATION_ENDPOINT,settings.get("generation_endpoint"),"Generation endpoint");
        for(String key:List.of("decoder_policy_ref","sampler_policy_ref","request_api_version_ref","request_schema_ref"))verify(store,ref(settings,key));
        same(map(settings,"model_revision"),model.get("model_revision"),"Requested model revision policy");
        ContentRef promptRef=ref(prepared,"prompt_ref");verify(store,promptRef);verify(store,ref(prepared,"request_content_ref"));
        verify(store,ref(prepared,"scoped_meaning_render_ref"));verify(store,ref(prepared,"prompt_projection_ref"));verify(store,ref(prepared,"scope_binding_ref"));
        Map<String,Object> prompt=store.readJson(promptRef);require(prompt.keySet().equals(Set.of("messages")),"E_SCHEMA","Actual prepared prompt message envelope differs");
        WirePair pair=pair(prompt,settings,q,remainingInput,remainingOutput,maximumRequestBytes,secretAccess);
        byte[] countBytes=pair.count(),generationBytes=pair.generation();
        String key="model-"+text(identity,"attempt_id")+"-"+text(identity,"operation_id");
        ContentRef projectionRef=store.putBytes(key+"-input-projection","application/json",countBytes);
        ContentRef countRef=store.putBytes(key+"-count-request","application/json",countBytes);
        ContentRef generationRef=store.putBytes(key+"-generation-request","application/json",generationBytes);
        same(projectionRef.sha256(),countRef.sha256(),"Count body and generation input projection");
        return new RequestBytes(preparedRef,settingsRef,ref(prepared,"request_ref"),ref(requested,"authorization_ref"),ref(requested,"resource_profile_ref"),ref(prepared,"scope_binding_ref"),countRef,generationRef,projectionRef,countBytes,generationBytes,remainingInput,remainingOutput,identity,model,settings,q);
    }

    private record WirePair(byte[] count,byte[] generation){}
    private static WirePair pair(Map<String,Object> prompt,Map<String,Object> settings,Qualification q,long remainingInput,long remainingOutput,long maximumRequestBytes,SecretAccess secrets){
        require(remainingInput>0&&remainingInput<=16384&&remainingOutput>=q.minimumOutputTokens()&&remainingOutput<=8192&&maximumRequestBytes>0&&maximumRequestBytes<=MAX_REMOTE_BODY,"E_LIMIT","Actual model request reservation unavailable");
        require(prompt.keySet().equals(Set.of("messages")),"E_SCHEMA","Actual prepared prompt envelope differs");
        List<Map<String,Object>> input=new ArrayList<>();for(Map<String,Object> message:rows(prompt.get("messages"))){
            require(message.keySet().equals(Set.of("role","content")),"E_SCHEMA","Unexpected prepared message field");Message exact=new Message(text(message,"role"),text(message,"content"));
            input.add(Json.obj("role",exact.role(),"content",exact.content()));
        }
        require(!input.isEmpty(),"E_SCHEMA","Prepared prompt has no actual message");
        LinkedHashMap<String,Object> projection=new LinkedHashMap<>();projection.put("model",MODEL);projection.put("input",List.copyOf(input));
        Map<String,Object> effort=map(settings,"reasoning_effort");String selectedEffort=knownText(effort);
        if(selectedEffort!=null){require(q.reasoningEfforts().contains(selectedEffort),"E_MODEL_CONFIG","Reasoning setting outside the verified provider field subset");projection.put("reasoning",Json.obj("effort",selectedEffort));}
        else require("NOT_APPLICABLE".equals(effort.get("state"))&&q.omittedReasoningProved(),"E_MODEL_CONFIG","Actual reasoning policy is unestablished");
        projection.put("text",Json.obj("format",Json.obj("type","text")));projection.put("tools",List.of());
        require(q.countFields().containsAll(projection.keySet()),"E_MODEL_CONFIG","Token-count endpoint does not support the complete input-affecting projection");
        LinkedHashMap<String,Object> generation=new LinkedHashMap<>(projection);generation.put("truncation","disabled");generation.put("store",false);
        generation.put("background",false);generation.put("stream",false);generation.put("max_output_tokens",remainingOutput);
        if(q.standardTierWire()!=null)generation.put("service_tier",q.standardTierWire());
        else require(q.standardTierOmissionProved(),"E_MODEL_CONFIG","Actual Standard-tier wire mapping unavailable");
        require(q.generationFields().containsAll(generation.keySet()),"E_MODEL_CONFIG","Generation endpoint does not support the configured exact request fields");
        byte[] countBytes=Json.boundedBytes(projection,maximumRequestBytes),generationBytes=Json.boundedBytes(generation,maximumRequestBytes);
        require((long)countBytes.length+generationBytes.length<=maximumRequestBytes,"E_LIMIT","Both physical request bodies exceed their admitted directional bytes");
        verifySecretFree(secrets,countBytes);verifySecretFree(secrets,generationBytes);
        return new WirePair(countBytes,generationBytes);
    }

    /** Reconstruct both request bodies from actual retained occurrences at the independent guard,
     * never trust the proposing worker's body extent or unqualified settings. */
    interface ActualContent { Map<String,Object> json(ContentRef ref); byte[] bytes(ContentRef ref); }
    static RequestBytes restore(ActualContent actual,ContentRef preparedRef,ContentRef settingsRef,Qualification q,
                                ContentRef projectionRef,ContentRef countRef,ContentRef generationRef,long remainingInput,long remainingOutput,
                                long maximumRequestBytes,SecretAccess secrets){
        Map<String,Object> prepared=actual.json(preparedRef),settings=actual.json(settingsRef);
        R8Schema.ofAsset(SCHEMA).validate("PreparedPrompt",prepared);R8Schema.ofAsset(SCHEMA).validate("ProviderSettings",settings);
        Map<String,Object> identity=map(prepared,"identity"),model=map(prepared,"model");
        same("REAL_REMOTE",model.get("origin_kind"),"Real remote adapter");same(ADAPTER,model.get("adapter_id"),"Adapter");
        same(PROVIDER,knownText(model.get("provider_id")),"Provider");same(MODEL,knownText(model.get("model_id")),"Model");
        same(settingsRef,ref(model,"configuration_ref"),"Model configuration");same(q.modelProfile(),map(settings,"profile"),"Model profile");
        same("STANDARD",settings.get("service_tier"),"Service tier");same(COUNT_ENDPOINT,settings.get("input_count_endpoint"),"Count endpoint");same(GENERATION_ENDPOINT,settings.get("generation_endpoint"),"Generation endpoint");same(map(settings,"model_revision"),model.get("model_revision"),"Model revision");
        for(String k:List.of("decoder_policy_ref","sampler_policy_ref","request_api_version_ref","request_schema_ref"))actual.bytes(ref(settings,k));
        ContentRef requestRef=ref(prepared,"request_ref");Map<String,Object> requested=actual.json(requestRef);R8Schema.ofAsset(SCHEMA).validate("ModelRequest",requested);
        same(identity,requested.get("identity"),"Model request identity");same(model,requested.get("model"),"Model request model");same(q.modelProfile(),map(requested,"model_profile"),"Model request profile");
        for(String k:List.of("request_content_ref","scoped_meaning_render_ref","prompt_projection_ref","scope_binding_ref"))actual.bytes(ref(prepared,k));
        WirePair pair=pair(actual.json(ref(prepared,"prompt_ref")),settings,q,remainingInput,remainingOutput,maximumRequestBytes,secrets);
        require(Arrays.equals(pair.count(),actual.bytes(projectionRef))&&Arrays.equals(pair.count(),actual.bytes(countRef))&&Arrays.equals(pair.generation(),actual.bytes(generationRef)),"E_ARTIFACT_CONFLICT","Actual counted or generated request bytes differ from frozen prompt");
        return new RequestBytes(preparedRef,settingsRef,requestRef,ref(requested,"authorization_ref"),ref(requested,"resource_profile_ref"),ref(prepared,"scope_binding_ref"),countRef,generationRef,projectionRef,pair.count(),pair.generation(),remainingInput,remainingOutput,identity,model,settings,q);
    }

    static final class Price {
        private final ContentRef ref;private final Map<String,Object> wire;private final Qualification qualification;
        private Price(ContentRef ref,Map<String,Object> wire,Qualification q){this.ref=ref;this.wire=immutable(wire);qualification=q;}
        ContentRef ref(){return ref;} boolean countUncharged(){return qualification.countKnownUncharged();}
        List<Map<String,Object>> categories(){return rows(wire.get("categories"));}
        TokenField tokenField(String id){return qualification.tokenFields().get(id);}
        void current(Instant now){
            Instant retrieved=time(wire,"retrieved_at"),effective=time(wire,"effective_at"),through=time(wire,"valid_through");
            require(!retrieved.isAfter(now)&&!effective.isAfter(now)&&through.isAfter(now)&&!through.isBefore(retrieved),"E_MODEL_CONFIG","Price snapshot is stale or not yet effective");
        }
        BigDecimal limit(Purpose purpose,long input,long output){
            if(purpose==Purpose.COUNT_INPUT_TOKENS&&qualification.countKnownUncharged())return BigDecimal.ZERO;
            if(purpose==Purpose.COUNT_INPUT_TOKENS){input=qualification.countBillableInputUpper();output=qualification.countBillableOutputUpper();}
            Map<String,BigDecimal> groups=new HashMap<>();Map<String,String> relations=new HashMap<>();Map<String,TokenDomain> exclusiveDomains=new HashMap<>();boolean applicable=false;
            for(Map<String,Object> category:categories())if(applies(category,purpose)){
                applicable=true;TokenField field=tokenField(text(category,"token_field"));
                require(field!=null,"E_MODEL_CONFIG","Unbound price token category");String group=text(category,"charge_relation_group"),relation=text(category,"charge_relation");
                require(Set.of("EXCLUSIVE_MAX","ADDITIVE").contains(relation),"E_MODEL_CONFIG","Unknown charge composition");
                String old=relations.putIfAbsent(group,relation);require(old==null||old.equals(relation),"E_MODEL_CONFIG","Conflicting charge relation group");
                if(relation.equals("EXCLUSIVE_MAX")){TokenDomain prior=exclusiveDomains.putIfAbsent(group,field.domain());require(prior==null||prior==field.domain(),"E_MODEL_CONFIG","Exclusive charge category crosses token domains");}
                BigDecimal cost=rate(category).multiply(BigDecimal.valueOf(field.domain()==TokenDomain.INPUT?input:output)).movePointLeft(6);
                groups.merge(group,cost,relation.equals("EXCLUSIVE_MAX")?BigDecimal::max:BigDecimal::add);
            }
            require(applicable,"E_MODEL_CONFIG","Actual billed token ceiling unavailable for physical dispatch");
            return outward(groups.values().stream().reduce(BigDecimal.ZERO,BigDecimal::add));
        }
        static boolean applies(Map<String,Object> c,Purpose p){String v=text(c,"applies_to_dispatch");return v.equals("BOTH")||v.equals(p.name());}
        static BigDecimal rate(Map<String,Object> c){String value=knownText(c.get("rate"));require(value!=null,"E_MODEL_CONFIG","Actual provider tariff category unavailable");return new BigDecimal(value);}
    }
    private static Instant time(Map<String,Object> m,String field){String v=knownText(m.get(field));require(v!=null,"E_MODEL_CONFIG","Actual price validity time unavailable");return Instant.parse(v);}
    static BigDecimal outward(BigDecimal amount){return amount.setScale(6,RoundingMode.CEILING);}
    static Price price(R8EvidenceStore store,ContentRef priceRef,RequestBytes request,Instant now){
        return price(new ActualContent(){public Map<String,Object> json(ContentRef ref){return store.readJson(ref);}public byte[] bytes(ContentRef ref){return store.readVerified(ref);}},priceRef,request,now);
    }
    static Price price(ActualContent actual,ContentRef priceRef,RequestBytes request,Instant now){
        Map<String,Object> wire=actual.json(priceRef);R8Schema.ofAsset(SCHEMA).validate("ProviderPriceSnapshot",wire);Qualification q=request.qualification();
        same("VERIFIED_BOUND",wire.get("review_state"),"Actual price review");same(PROVIDER,wire.get("provider_id"),"Price provider");same(MODEL,wire.get("model_id"),"Price model");
        same(request.settingsWire().get("model_revision"),wire.get("model_revision"),"Price model revision scope");same("STANDARD",wire.get("service_tier"),"Price service tier");
        require(q.billingCategoriesComplete(),"E_MODEL_CONFIG","Actual complete charge composition unavailable");same(q.billingContract(),ref(wire,"billing_contract_ref"),"Actual billing contract");
        Set<ContentRef> official=new HashSet<>(refs(wire.get("official_source_refs")));require(!official.isEmpty(),"E_MODEL_CONFIG","Official price source unavailable");for(ContentRef r:official)actual.bytes(r);
        Set<String> ids=new HashSet<>();for(Map<String,Object> c:rows(wire.get("categories"))){
            require(ids.add(text(c,"category_id"))&&official.contains(ref(c,"source_ref")),"E_MODEL_CONFIG","Price category is duplicated or outside the verified source set");
            require(q.tokenFields().containsKey(text(c,"token_field")),"E_MODEL_CONFIG","Price token category is outside the verified billing contract");Price.rate(c);
            if(q.countKnownUncharged()&&Price.applies(c,Purpose.COUNT_INPUT_TOKENS))require(Price.rate(c).signum()==0,"E_MODEL_CONFIG","Count uncharged proof conflicts with an applicable nonzero rate");
        }
        Price price=new Price(priceRef,wire,q);price.current(now);
        price.limit(Purpose.COUNT_INPUT_TOKENS,request.inputAllowance(),request.outputAllowance());price.limit(Purpose.INVOKE_MODEL,request.inputAllowance(),request.outputAllowance());return price;
    }

    /** The actual approved secret reader is separate from prompt and artifact producers. */
    interface SecretAccess { void requireCurrent(); char[] readApprovedOpenAiCredential(); }
    static final class Credential implements AutoCloseable {
        private final char[] value;
        private Credential(char[] value){this.value=value;}
        static Credential acquire(SecretAccess access){
            Objects.requireNonNull(access).requireCurrent();char[] raw=access.readApprovedOpenAiCredential();
            if(raw==null||raw.length<4||raw.length>1024){if(raw!=null)Arrays.fill(raw,'\0');throw invalid("E_MODEL_CONFIG","Approved model credential is unavailable");}
            char[] copy=raw.clone();Arrays.fill(raw,'\0');
            boolean valid=copy[0]=='s'&&copy[1]=='k'&&copy[2]=='-';
            for(int i=3;i<copy.length;i++){char c=copy[i];valid&=c>='a'&&c<='z'||c>='A'&&c<='Z'||c>='0'&&c<='9'||c=='_'||c=='-';}
            if(!valid){Arrays.fill(copy,'\0');throw invalid("E_MODEL_CONFIG","Approved model credential encoding is invalid");}
            return new Credential(copy);
        }
        private String header(){return "Bearer "+new String(value);}
        @Override public void close(){Arrays.fill(value,'\0');}
    }

    /** Exact actual compiler-domain network admission. Metering layer and actor membership are proved independently. */
    record NetworkScope(String runId,String attemptId,String operationId,String actorId,String guardIdentity,String dispatchId,
                        Purpose purpose,long actualPid,String actorGeneration,long networkOutBound,long networkInBound,int responseBodyCap,
                        ContentRef controlProof){
        NetworkScope{
            for(String value:List.of(runId,attemptId,operationId,actorId,guardIdentity,dispatchId,actorGeneration))require(!value.isBlank(),"E_SCHEMA","Actual network actor/dispatch identity unavailable");
            Objects.requireNonNull(purpose);present(controlProof);
            require(actualPid>0&&networkOutBound>=0&&networkInBound>=0&&responseBodyCap>0&&responseBodyCap<=MAX_REMOTE_BODY,"E_LIMIT","Invalid actual network allowance");
        }
    }
    record NetworkObservation(String runId,String operationId,String actorId,String dispatchId,Long physicalStarts,Long networkOutBytes,
                              Long networkInBytes,boolean complete,boolean quiescent,boolean violation,ContentRef evidence){
        NetworkObservation{Objects.requireNonNull(evidence);for(Long amount:new Long[]{physicalStarts,networkOutBytes,networkInBytes})if(amount!=null&&amount<0)throw invalid("E_SCHEMA","Invalid actual network metric");}
    }
    interface NetworkSession {
        NetworkScope scope();
        void verifyCurrent(URI exactEndpoint,ContentRef exactBody,long deadlineNanos);
        void handoffObserved(Instant actualStart);
        void outboundBodyObserved(long actualBytes);
        void inboundBodyObserved(long actualBytes);
        NetworkObservation terminate(boolean knownHttpComplete);
        void protectiveStop(String reason);
    }
    record DispatchResult(Purpose purpose,String dispatchId,TransportState state,Instant startedAt,Instant completedAt,Integer httpStatus,
                          String providerRequestId,long bodyBytesHanded,long bodyBytesReceived,byte[] safeRaw,boolean fullBody,
                          boolean secretDetected,boolean knownLimit,NetworkObservation network,String diagnostic){
        DispatchResult{safeRaw=safeRaw==null?null:safeRaw.clone();}
        @Override public byte[] safeRaw(){return safeRaw==null?null:safeRaw.clone();}
        boolean started(){return startedAt!=null;}
        boolean fullyObserved(){return state==TransportState.COMPLETED&&fullBody&&network!=null&&network.complete()&&network.quiescent()
                &&Long.valueOf(1).equals(network.physicalStarts())&&network.networkOutBytes()!=null&&network.networkInBytes()!=null&&!network.violation()&&!secretDetected;}
    }
    private static long remainingMillis(long deadline){
        long remaining=deadline-System.nanoTime();if(remaining<=0)throw invalid("E_DEADLINE","Actual model dispatch deadline reached");
        return Math.max(1,TimeUnit.NANOSECONDS.toMillis(remaining));
    }
    private static String safeRequestId(String actual,Credential credential){
        if(actual==null||actual.isBlank()||actual.length()>256||!actual.chars().allMatch(c->c>=32&&c<=126)||containsSecret(actual,credential,false))return null;
        return actual;
    }
    private static boolean containsSecret(String input,Credential credential,boolean partial){
        String secret=new String(credential.value);if(input.contains(secret))return true;
        StringBuilder decoded=new StringBuilder(input.length());
        for(int i=0;i<input.length();i++){
            if(i+6<=input.length()&&input.charAt(i)=='\\'&&input.charAt(i+1)=='u'){
                int unit=0,j=i+2;for(;j<i+6;j++){int hex=Character.digit(input.charAt(j),16);if(hex<0)break;unit=unit*16+hex;}
                if(j==i+6){decoded.append((char)unit);i+=5;continue;}
            }
            decoded.append(input.charAt(i));
        }
        if(decoded.indexOf(secret)>=0)return true;
        if(partial){int maximum=Math.min(secret.length()-1,decoded.length());for(int n=3;n<=maximum;n++)if(decoded.substring(decoded.length()-n).equals(secret.substring(0,n)))return true;}
        return false;
    }
    /** Actual approved credential scope check before retaining a model-facing payload. */
    static void verifySecretFree(SecretAccess access,byte[] bytes){
        try(Credential credential=Credential.acquire(access)){
            require(!containsSecret(bytes,credential,false),"E_PERMISSION","Prepared model payload contains approved credential material");
        }
    }
    private static boolean containsSecret(byte[] bytes,Credential credential,boolean partial){return containsSecret(new String(bytes,StandardCharsets.UTF_8),credential,partial);}

    private static final class SinglePost implements HttpRequest.BodyPublisher {
        private final HttpRequest.BodyPublisher delegate;private final NetworkSession network;private final AtomicBoolean subscribed=new AtomicBoolean();
        private long handed;private boolean complete;
        SinglePost(byte[] body,NetworkSession network){delegate=HttpRequest.BodyPublishers.ofByteArray(body);this.network=network;}
        @Override public long contentLength(){return delegate.contentLength();}
        @Override public void subscribe(Flow.Subscriber<? super ByteBuffer> subscriber){
            if(!subscribed.compareAndSet(false,true)){
                subscriber.onSubscribe(new Flow.Subscription(){public void request(long n){}public void cancel(){}});
                subscriber.onError(new IOException("Repeating a model POST is disabled"));return;
            }
            delegate.subscribe(new Flow.Subscriber<ByteBuffer>(){
                private Flow.Subscription subscription;
                @Override public void onSubscribe(Flow.Subscription actual){subscription=actual;subscriber.onSubscribe(actual);}
                @Override public void onNext(ByteBuffer bytes){
                    int n=bytes.remaining();
                    try{network.outboundBodyObserved(n);synchronized(SinglePost.this){handed=Math.addExact(handed,n);}subscriber.onNext(bytes);}
                    catch(RuntimeException failure){subscription.cancel();subscriber.onError(new IOException("Actual bounded request body handoff failed"));}
                }
                @Override public void onError(Throwable failure){subscriber.onError(failure);}
                @Override public void onComplete(){synchronized(SinglePost.this){complete=true;}subscriber.onComplete();}
            });
        }
        synchronized long handed(){return handed;} synchronized boolean complete(){return complete;}
    }
    private static final class BoundedBody implements HttpResponse.BodySubscriber<byte[]> {
        private final int cap;private final NetworkSession network;private final ByteArrayOutputStream bytes;
        private final CompletableFuture<byte[]> result=new CompletableFuture<>();private Flow.Subscription subscription;
        private long observed;private boolean overrun,complete;
        BoundedBody(int cap,NetworkSession network){this.cap=cap;this.network=network;bytes=new ByteArrayOutputStream(Math.min(cap,8192));}
        @Override public CompletionStage<byte[]> getBody(){return result;}
        @Override public synchronized void onSubscribe(Flow.Subscription next){if(subscription!=null)next.cancel();else{subscription=next;next.request(1);}}
        @Override public synchronized void onNext(List<ByteBuffer> buffers){
            if(result.isDone())return;
            try{
                for(ByteBuffer source:buffers){
                    int amount=source.remaining();observed=Math.addExact(observed,amount);if(observed>cap)overrun=true;
                    network.inboundBodyObserved(amount);
                    int keep=Math.min(amount,cap-bytes.size());while(keep>0){int step=Math.min(8192,keep);byte[] part=new byte[step];source.get(part);bytes.writeBytes(part);keep-=step;}
                }
                if(overrun){subscription.cancel();result.completeExceptionally(new IOException("Actual model response exceeds its admitted body bytes"));return;}
                subscription.request(1);
            }catch(RuntimeException unavailable){subscription.cancel();result.completeExceptionally(new IOException("Actual bounded response observation failed"));}
        }
        @Override public synchronized void onError(Throwable failure){result.completeExceptionally(failure);}
        @Override public synchronized void onComplete(){if(!result.isDone()){complete=true;result.complete(bytes.toByteArray());}}
        synchronized byte[] snapshot(){return bytes.toByteArray();} synchronized long observed(){return observed;}
        synchronized boolean overrun(){return overrun;} synchronized boolean complete(){return complete;}
    }
    static final class InFlight {
        private final RequestBytes request;private final Purpose purpose;private final NetworkSession network;private final Credential credential;
        private final long deadline;private final Instant started;private final SinglePost publisher;
        private final AtomicReference<Integer> status;private final AtomicReference<String> requestId;private final AtomicReference<BoundedBody> receiver;
        private final CompletableFuture<HttpResponse<byte[]>> pending;private final boolean immediateFailure;
        private boolean finished;
        private InFlight(RequestBytes request,Purpose purpose,NetworkSession network,Credential credential,long deadline,Instant started,SinglePost publisher,
                         AtomicReference<Integer> status,AtomicReference<String> requestId,AtomicReference<BoundedBody> receiver,
                         CompletableFuture<HttpResponse<byte[]>> pending,boolean immediateFailure){
            this.request=request;this.purpose=purpose;this.network=network;this.credential=credential;this.deadline=deadline;this.started=started;this.publisher=publisher;
            this.status=status;this.requestId=requestId;this.receiver=receiver;this.pending=pending;this.immediateFailure=immediateFailure;
        }
        Instant actualStart(){return started;} NetworkScope scope(){return network.scope();}
        synchronized DispatchResult finish(){
            require(!finished,"E_SCHEMA","Actual dispatch observation already consumed");finished=true;
            boolean interrupted=false,full=false,stopFailed=false;String diagnostic=null;byte[] raw=null;Instant completeAt=null;
            try{
                if(!immediateFailure&&pending!=null)try{
                    long remaining=deadline-System.nanoTime();if(remaining<=0)throw new TimeoutException();
                    HttpResponse<byte[]> response=pending.get(remaining,TimeUnit.NANOSECONDS);BoundedBody body=receiver.get();
                    full=body!=null&&body.complete();if(full){raw=response.body();completeAt=Instant.now();status.compareAndSet(null,response.statusCode());}
                }catch(InterruptedException failure){interrupted=true;diagnostic="Model dispatch interrupted after observed start";}
                catch(TimeoutException failure){diagnostic="Model dispatch deadline observed after start";}
                catch(ExecutionException|CancellationException failure){diagnostic="Model dispatch transport completion unavailable";}
                if(immediateFailure)diagnostic="Model transport handoff observed with unavailable completion";
                BoundedBody body=receiver.get();if(raw==null&&body!=null)raw=body.snapshot();
                boolean bodyLimit=body!=null&&body.overrun();
                boolean secret=raw!=null&&containsSecret(raw,credential,!full);if(secret){raw=null;diagnostic="Model response contained credential material and was not retained";}
                if(!full||bodyLimit||secret){if(pending!=null)pending.cancel(true);try{network.protectiveStop("Unresolved or unsafe model transport terminal");}catch(RuntimeException unavailable){stopFailed=true;}}
                NetworkObservation observed=null;try{observed=network.terminate(full);}catch(RuntimeException unavailable){stopFailed=true;}
                NetworkScope scope=network.scope();boolean correlated=observed!=null&&scope.runId().equals(observed.runId())&&scope.operationId().equals(observed.operationId())
                        &&scope.actorId().equals(observed.actorId())&&scope.dispatchId().equals(observed.dispatchId())&&observed.evidence().present();
                boolean knownLimit=bodyLimit||correlated&&(observed.violation()||observed.physicalStarts()!=null&&observed.physicalStarts()>1
                        ||observed.networkOutBytes()!=null&&observed.networkOutBytes()>scope.networkOutBound()||observed.networkInBytes()!=null&&observed.networkInBytes()>scope.networkInBound());
                boolean exactNetwork=correlated&&observed.complete()&&observed.quiescent()&&Long.valueOf(1).equals(observed.physicalStarts())
                        &&observed.networkOutBytes()!=null&&observed.networkInBytes()!=null&&!stopFailed;
                boolean exactBody=publisher.complete()&&publisher.handed()==request.bodyBytes(purpose);
                boolean successfulStatus=status.get()!=null&&status.get()>=200&&status.get()<300;
                TransportState state=full&&exactNetwork&&!secret&&(!successfulStatus||exactBody)?knownLimit?TransportState.LIMIT_REACHED:TransportState.COMPLETED:TransportState.UNKNOWN;
                if(knownLimit&&diagnostic==null)diagnostic="Actual network or response resource limit observed";
                if(state==TransportState.UNKNOWN&&diagnostic==null)diagnostic="Actual transport completion or resource evidence unavailable";
                return new DispatchResult(purpose,scope.dispatchId(),state,started,completeAt,status.get(),requestId.get(),publisher.handed(),
                        body==null?0:body.observed(),raw,full,secret,knownLimit,correlated?observed:null,diagnostic);
            }finally{credential.close();if(interrupted)Thread.currentThread().interrupt();}
        }
        void stop(){if(pending!=null)pending.cancel(true);network.protectiveStop("Actual model admissions closed");}
    }

    /** Exactly one actual send invocation, reached only through the broker's protected execution callback. */
    static InFlight start(RequestBytes request,Purpose purpose,NetworkSession network,Credential credential,long deadline){
        Objects.requireNonNull(network);Objects.requireNonNull(credential);NetworkScope scope=network.scope();
        require(scope.actualPid()==ProcessHandle.current().pid(),"E_ENFORCEMENT_UNAVAILABLE","HTTP actor is not the admitted measured compiler process");
        same(scope.runId(),map(request.identity(),"identity").get("run_id"),"Actual model dispatch run");same(scope.attemptId(),request.identity().get("attempt_id"),"Actual model dispatch attempt");
        same(purpose,scope.purpose(),"Actual dispatch purpose");byte[] body=request.body(purpose);ContentRef bodyRef=request.bodyRef(purpose);
        same(bodyRef.sha256(),Archive.sha256(body),"Actual prepared HTTP request bytes");same(bodyRef.sizeBytes(),(long)body.length,"Actual prepared HTTP request extent");
        require(scope.networkOutBound()>=body.length&&scope.networkInBound()>=scope.responseBodyCap(),"E_LIMIT","Actual directional network allowance insufficient");
        require(!containsSecret(body,credential,false),"E_PERMISSION","Prepared model body contains credential material");
        URI endpoint=URI.create(endpoint(purpose));network.verifyCurrent(endpoint,bodyRef,deadline);
        long remaining=remainingMillis(deadline);HttpClient client=HttpClient.newBuilder().connectTimeout(Duration.ofMillis(remaining))
                .followRedirects(HttpClient.Redirect.NEVER).proxy(DIRECT).version(HttpClient.Version.HTTP_1_1).build();
        SinglePost publisher=new SinglePost(body,network);HttpRequest http=HttpRequest.newBuilder(endpoint).timeout(Duration.ofMillis(remaining))
                .header("Content-Type","application/json").header("Authorization",credential.header()).POST(publisher).build();
        AtomicReference<Integer> status=new AtomicReference<>();AtomicReference<String> requestId=new AtomicReference<>();AtomicReference<BoundedBody> receiver=new AtomicReference<>();
        network.verifyCurrent(endpoint,bodyRef,deadline);remainingMillis(deadline);Instant started=Instant.now();
        CompletableFuture<HttpResponse<byte[]>> pending=null;boolean failure=false;
        try{
            pending=client.sendAsync(http,info->{
                status.set(info.statusCode());List<String> ids=info.headers().allValues("x-request-id");
                if(ids.size()==1)requestId.set(safeRequestId(ids.get(0),credential));BoundedBody actual=new BoundedBody(scope.responseBodyCap(),network);receiver.set(actual);return actual;
            });
        }catch(RuntimeException unavailable){failure=true;}
        try{network.handoffObserved(started);}catch(RuntimeException unavailable){failure=true;if(pending!=null)pending.cancel(true);}
        return new InFlight(request,purpose,network,credential,deadline,started,publisher,status,requestId,receiver,pending,failure);
    }

    record CountResult(CountState state,String exactTokens,Long tokens,String diagnostic){}
    record GenerationResult(Outcome outcome,String providerResponseId,String observedModelId,String observedRevision,String finishState,
                            String compatibilityState,Long inputTokens,Long outputTokens,Map<String,Long> categoryTokens,
                            byte[] adapterContent,boolean knownLimit,String diagnostic){
        GenerationResult{categoryTokens=Map.copyOf(categoryTokens);adapterContent=adapterContent==null?null:adapterContent.clone();}
        @Override public byte[] adapterContent(){return adapterContent==null?null:adapterContent.clone();}
    }
    private static R8SymbolJson.Node member(R8SymbolJson.Obj object,String key){R8SymbolJson.Member value=object.member(key);return value==null?null:value.value();}
    private static String string(R8SymbolJson.Node value){return value instanceof R8SymbolJson.Str s?s.value():null;}
    private static R8SymbolJson.Obj object(R8SymbolJson.Node value){return value instanceof R8SymbolJson.Obj o?o:null;}
    private static List<R8SymbolJson.Node> array(R8SymbolJson.Node value){return value instanceof R8SymbolJson.Arr a?a.values():null;}
    private static String integer(R8SymbolJson.Node node){
        if(!(node instanceof R8SymbolJson.Num n))return null;String s=n.lexeme();if(s.isEmpty()||s.length()>1&&s.charAt(0)=='0')return null;
        for(int i=0;i<s.length();i++)if(s.charAt(i)<'0'||s.charAt(i)>'9')return null;return s;
    }
    private static Long count(String actual){if(actual==null||actual.length()>19)return null;try{return Long.parseLong(actual);}catch(NumberFormatException unavailable){return null;}}
    private static boolean exceeds(String actual,long maximum){if(actual==null)return false;String bound=Long.toString(maximum);return actual.length()>bound.length()||actual.length()==bound.length()&&actual.compareTo(bound)>0;}
    private static R8SymbolJson.Obj providerJson(byte[] raw,R8SymbolJson.Checkpoint checkpoint){
        R8SymbolJson.Node syntax=R8SymbolJson.parse(raw,MAX_REMOTE_BODY,128,checkpoint);return object(syntax);
    }
    static CountResult inputCount(DispatchResult dispatch,long allowance,R8SymbolJson.Checkpoint checkpoint){
        require(dispatch.purpose()==Purpose.COUNT_INPUT_TOKENS,"E_SCHEMA","Wrong actual count dispatch");
        if(dispatch.knownLimit())return new CountResult(CountState.LIMIT_EXCEEDED,null,null,"Actual count transport limit observed");
        if(!dispatch.fullBody()||dispatch.safeRaw()==null)return new CountResult(CountState.UNKNOWN,null,null,"Actual count response unavailable");
        if(dispatch.httpStatus()==null)return new CountResult(CountState.UNKNOWN,null,null,"Actual count HTTP status unavailable");
        if(dispatch.httpStatus()<200||dispatch.httpStatus()>=300)return new CountResult(dispatch.fullyObserved()?CountState.INVALID:CountState.UNKNOWN,null,null,"Observed count endpoint HTTP "+dispatch.httpStatus());
        String exact=null;try{
            R8SymbolJson.Obj response=providerJson(dispatch.safeRaw(),checkpoint);
            if(response!=null&&"response.input_tokens".equals(string(member(response,"object"))))exact=integer(member(response,"input_tokens"));
        }catch(R8SymbolJson.Fault invalid){if(invalid.code().equals("E_LIMIT"))return new CountResult(CountState.LIMIT_EXCEEDED,null,null,"Actual count response parsing exceeded its bound");}
        if(exact==null)return new CountResult(dispatch.fullyObserved()?CountState.INVALID:CountState.UNKNOWN,null,null,"Actual count provider envelope is invalid");
        if(exceeds(exact,allowance))return new CountResult(CountState.LIMIT_EXCEEDED,exact,count(exact),"Observed input token count exceeds the remaining logical input allowance");
        if(!dispatch.fullyObserved())return new CountResult(CountState.UNKNOWN,exact,count(exact),"Actual count transport resource evidence incomplete");
        return new CountResult(CountState.OBSERVED_VALID,exact,count(exact),null);
    }
    private static R8SymbolJson.Node path(R8SymbolJson.Obj root,List<String> fields){
        R8SymbolJson.Node current=root;for(String field:fields){R8SymbolJson.Obj o=object(current);if(o==null)return null;current=member(o,field);}return current;
    }
    private static Long categoryCount(R8SymbolJson.Obj usage,TokenField field){
        Long total=count(integer(path(usage,field.usagePath())));if(total==null)return null;
        for(List<String> subtract:field.subtractPaths()){Long observed=count(integer(path(usage,subtract)));if(observed==null||observed>total)return null;total-=observed;}return total;
    }
    static GenerationResult generation(DispatchResult dispatch,RequestBytes request,CountResult counted,Price price,R8SymbolJson.Checkpoint checkpoint){
        require(dispatch.purpose()==Purpose.INVOKE_MODEL,"E_SCHEMA","Wrong actual generation dispatch");
        require(counted.state()==CountState.OBSERVED_VALID,"E_SCHEMA","Generation requires an actual valid prior count");
        if(!dispatch.fullBody()||dispatch.safeRaw()==null||dispatch.httpStatus()==null)
            return new GenerationResult(Outcome.UNKNOWN,null,null,null,null,"UNKNOWN",null,null,Map.of(),null,dispatch.knownLimit(),"Actual generation response unavailable");
        if(dispatch.httpStatus()<200||dispatch.httpStatus()>=300)
            return new GenerationResult(dispatch.fullyObserved()?(dispatch.httpStatus()<500?Outcome.PROVIDER_REJECTED:Outcome.PROVIDER_FAILED):Outcome.UNKNOWN,
                    null,null,null,null,"UNKNOWN",null,null,Map.of(),null,dispatch.knownLimit(),"Observed generation endpoint HTTP "+dispatch.httpStatus());
        R8SymbolJson.Obj response;try{response=providerJson(dispatch.safeRaw(),checkpoint);}catch(R8SymbolJson.Fault invalid){
            return new GenerationResult(dispatch.fullyObserved()?Outcome.MALFORMED_PROVIDER_RESPONSE:Outcome.UNKNOWN,null,null,null,null,"UNKNOWN",null,null,Map.of(),null,
                    dispatch.knownLimit()||invalid.code().equals("E_LIMIT"),"Actual provider response JSON is invalid or exceeds its bound");}
        if(response==null||!"response".equals(string(member(response,"object"))))
            return new GenerationResult(dispatch.fullyObserved()?Outcome.MALFORMED_PROVIDER_RESPONSE:Outcome.UNKNOWN,null,null,null,null,"UNKNOWN",null,null,Map.of(),null,dispatch.knownLimit(),"Actual provider response object is invalid");
        String id=string(member(response,"id")),modelId=string(member(response,"model")),revision=string(member(response,"model_revision")),state=string(member(response,"status"));
        String compatibility=modelId==null?"UNKNOWN":MODEL.equals(modelId)?"EXACT_MODEL":request.qualification().admittedObservedModelIds().contains(modelId)?"ADMITTED_ALIAS":"MISMATCH";
        String returnedTier=string(member(response,"service_tier"));
        boolean tierMismatch=returnedTier!=null&&request.qualification().standardTierWire()!=null&&!request.qualification().standardTierWire().equals(returnedTier);
        String requestedRevision=knownText(request.settingsWire().get("model_revision"));
        if(requestedRevision!=null){if(revision==null)compatibility="UNKNOWN";else if(!requestedRevision.equals(revision))compatibility="MISMATCH";}
        R8SymbolJson.Obj usage=object(member(response,"usage"));Long input=null,output=null;boolean limit=dispatch.knownLimit();Map<String,Long> categories=new LinkedHashMap<>();
        if(usage!=null){
            String exactIn=integer(member(usage,"input_tokens")),exactOut=integer(member(usage,"output_tokens"));input=count(exactIn);output=count(exactOut);
            limit|=exceeds(exactIn,request.inputAllowance())||exceeds(exactOut,request.outputAllowance());
            for(Map<String,Object> category:price.categories())if(Price.applies(category,Purpose.INVOKE_MODEL)){
                Long tokens=categoryCount(usage,price.tokenField(text(category,"token_field")));if(tokens!=null)categories.put(text(category,"category_id"),tokens);
            }
            Long reasoning=count(integer(path(usage,List.of("output_tokens_details","reasoning_tokens"))));
            Long cached=count(integer(path(usage,List.of("input_tokens_details","cached_tokens"))));
            if(reasoning!=null&&output!=null&&reasoning>output||cached!=null&&input!=null&&cached>input)
                return new GenerationResult(Outcome.MALFORMED_PROVIDER_RESPONSE,id,modelId,revision,state,compatibility,input,output,categories,null,limit,"Actual usage details conflict with reported totals");
        }
        Outcome outcome;String diagnostic=null;byte[] content=null;
        if(!dispatch.fullyObserved()||limit){outcome=Outcome.UNKNOWN;diagnostic="Actual complete transport or limit evidence unavailable";}
        else if(tierMismatch){outcome=Outcome.PROVIDER_REJECTED;diagnostic="Actual service tier differs from admitted provider mapping";}
        else if("MISMATCH".equals(compatibility)){outcome=Outcome.PROVIDER_REJECTED;diagnostic="Actual provider model identity differs from the admitted qualification";}
        else if(id==null||id.isBlank()||"UNKNOWN".equals(compatibility)||input==null||output==null){outcome=Outcome.UNKNOWN;diagnostic="Actual provider identity or total usage unavailable";}
        else if(!Objects.equals(input,counted.tokens())){outcome=Outcome.MALFORMED_PROVIDER_RESPONSE;diagnostic="Actual generation input usage differs from the fixed count projection";}
        else if(!"completed".equals(state)){
            outcome="incomplete".equals(state)?Outcome.PROVIDER_INCOMPLETE:Set.of("failed","cancelled").contains(String.valueOf(state))?Outcome.PROVIDER_FAILED:Outcome.UNKNOWN;
            diagnostic="Provider generation did not reach a completed response";
        }else{
            List<R8SymbolJson.Node> items=array(member(response,"output"));int assistants=0;boolean refused=false,malformed=items==null;StringBuilder visible=new StringBuilder();
            if(items!=null)for(R8SymbolJson.Node node:items){
                R8SymbolJson.Obj item=object(node);if(item==null){malformed=true;continue;}String type=string(member(item,"type"));
                if("reasoning".equals(type))continue;
                if(!"message".equals(type)||!"assistant".equals(string(member(item,"role")))||++assistants!=1){malformed=true;continue;}
                String messageState=string(member(item,"status"));if(messageState!=null&&!"completed".equals(messageState))malformed=true;
                List<R8SymbolJson.Node> parts=array(member(item,"content"));if(parts==null||parts.isEmpty()){malformed=true;continue;}
                for(R8SymbolJson.Node nodePart:parts){R8SymbolJson.Obj part=object(nodePart);if(part==null){malformed=true;continue;}
                    String partType=string(member(part,"type"));if("refusal".equals(partType)){refused=true;continue;}
                    String value=string(member(part,"text"));if(!"output_text".equals(partType)||value==null){malformed=true;continue;}visible.append(value);
                }
            }
            if(refused){outcome=Outcome.PROVIDER_REFUSAL;diagnostic="Actual assistant refusal observed";}
            else if(malformed||assistants!=1){outcome=Outcome.COMPLETE;diagnostic="Completed provider response has no single supported assistant message; EXTRACT must reject it";}
            else{outcome=Outcome.COMPLETE;content=visible.toString().getBytes(StandardCharsets.UTF_8);}
        }
        return new GenerationResult(outcome,id,modelId,revision,state,compatibility,input,output,categories,content,limit,diagnostic);
    }
}
