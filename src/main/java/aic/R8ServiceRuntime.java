package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8LogicalValue.Value;
import aic.R8LogicalValue.Protected;
import aic.R8ManagedMeter.Step;
import aic.R8MemoryState.Scope;
import aic.R8TypedCore.Graph;
import aic.R8TypedCore.Type;
import aic.R8TypedCore.TypeKind;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/** Exact DP10 service dispatch and typed observation projection. */
final class R8ServiceRuntime {
    enum Route { FILE_OPEN,FILE_DELETE,STREAM_READ,STREAM_WRITE,STREAM_SEEK,STREAM_FLUSH,HANDLE_CLOSE,
        ENVIRONMENT,PROCESS_INFO,TIME,RANDOM,NETWORK,PROCESS_SPAWN,PROCESS_WAIT,PROCESS_CLOSE,ACTOR,SYNC,TLS,
        MANAGED_ALLOC,MANAGED_RELEASE,FOREIGN,EXTERNAL_MEMORY,GENERIC,THREAD_IDENTITY,OWNER_RECIPIENT,FILE_IDENTITY }
    record PathData(String encoding,R8LogicalValue.Bytes data){}
    record Buffer(Protected reference,BigInteger length,boolean readInto){}
    record Plan(R8ServiceDomain.Binding binding,String serviceId,Route route,Map<String,Object> row,Map<String,Object> recipe,
                Map<String,List<Value>> arguments,Map<String,List<Value>> sourceArguments,Map<String,Object> attributes,R8ServiceValues.Shape shape,
                PathData path,String selector,Buffer buffer,BigInteger requested,Map<String,Long> minimumCounters,
                ContentRef inputEvidence){
        Plan {arguments=copyArguments(arguments);sourceArguments=copyArguments(sourceArguments);attributes=Map.copyOf(attributes);minimumCounters=Map.copyOf(minimumCounters);}
        Value one(String role){List<Value> values=arguments.get(role);if(values==null||values.size()!=1)throw failure("Exact one service operand required: "+role);return values.get(0);}
        List<Value> list(String role){List<Value> values=arguments.get(role);if(values==null)throw failure("Exact service operand list unavailable: "+role);return values;}
    }
    record CapabilityUse(Protected handle,R8CapabilityRuntime.UseRequest request){}
    record Observed(R8ServiceValues.Payload payload,byte[] receivePrefix,ContentRef receiveEvidence,
                    ContentRef eventRef,ContentRef settlementRef,R8EffectRuntime.Terminal terminal,ContentRef unusedIssueEvidence){
        Observed {Objects.requireNonNull(payload);if(receivePrefix!=null)receivePrefix=receivePrefix.clone();Objects.requireNonNull(terminal);}
        @Override public byte[] receivePrefix(){return receivePrefix==null?null:receivePrefix.clone();}
    }
    private final R8EvidenceStore store;private final R8MemoryState memory;private final R8CapabilityRuntime capabilities;private final R8EffectRuntime effects;
    private final R8Budget.Profile profile;private final R8SymbolJson.Checkpoint checkpoint;
    private static final class Catalog {
        static final Map<String,Map<String,Object>> RECIPES=recipes();
        private static Map<String,Map<String,Object>> recipes(){Map<String,Map<String,Object>> result=new LinkedHashMap<>();for(Map<String,Object> row:R8Product.current().linesAsset("DP15_FinalStandardServicePlanBindingsRecipes.jsonl")){String id=Json.text(row.get("service_id"));route(id);if(result.putIfAbsent(id,Map.copyOf(row))!=null)throw failure("Duplicate exact service endpoint recipe");}if(result.size()!=59)throw failure("Exact mandatory service recipe population differs");return Map.copyOf(result);}
    }
    private static Map<String,List<Value>> copyArguments(Map<String,List<Value>> arguments){Map<String,List<Value>> copy=new LinkedHashMap<>();arguments.forEach((k,v)->copy.put(k,List.copyOf(v)));return java.util.Collections.unmodifiableMap(copy);}
    private static Route route(String id){return switch(id){
        case "io.file.open"->Route.FILE_OPEN;case "io.file.delete"->Route.FILE_DELETE;case "io.stream.read","io.console.read"->Route.STREAM_READ;
        case "io.stream.write","io.console.write"->Route.STREAM_WRITE;case "io.stream.seek"->Route.STREAM_SEEK;case "io.stream.flush"->Route.STREAM_FLUSH;case "io.handle.close"->Route.HANDLE_CLOSE;
        case "os.environment.get"->Route.ENVIRONMENT;case "os.process.info"->Route.PROCESS_INFO;case "os.time.now"->Route.TIME;case "os.random.bytes"->Route.RANDOM;
        case "os.network.request"->Route.NETWORK;case "os.process.spawn"->Route.PROCESS_SPAWN;case "os.process.wait"->Route.PROCESS_WAIT;case "process.handle.close"->Route.PROCESS_CLOSE;
        case "thread.spawn","thread.join","thread.detach","task.spawn","task.await","task.cancel"->Route.ACTOR;
        case "mutex.create","mutex.lock","mutex.unlock","mutex.destroy","condition.create","condition.wait","condition.notify_one","condition.notify_all","once.run","semaphore.create","semaphore.acquire","semaphore.release","sync.once.create","sync.once.destroy","sync.condition.destroy","sync.semaphore.destroy"->Route.SYNC;
        case "tls.address","tls.load","tls.store"->Route.TLS;case "memory.allocate"->Route.MANAGED_ALLOC;case "memory.release"->Route.MANAGED_RELEASE;
        case "call.foreign"->Route.FOREIGN;case "extern.region.register","extern.region.release","load.volatile","store.volatile","raw.load","raw.store","vector.load","vector.store","vector.masked_load","vector.masked_store"->Route.EXTERNAL_MEMORY;
        case "service.call"->Route.GENERIC;case "thread.current"->Route.THREAD_IDENTITY;case "owner.recipient"->Route.OWNER_RECIPIENT;case "file.identity.observe"->Route.FILE_IDENTITY;
        default->throw failure("Service ID is outside the frozen mandatory registry: "+id);
    };}
    private static AicException failure(String why){return new AicException("E_TYPE",why);}
    private static AicException unavailable(String why){return new AicException("E_ENFORCEMENT_UNAVAILABLE",why);}
    private ContentRef proof(ContentRef actual){if(actual==null||!actual.present())throw unavailable("Actual service observation unavailable");store.verifyPresent(actual);return actual;}
    private static Value one(Map<String,List<Value>> args,String role){List<Value> v=args.get(role);if(v==null||v.size()!=1)throw failure("Exact one service operand required: "+role);return v.get(0);}
    private static R8LogicalValue.Bytes bytes(Value v){if(!(v instanceof R8LogicalValue.Bytes b))throw failure("Exact immutable byte sequence required");return b;}
    private static R8LogicalValue.Text text(Value v){if(!(v instanceof R8LogicalValue.Text t))throw failure("Exact UTF-8 service value required");return t;}
    private static Protected protectedValue(Value v){if(!(v instanceof Protected p))throw failure("Actual protected service operand required");return p;}
    private static String textString(Value v){return new String(text(v).bytes(),StandardCharsets.UTF_8);}
    private static BigInteger requested(Map<String,List<Value>> args,String id){String role=id.startsWith("io.console.")&&id.endsWith("read")?"max_length":"length";return R8ServiceValues.unsigned(one(args,role));}
    private long bounded(BigInteger value,String field){if(!R8LogicalValue.isU64(value)||value.compareTo(BigInteger.valueOf(profile.cap(field)))>0)throw new AicException("E_LIMIT","Requested service extent exceeds actual approved "+field);return value.longValueExact();}
    private PathData path(Graph graph,Value value){String encoding=R8ServiceValues.active(R8ServiceValues.field(value,"encoding"));R8LogicalValue.Bytes data=bytes(R8ServiceValues.field(value,"data"));int n=data.byteLength();
        if(n==0)throw failure("Empty native path is not a root-relative file identity");boolean windows=graph.target().id.equals("T-WX")||graph.target().id.equals("T-WA");
        if(windows!=encoding.equals("WINDOWS_UTF16LE")||!windows&&!encoding.equals("POSIX_BYTES"))throw failure("Path encoding differs from actual selected target");
        if(windows){if((n&1)!=0)throw failure("Native Windows path has incomplete UTF16LE code unit");StringBuilder component=new StringBuilder();for(int i=0;i<n;i+=2){checkpoint.check();char u=(char)(data.unsignedByte(i)|(data.unsignedByte(i+1)<<8));if(u==0||u==':'||u=='<'||u=='>'||u=='|'||u=='*'||u=='?')throw failure("Native Windows path component has disallowed device/stream character");if(u=='/'||u=='\\'){windowsComponent(component);component.setLength(0);}else component.append(u);}windowsComponent(component);}
        else{int start=0;for(int i=0;i<=n;i++){checkpoint.check();if(i<n&&data.unsignedByte(i)==0)throw failure("Native POSIX path contains NUL");if(i==n||data.unsignedByte(i)=='/'){int length=i-start;if(length==0||length==1&&data.unsignedByte(start)=='.'||length==2&&data.unsignedByte(start)=='.'&&data.unsignedByte(start+1)=='.')throw failure("Native path must be exact root-relative non-dot components");start=i+1;}}}
        return new PathData(encoding,data);
    }
    private static void windowsComponent(StringBuilder component){String part=component.toString();if(part.isEmpty()||part.equals(".")||part.equals(".."))throw failure("Native Windows path must contain nonempty non-dot components");String base=part.stripTrailing();int dot=base.indexOf('.');if(dot>=0)base=base.substring(0,dot).stripTrailing();base=base.toUpperCase(java.util.Locale.ROOT);if(Set.of("CON","PRN","AUX","NUL","CONIN$","CONOUT$").contains(base)||base.matches("(?:COM|LPT)[1-9¹²³]"))throw failure("Native device path is not an ordinary approved root entry");}
    R8ServiceRuntime(R8EvidenceStore store,R8MemoryState memory,R8CapabilityRuntime capabilities,R8EffectRuntime effects,R8Budget.Profile profile,R8SymbolJson.Checkpoint checkpoint){
        this.store=Objects.requireNonNull(store);this.memory=Objects.requireNonNull(memory);this.capabilities=Objects.requireNonNull(capabilities);this.effects=Objects.requireNonNull(effects);this.profile=Objects.requireNonNull(profile);this.checkpoint=Objects.requireNonNull(checkpoint);
    }
    Plan prepare(Step step,Scope scope,R8ServiceDomain.Binding binding,Map<String,List<Value>> arguments,ContentRef inputEvidence){
        if(step==null||scope==null||!step.actor.equals(scope.actor())||step.observation()!=R8ManagedMeter.Observation.ADMITTED)throw failure("Actual admitted service occurrence required");proof(binding.ref());proof(inputEvidence);for(ContentRef ref:binding.parents())proof(ref);
        R8ResultTypes.Context context=binding.context();Graph graph=context.graph();if(context.function()==null||!step.site.module().equals(graph.moduleId())||!step.site.function().equals(context.function().id())||!step.site.node().equals(context.node().node().id()))throw failure("Service binding differs from actual semantic occurrence");
        if(!arguments.keySet().equals(context.operandTypes().keySet()))throw failure("Actual service value-role population differs from validated opcode");for(var role:context.operandTypes().entrySet()){
            List<Value> actual=arguments.get(role.getKey());if(actual.size()!=role.getValue().size())throw failure("Exact service operand cardinality differs: "+role.getKey());for(int i=0;i<actual.size();i++){R8ServiceValues.match(role.getValue().get(i),actual.get(i));R8ServiceValues.verify(actual.get(i),memory,checkpoint);}}
        String id=binding.serviceId();Route route=route(id);Map<String,Object> recipe=Catalog.RECIPES.get(id);if(recipe==null||!id.equals(binding.row().get("service_id")))throw failure("Exact selected service/native recipe unavailable");
        R8ServiceValues.Shape shape=R8ServiceValues.shape(graph,binding.resultType(),binding.t(),binding.e(),binding.p(),binding.d(),checkpoint);
        if(!binding.tokenType().equals(one(arguments,"effect").type()))throw failure("Exact current input effect_token TypeRef differs");
        Map<String,List<Value>> original=copyArguments(arguments);arguments=logicalRoles(binding,original);
        PathData path=null;String selector=null;Buffer buffer=null;BigInteger count=null;Map<String,Long> bounds=new LinkedHashMap<>();
        switch(route){
            case FILE_OPEN->{path=path(graph,one(arguments,"path"));selector=R8ServiceValues.active(one(arguments,"mode"));openMode(selector);}
            case FILE_DELETE->{Value target=one(arguments,"path_identity");path=path(graph,R8ServiceValues.field(target,"path"));R8ServiceValues.field(target,"expected_file_identity");}
            case FILE_IDENTITY->{path=path(graph,one(arguments,"args"));}
            case STREAM_READ,STREAM_WRITE->{
                if(id.equals("io.console.write")){Value data=one(arguments,"data");if(data instanceof R8LogicalValue.Bytes b)count=BigInteger.valueOf(b.byteLength());else{Protected ref=protectedValue(data);var actual=memory.snapshotReference(ref);count=actual.bounds().upper().subtract(actual.offset());buffer=new Buffer(ref,count,false);}}
                else {count=requested(arguments,id);buffer=new Buffer(protectedValue(one(arguments,"buffer")),count,route==Route.STREAM_READ);}
                bounds.put("io_bytes",bounded(count,"io_bytes"));}
            case STREAM_SEEK->{selector=R8ServiceValues.active(one(arguments,"origin"));}
            case ENVIRONMENT->{selector=textString(one(arguments,"name"));if(selector.isEmpty()||selector.indexOf('\0')>=0||selector.indexOf('=')>=0)throw failure("Exact environment name is invalid");}
            case PROCESS_INFO->{selector=R8ServiceValues.active(one(arguments,"selector"));if(!Set.of("IDENTITY","LIFECYCLE","CPU_TIME","RESIDENT_MEMORY").contains(selector))throw failure("ProcessInfo selector outside exact registry");}
            case TIME->{selector=R8ServiceValues.active(one(arguments,"clock"));if(!Set.of("MONOTONIC","UTC_REALTIME").contains(selector))throw failure("Clock selector outside exact registry");}
            case RANDOM->{count=R8ServiceValues.unsigned(one(arguments,"length"));bounded(count,"native_heap");}
            case NETWORK->{selector=textString(R8ServiceValues.field(one(arguments,"endpoint"),"registry_id"));if(selector.isBlank())throw failure("Exact registered endpoint ID required");count=BigInteger.valueOf(bytes(one(arguments,"request")).byteLength());bounds.put("network_request_count",1L);bounds.put("network_out_bytes",bounded(count,"network_out_bytes"));}
            case PROCESS_SPAWN->{Value image=one(arguments,"program");selector=textString(R8ServiceValues.field(image,"registry_id"));if(selector.isBlank()||bytes(R8ServiceValues.field(image,"content_sha256")).byteLength()!=32)throw failure("Process executable exact registered image/digest required");bounds.put("child_count",1L);bounds.put("process_tree_limit",1L);}
            case ACTOR->{if(id.equals("thread.spawn"))bounds.put("native_threads",1L);}
            case MANAGED_ALLOC->{List<Value> values=arguments.get("args");if(values==null||values.size()!=2)throw failure("Managed allocation exact size/alignment inputs required");count=R8ServiceValues.unsigned(values.get(0));BigInteger alignment=R8ServiceValues.unsigned(values.get(1));if(alignment.signum()==0||alignment.bitCount()!=1)throw failure("Managed allocation requires positive power-of-two alignment");bounded(count,"native_heap");}
            case MANAGED_RELEASE->{List<Value> values=arguments.get("args");if(values==null||values.size()!=1)throw failure("Managed release exact owned base reference required");protectedValue(values.get(0));}
            case OWNER_RECIPIENT->{if(arguments.get("args")==null||arguments.get("args").isEmpty())throw failure("Owner recipient exact registered signature arguments required");}
            case STREAM_FLUSH,HANDLE_CLOSE,PROCESS_WAIT,PROCESS_CLOSE,SYNC,TLS,FOREIGN,EXTERNAL_MEMORY,GENERIC,THREAD_IDENTITY->{ }
        }
        for(var minimum:bounds.entrySet())if(minimum.getValue()>profile.cap(minimum.getKey()))throw new AicException("E_LIMIT","Actual service start requires unavailable resource allowance: "+minimum.getKey());
        return new Plan(binding,id,route,binding.row(),recipe,arguments,original,context.attributes(),shape,path,selector,buffer,count,bounds,inputEvidence);
    }
    private static Map<String,List<Value>> logicalRoles(R8ServiceDomain.Binding binding,Map<String,List<Value>> original){
        if(!binding.context().node().node().opId().equals("service.call"))return original;
        String kind=Json.text(binding.row().get("entry_kind"));if(!Set.of("DIRECT_SERVICE","DEDICATED_EXTERNAL_BOUNDARY").contains(kind))return original;
        List<Map<String,Object>> rows=Json.array(binding.row().get("logical_inputs")).stream().map(Json::object).toList();String primary=null;
        if(binding.authorityType()!=null)for(Map<String,Object> row:rows){String expression=String.valueOf(row.get("exact_type"));String role=String.valueOf(row.get("role"));if(expression.contains("capability_handle")||kind.equals("DEDICATED_EXTERNAL_BOUNDARY")&&role.equals("cap")){primary=role;break;}}
        if(binding.authorityType()!=null&&primary==null)throw failure("Exact direct service capability role unavailable");List<Value> supplied=original.getOrDefault("args",List.of());Map<String,List<Value>> logical=new LinkedHashMap<>(original);int cursor=0;
        for(int i=0;i<rows.size();i++){
            Map<String,Object> row=rows.get(i);String role=String.valueOf(row.get("role"));if(role.equals("effect")){logical.put(role,original.get("effect"));continue;}if(role.equals(primary)){logical.put(role,original.get("capability"));continue;}
            if("TYPED_ID_REF".equals(row.get("source")))continue;
            String card=Json.text(Json.object(row.get("cardinality")).get("kind"));int count;
            if(card.equals("ONE"))count=1;else if(card.equals("LIST")||card.equals("OPTION")){
                int later=0;for(int j=i+1;j<rows.size();j++){Map<String,Object> r=rows.get(j);String name=String.valueOf(r.get("role"));if(!name.equals("effect")&&!name.equals(primary)&&!"TYPED_ID_REF".equals(r.get("source"))&&"ONE".equals(Json.object(r.get("cardinality")).get("kind")))later++;}
                count=supplied.size()-cursor-later;if(card.equals("OPTION")&&count>1)throw failure("Generic service optional operand differs");
            }else throw failure("Exact service operand cardinality unavailable");if(count<0||cursor+count>supplied.size())throw failure("Generic service arguments omit direct logical input role");logical.put(role,List.copyOf(supplied.subList(cursor,cursor+count)));cursor+=count;
        }
        if(cursor!=supplied.size())throw failure("Generic service arguments exceed exact registered direct roles");return java.util.Collections.unmodifiableMap(logical);
    }
    private static Map<String,Object> openMode(String selected){Map<String,Object> policy=R8Product.current().linesAsset("DP10_FinalOpenedFileResult.jsonl").get(0);for(Object mode:Json.array(policy.get("modes"))){Map<String,Object> row=Json.object(mode);if(selected.equals(row.get("mode")))return row;}throw failure("Unknown exact file open mode");}
    enum Channel { GUARDED_BROKER, ACTUAL_EXISTING_BOUNDARY, GUARDED_MANAGED }
    record IssueSpec(String slot,Type type,R8CapabilityRuntime.IssuePlan plan){}
    record Admission(String operationId,String effectId,ContentRef authority,Channel channel,ContentRef actionPlan,
                     R8EffectRuntime.BrokerSession broker,List<CapabilityUse> uses,List<IssueSpec> issues){
        Admission {Objects.requireNonNull(operationId);Objects.requireNonNull(effectId);Objects.requireNonNull(authority);Objects.requireNonNull(channel);uses=List.copyOf(uses);issues=List.copyOf(issues);if(channel==Channel.GUARDED_BROKER&&(actionPlan==null||broker==null)||channel!=Channel.GUARDED_BROKER&&(actionPlan!=null||broker!=null))throw failure("Exact one actual effect settlement route required");}
    }
    /** Product-owned native/service, actor and boundary endpoint adapter. It supplies actual start/terminal evidence
     * from the frozen recipe and approved DP20 guard. It cannot select a new service or mint a result without observation. */
    interface Provider {
        Admission prepare(Step step,Scope scope,Plan plan,byte[] outgoing,ContentRef bufferPreflight);
        Observed invoke(Invocation invocation,StartReporter reporter);
        Observed provedUnstarted(Invocation invocation,R8EffectRuntime.BrokerEvent actual);
        ContentRef managedStart(Invocation invocation);
        Observed managedTerminal(Invocation invocation,Value result,ContentRef actualMemoryTransition);
        Observed managedFailure(Invocation invocation,Throwable actual);
        ContentRef proveUnstarted(Step step,Scope scope,Plan plan,Admission admission,Throwable actual);
        void verifyObserved(Invocation invocation,Observed actual);
    }
    @FunctionalInterface interface StartReporter {void observed(ContentRef actualStart);}
    final class Invocation {
        private final Step step;private final Scope scope;private final Plan plan;private final Admission admission;private final R8EffectRuntime.Transaction effect;
        private final List<R8CapabilityRuntime.Use> uses;private final Map<String,R8CapabilityRuntime.PendingIssue> pending;private final Map<String,Protected> issued=new LinkedHashMap<>();private final byte[] outgoing;
        private Invocation(Step step,Scope scope,Plan plan,Admission admission,R8EffectRuntime.Transaction effect,List<R8CapabilityRuntime.Use> uses,Map<String,R8CapabilityRuntime.PendingIssue> pending,byte[] outgoing){this.step=step;this.scope=scope;this.plan=plan;this.admission=admission;this.effect=effect;this.uses=List.copyOf(uses);this.pending=new LinkedHashMap<>(pending);this.outgoing=outgoing;}
        Step step(){return step;}Scope scope(){return scope;}Plan plan(){return plan;}Admission admission(){return admission;}R8EffectRuntime.Transaction effect(){return effect;}List<R8CapabilityRuntime.Use> uses(){return uses;}
        byte[] outgoing(){return outgoing==null?null:outgoing.clone();}
        Protected publishHandle(String slot,R8CapabilityRuntime.ActualHandle actual){R8CapabilityRuntime.PendingIssue reserved=pending.get(slot);if(reserved==null||issued.containsKey(slot))throw failure("No matching one-use pre-reserved service result handle");proof(actual.observation());Protected value=capabilities.publishIssue(reserved,actual);issued.put(slot,value);pending.remove(slot);return value;}
    }
    record Execution(Value result,R8EffectRuntime.Outcome effect,ContentRef actualServiceResult,ContentRef bufferTransition){}
    private static Set<String> strings(Object value){Set<String> out=new LinkedHashSet<>();for(Object item:Json.array(value))out.add(Json.text(item));return Set.copyOf(out);}
    private Set<String> requiredRights(Plan plan,R8CapabilityRuntime.HandleSnapshot handle,boolean primary){
        if(!primary){if(plan.serviceId().equals("condition.wait")&&handle.rights().kind().equals("MUTEX"))return Set.of("LOCK","UNLOCK");return Set.of();}
        Map<String,Object> contract=Json.object(plan.row().get("required_capability_scope"));if(plan.route()==Route.FILE_OPEN)return strings(openMode(plan.selector()).get("root_required_rights"));
        if(contract.get("right") instanceof String right){if(right.equals("WAIT_AND_ACTUAL_MUTEX_OWNER_LOCK_UNLOCK"))return Set.of("WAIT");if(right.equals("WRITE_OR_APPEND"))return handle.rights().rights().contains("APPEND")?Set.of("APPEND"):Set.of("WRITE");if(right.equals("EXACT")||right.startsWith("ADMITTED_"))return Set.of();
            Set<String> rights=new LinkedHashSet<>();rights.add(right);if(contract.get("additional_right") instanceof String extra&&Boolean.TRUE.equals(plan.attributes().get("volatile")))rights.add(extra);return Set.copyOf(rights);}
        if(contract.get("rights_class") instanceof String right)return Set.of(right);return Set.of();
    }
    private void validateUses(Plan plan,Admission admission){
        proof(admission.authority());Set<Protected> inputs=new LinkedHashSet<>();for(List<Value> list:plan.arguments().values())for(Value value:list)if(value instanceof Protected p&&value.type().kind()==TypeKind.CAPABILITY_HANDLE)inputs.add(p);
        Set<Protected> seen=new LinkedHashSet<>();String capRole=plan.binding().request().capabilityRole();Protected required=plan.binding().authorityType()==null?null:protectedValue(plan.one(capRole));
        for(CapabilityUse use:admission.uses()){if(!inputs.contains(use.handle())||!seen.add(use.handle()))throw failure("Actual capability use differs from admitted service operands");R8CapabilityRuntime.HandleSnapshot snapshot=capabilities.snapshot(use.handle());var request=use.request();
            if(!request.serviceId().equals(plan.serviceId())||!request.operationId().equals(admission.operationId())||!request.effectId().equals(admission.effectId())||!(request.requiredKind().equals(snapshot.rights().kind())||request.requiredKind().equals("FILE_OR_STREAM")&&Set.of("FILE","STREAM").contains(snapshot.rights().kind()))||!snapshot.rights().rights().containsAll(request.requiredRights()))throw failure("Actual service capability request has foreign scope or rights");
            if(!request.requiredRights().containsAll(requiredRights(plan,snapshot,use.handle()==required)))throw failure("Actual provider omitted mandatory service rights");proof(request.actualScopeProof());
        }
        if(required!=null&&!seen.contains(required)||plan.serviceId().equals("condition.wait")&&!seen.contains(protectedValue(plan.one("mutex"))))throw failure("Exact service authority operands lack actual reserved uses");
    }
    private Map<String,R8CapabilityRuntime.PendingIssue> reserveIssues(Step step,Scope scope,Plan plan,Admission admission){
        Type result=plan.shape().complete();Type selected=null;if(plan.route()==Route.FILE_OPEN)selected=R8ServiceValues.variantPayload(plan.shape().graph(),result,plan.selector());else if(result!=null&&result.kind()==TypeKind.CAPABILITY_HANDLE)selected=result;
        if(selected==null&&!admission.issues().isEmpty()||selected!=null&&(admission.issues().size()!=1||!admission.issues().get(0).type().equals(selected)))throw failure("Exact result handle issuance population differs");
        Map<String,R8CapabilityRuntime.PendingIssue> pending=new LinkedHashMap<>();for(IssueSpec issue:admission.issues()){if(!issue.plan().producerService().equals(plan.serviceId())||pending.containsKey(issue.slot()))throw failure("Actual result handle reservation differs from selected service");pending.put(issue.slot(),capabilities.reserveIssue(step,scope,issue.type(),issue.plan()));}return pending;
    }
    private void verifyPayload(Step step,Scope scope,Plan plan,Observed observed){
        R8ServiceValues.Payload payload=observed.payload();proof(payload.evidence());R8EffectRuntime.Terminal terminal=observed.terminal();proof(terminal.observation());proof(terminal.actualEffects());proof(terminal.actualResource());
        if(!payload.kind().name().equals(terminal.kind().name()))throw failure("Service typed payload branch differs from actual effect terminal");
        if(terminal.actualResult().present()&&!payload.evidence().equals(terminal.actualResult())||!terminal.actualResult().present()&&!payload.evidence().equals(terminal.observation()))throw failure("Typed service payload is not bound to actual result observation");
        if(payload.observation()!=null){proof(payload.observation().evidence());if(!payload.observation().eventSequence().equals(BigInteger.valueOf(step.admissionOrdinal)))throw failure("Typed observation event_sequence differs from actual semantic effect event");}
        if(payload.kind()==R8ServiceValues.Kind.COMPLETED)R8ServiceValues.match(plan.shape().complete(),payload.value());else if(payload.kind()==R8ServiceValues.Kind.PARTIAL)R8ServiceValues.match(plan.shape().partial(),payload.value());
        if(payload.error()!=null){R8ServiceValues.match(plan.shape().error(),payload.error());verifyServiceError(plan,payload.error());}
        if(payload.value()!=null)R8ServiceValues.verify(payload.value(),memory,checkpoint);if(payload.error()!=null)R8ServiceValues.verify(payload.error(),memory,checkpoint);
        Value value=payload.value();Graph graph=plan.shape().graph();boolean completed=payload.kind()==R8ServiceValues.Kind.COMPLETED;boolean partial=payload.kind()==R8ServiceValues.Kind.PARTIAL;
        if(plan.route()==Route.STREAM_READ||plan.route()==Route.STREAM_WRITE){
            BigInteger count=payload.observation()==null?null:payload.observation().actualCount();if(completed||partial){BigInteger actual=R8ServiceValues.unsigned(R8ServiceValues.field(value,"actual"));if(actual.compareTo(plan.requested())>0||count==null||!actual.equals(count))throw failure("Actual stream count exceeds request or differs from confirmed effect observation");
                Value progress=R8ServiceValues.field(value,"progress");if(!payload.observation().progress().name().equals(R8ServiceValues.active(progress)))throw failure("Typed stream progress differs from actual observation");Value error=R8ServiceValues.selected(R8ServiceValues.field(value,"error"));if(error!=null)verifyServiceError(plan,error);if(plan.route()==Route.STREAM_READ){R8ServiceValues.bool(R8ServiceValues.field(value,"eof"));R8ServiceValues.bool(R8ServiceValues.field(value,"temporary"));}}
            if(count!=null&&count.compareTo(plan.requested())>0)throw failure("Actual stream observation exceeds requested extent");
            if(plan.route()==Route.STREAM_READ){byte[] prefix=observed.receivePrefix();if(prefix!=null){proof(observed.receiveEvidence());if(count==null||!count.equals(BigInteger.valueOf(prefix.length)))throw failure("Confirmed receive bytes differ from actual bounded effect count");}else if((completed||partial)&&count!=null&&count.signum()!=0)throw failure("Known receive outcome lacks actual prefix bytes");}
            else if(observed.receivePrefix()!=null)throw failure("Write service cannot invent a receive prefix");
        }else if(observed.receivePrefix()!=null)throw failure("Unrelated service cannot write a stream receive buffer");
        if(completed||partial)switch(plan.route()){
            case FILE_OPEN->{if(completed){if(!R8ServiceValues.active(value).equals(plan.selector()))throw failure("OpenedFile tag differs from actual selected mode");Protected file=protectedValue(R8ServiceValues.selected(value));var actual=capabilities.snapshot(file);Map<String,Object> mode=openMode(plan.selector());if(!actual.rights().kind().equals("FILE")||!actual.rights().rights().containsAll(strings(mode.get("minimum_file_rights")))||!strings(mode.get("maximum_file_rights")).containsAll(actual.rights().rights()))throw failure("Actual open handle rights differ from exact permitted mode");}}
            case STREAM_FLUSH->{if(completed&&!"OCCURRED".equals(R8ServiceValues.active(R8ServiceValues.field(value,"flush_completed"))))throw failure("Flush completion lacks actual confirmed effect");}
            case HANDLE_CLOSE->{if(completed&&!"OCCURRED".equals(R8ServiceValues.active(R8ServiceValues.field(value,"close_completed"))))throw failure("Handle close result lacks actual confirmed closure");}
            case FILE_DELETE->{if(completed&&!"OCCURRED".equals(R8ServiceValues.active(R8ServiceValues.field(value,"removed"))))throw failure("File deletion completion lacks actual exact removed identity");}
            case ENVIRONMENT->{if(completed){String member=R8ServiceValues.active(value);if(!Set.of("ABSENT","PRESENT").contains(member)||member.equals("PRESENT")&&!(R8ServiceValues.selected(value) instanceof R8LogicalValue.Bytes))throw failure("Environment presence/bytes result differs");}}
            case PROCESS_INFO->{if(!R8ServiceValues.active(value).equals(plan.selector()))throw failure("ProcessInfo typed result alternative differs from actual selector");if(partial&&plan.selector().equals("IDENTITY"))throw failure("Identity selector has no admitted partial payload");}
            case TIME->{if(completed){if(!R8ServiceValues.active(value).equals(plan.selector()))throw failure("Time result clock differs from actual selector");Value time=R8ServiceValues.selected(value);if(!"NANOSECOND".equals(R8ServiceValues.active(R8ServiceValues.field(time,"unit"))))throw failure("Time unit differs from exact clock contract");if(plan.selector().equals("UTC_REALTIME")){Value nano=R8ServiceValues.field(time,"nanoseconds");if(!(nano instanceof R8LogicalValue.Numeric numeric)||!(numeric.value() instanceof R8NumericValue.Scalar scalar)||scalar.unsigned().compareTo(BigInteger.valueOf(1_000_000_000L))>=0)throw failure("UTC nanoseconds outside canonical range");}}}
            case RANDOM->{BigInteger bytes=BigInteger.valueOf(bytes(value).byteLength());if(bytes.compareTo(plan.requested())>0||completed&&!bytes.equals(plan.requested())||payload.observation().actualCount()==null||!bytes.equals(payload.observation().actualCount()))throw failure("Actual random prefix/result length differs from confirmed bytes");}
            case NETWORK->{BigInteger n=BigInteger.valueOf(bytes(R8ServiceValues.field(value,"received")).byteLength());if(!n.equals(R8ServiceValues.unsigned(R8ServiceValues.field(value,"actual_len")))||payload.observation().actualCount()!=null&&!n.equals(payload.observation().actualCount()))throw failure("Network response bytes/count differ from actual observation");bounded(n,"network_in_bytes");}
            case PROCESS_SPAWN->{if(completed&&!capabilities.snapshot(protectedValue(value)).rights().kind().equals("PROCESS"))throw failure("Actual process spawn result is not registered process owner");}
            case MANAGED_ALLOC->{if(completed){var actual=memory.snapshotReference(protectedValue(value));if(actual.offset().signum()!=0||actual.bounds().lower().signum()!=0||!actual.bounds().upper().equals(plan.requested())||!actual.live())throw failure("Actual managed allocation extent/base differs");}}
            case THREAD_IDENTITY->{if(completed&&(!textString(R8ServiceValues.field(value,"run_id")).equals(store.identity().runId())||!textString(R8ServiceValues.field(value,"actor_id")).matches("[1-9][0-9]*")||R8ServiceValues.unsigned(R8ServiceValues.field(value,"generation")).signum()<=0))throw failure("Actual native worker identity is invalid");}
            case OWNER_RECIPIENT->{if(completed&&(!textString(R8ServiceValues.field(value,"run_id")).equals(store.identity().runId())||R8ServiceValues.unsigned(R8ServiceValues.field(value,"generation")).signum()==0))throw failure("Owner recipient identity differs from actual run generation");}
            default->{ }
        }
    }
    private void verifyServiceError(Plan plan,Value value){
        Graph graph=plan.shape().graph();String serviceError=R8ResultTypes.helperId("ServiceError",List.of());if(!value.type().id().equals(serviceError))return;
        String code=textString(R8ServiceValues.field(value,"code"));Value nativeValue=R8ServiceValues.selected(R8ServiceValues.field(value,"native_code"));String nativeCode=nativeValue==null?null:textString(nativeValue);
        Value expected=R8ServiceValues.error(graph,plan.serviceId(),value.type(),code,nativeCode,checkpoint);if(!expected.equals(value))throw failure("Actual ServiceError category/code differs from selected registered diagnostic");
    }
    private void settleIssues(Invocation invocation,Observed observed){
        var kind=observed.payload().kind();if(kind==R8ServiceValues.Kind.COMPLETED){
            if(!invocation.pending.isEmpty())throw failure("Actual completed service omitted required pre-reserved result handle");
            if(!invocation.issued.isEmpty()){Value value=observed.payload().value();if(invocation.plan.route()==Route.FILE_OPEN)value=R8ServiceValues.selected(value);if(invocation.issued.size()!=1||invocation.issued.values().iterator().next()!=value)throw failure("Service result handle is not the actual pre-reserved published identity");}
        }else{
            if(!invocation.issued.isEmpty())throw failure("Incomplete service outcome cannot expose a published normal handle");
            for(var item:invocation.pending.values())if(kind==R8ServiceValues.Kind.UNKNOWN)capabilities.unknownIssue(item,proof(observed.terminal().observation()));else capabilities.cancelIssue(item,proof(observed.unusedIssueEvidence()));invocation.pending.clear();
        }
    }
    private static R8GuardChannel.Effect brokerTerminal(R8ServiceValues.Kind kind){return switch(kind){case COMPLETED,KNOWN_ERROR->R8GuardChannel.Effect.COMPLETED;case PARTIAL->R8GuardChannel.Effect.PARTIAL;case NOT_STARTED->R8GuardChannel.Effect.PROVED_UNSTARTED;case UNKNOWN->R8GuardChannel.Effect.UNKNOWN;};}
    Execution execute(Step step,Scope scope,Plan plan,Provider provider,long deadline){
        Objects.requireNonNull(provider);if(step==null||scope==null||!step.actor.equals(scope.actor())||step.observation()!=R8ManagedMeter.Observation.ADMITTED||!step.site.node().equals(plan.binding().context().node().node().id()))throw failure("Actual service plan/semantic occurrence differs");
        R8MemoryState.Transaction bufferTx=null;R8EffectRuntime.Transaction effect=null;Admission admission=null;Invocation invocation=null;List<R8CapabilityRuntime.Use> uses=new ArrayList<>();Map<String,R8CapabilityRuntime.PendingIssue> pending=new LinkedHashMap<>();byte[] outgoing=null;boolean settled=false;ContentRef bufferTransition=ContentRef.notCreated("No guarded service buffer");
        try{
            checkpoint.check();ContentRef preflight=ContentRef.notCreated("No guarded buffer");if(plan.buffer()!=null){Buffer b=plan.buffer();bufferTx=memory.guardAll(step,scope,List.of(new R8MemoryState.AccessRequest(b.reference(),BigInteger.ZERO,b.length(),null,List.of(),b.readInto()?R8MemoryState.AccessMode.WRITE:R8MemoryState.AccessMode.READ,!b.readInto())));preflight=bufferTx.preflightEvidence();if(b.readInto())bufferTx.requireSafeBytePrefixDestination(0);else outgoing=bufferTx.read(0).bytes();}
            else if(plan.serviceId().equals("io.console.write"))outgoing=bytes(plan.one("data")).bytes();
            admission=provider.prepare(step,scope,plan,outgoing,preflight);if(admission==null)throw unavailable("Actual guarded service endpoint admission unavailable");validateUses(plan,admission);
            if(admission.channel()==Channel.GUARDED_MANAGED&&!Set.of(Route.MANAGED_ALLOC,Route.MANAGED_RELEASE).contains(plan.route())||Set.of(Route.MANAGED_ALLOC,Route.MANAGED_RELEASE).contains(plan.route())&&admission.channel()!=Channel.GUARDED_MANAGED)throw failure("Managed allocation/release must use exact managed state transition route");
            if(admission.channel()==Channel.ACTUAL_EXISTING_BOUNDARY&&!Set.of(Route.ACTOR,Route.SYNC,Route.TLS,Route.EXTERNAL_MEMORY,Route.THREAD_IDENTITY,Route.OWNER_RECIPIENT).contains(plan.route()))throw failure("Standard external service requires actual DP20 broker route");
            for(CapabilityUse cap:admission.uses())uses.add(capabilities.reserveUse(step,scope,cap.handle(),cap.request()));pending.putAll(reserveIssues(step,scope,plan,admission));
            R8EffectRuntime.Request request=R8EffectRuntime.Request.fromBinding(step,scope,protectedValue(plan.one("effect")),admission.operationId(),admission.effectId(),plan.binding(),plan.inputEvidence(),admission.authority(),uses);
            effect=effects.begin(request);invocation=new Invocation(step,scope,plan,admission,effect,uses,pending,outgoing);Observed observed;
            if(admission.channel()==Channel.GUARDED_BROKER){
                effects.reserve(effect,admission.broker(),proof(admission.actionPlan()),deadline);R8EffectRuntime.BrokerEvent started=effects.start(effect,deadline);R8EffectRuntime.Transaction exactEffect=effect;
                if(started.effect()==R8GuardChannel.Effect.PROVED_UNSTARTED)observed=provider.provedUnstarted(invocation,started);
                else if(started.effect()==R8GuardChannel.Effect.UNKNOWN)throw unavailable("Actual broker start state unresolved");
                else observed=provider.invoke(invocation,actualStart->{if(exactEffect.started())throw failure("Service endpoint started more than once");effects.report(exactEffect,proof(actualStart),R8GuardChannel.Effect.START_OBSERVED,deadline);});
            }else if(admission.channel()==Channel.GUARDED_MANAGED){
                ContentRef managedStart=proof(provider.managedStart(invocation));
                try{Value logical=null;if(plan.route()==Route.MANAGED_ALLOC){BigInteger alignment=R8ServiceValues.unsigned(plan.list("args").get(1));logical=memory.allocate(step,scope,plan.shape().complete(),plan.requested(),alignment,R8MemoryState.AllocationKind.HEAP,false);}else memory.free(step,scope,protectedValue(plan.list("args").get(0)));
                    ContentRef terminal=memory.directReceipt(step).terminal();observed=provider.managedTerminal(invocation,logical,terminal);
                }catch(RuntimeException known){observed=provider.managedFailure(invocation,known);if(observed==null)throw known;}
                if(observed.terminal().start()==R8EffectRuntime.Start.STARTED)effects.observeDedicatedStart(effect,managedStart);
            }else{
                R8EffectRuntime.Transaction exactEffect=effect;
                observed=provider.invoke(invocation,actualStart->effects.observeDedicatedStart(exactEffect,proof(actualStart)));
            }
            if(observed==null)throw unavailable("Actual service terminal is not available");provider.verifyObserved(invocation,observed);verifyPayload(step,scope,plan,observed);settleIssues(invocation,observed);
            if(bufferTx!=null){if(plan.buffer().readInto()&&observed.receivePrefix()!=null)bufferTx.stageObservedBytePrefix(0,observed.receivePrefix(),proof(observed.receiveEvidence()));bufferTransition=bufferTx.commit().terminal();}
            R8EffectRuntime.Outcome outcome;if(admission.channel()==Channel.GUARDED_BROKER){
                R8GuardChannel.Effect actualTerminal=brokerTerminal(observed.payload().kind());if(effect.latest().effect()!=actualTerminal)effects.report(effect,proof(observed.eventRef()),actualTerminal,deadline);
                outcome=effects.finish(effect,observed.terminal(),proof(observed.settlementRef()),deadline);
            }else outcome=effects.finishObserved(effect,observed.terminal(),proof(observed.settlementRef()));settled=true;
            R8ServiceValues.Payload payload=observed.payload();if(outcome.kind()==R8EffectRuntime.Kind.UNKNOWN&&payload.kind()!=R8ServiceValues.Kind.UNKNOWN)payload=unknownPayload(step,outcome);
            if(!outcome.kind().name().equals(payload.kind().name()))throw failure("Actual settlement branch differs from typed service result");
            Value result=R8ServiceValues.make(plan.shape(),payload,outcome.token(),memory,store,checkpoint);return new Execution(result,outcome,payload.evidence(),bufferTransition);
        }catch(RuntimeException|OutOfMemoryError failure){
            if(settled)throw failure;
            if(effect==null){if(admission!=null){ContentRef unused=proof(provider.proveUnstarted(step,scope,plan,admission,failure));for(var issue:pending.values())capabilities.cancelIssue(issue,unused);for(var use:uses)if(capabilities.pending(use))capabilities.settle(use,R8CapabilityRuntime.Disposition.PROVED_UNSTARTED,null,unused);}throw failure;}
            R8EffectRuntime.Outcome outcome=effects.unknown(effect,failure);if(invocation!=null)for(var issue:invocation.pending.values())capabilities.unknownIssue(issue,outcome.observation());
            R8ServiceValues.Payload unknown=unknownPayload(step,outcome);Value result=R8ServiceValues.make(plan.shape(),unknown,null,memory,store,checkpoint);return new Execution(result,outcome,unknown.evidence(),bufferTransition);
        }finally{if(bufferTx!=null)bufferTx.close();}
    }
    private R8ServiceValues.Payload unknownPayload(Step step,R8EffectRuntime.Outcome actual){
        if(actual.kind()!=R8EffectRuntime.Kind.UNKNOWN||actual.token()!=null)throw failure("Actual unresolved effect terminal required");ContentRef evidence=proof(actual.observation());
        return new R8ServiceValues.Payload(R8ServiceValues.Kind.UNKNOWN,null,null,new R8ServiceValues.Observation(BigInteger.valueOf(step.admissionOrdinal),R8ServiceValues.Observed.UNKNOWN,R8ServiceValues.Progress.UNKNOWN,null,evidence),evidence);
    }
}
