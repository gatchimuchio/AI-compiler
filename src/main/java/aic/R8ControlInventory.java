package aic;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;

/** Exact guard metrics derived from the adopted 52-field resource profile. */
final class R8ControlInventory {
    private static final String MEASURED="OS_ENFORCED_MEASURED",LOGICAL="LOGICAL_PRE_ADMISSION";
    private static final String MEASURE_CONTROL="DP20-REVISED-MONITOR-PARAMETERS";
    private static final String DOMAIN="DP20-REVISED-DOMAIN-METRICS",LAYERS="DP20-REVISED-LAYERS";
    private static final String IO="G20-COUNTED-IO",GRAPH="G20-LOGICAL",MODEL="G20-NET-LEDGER",ACTORS="G20-NATIVE-CONCURRENT";
    private static final Set<String> GRAPH_FIELDS=Set.of("record_count","parse_depth","max_identifiers","max_modules","max_functions",
            "max_blocks","max_nodes","max_constants","max_types");
    private static final Set<String> MODEL_FIELDS=Set.of("model_logical_attempts","model_physical_requests","model_input_tokens",
            "model_output_tokens","model_wall_time","network_in_bytes","network_out_bytes","network_request_count");
    private static final Set<String> IO_FIELDS=Set.of("aggregate_input_bytes","per_file_bytes","artifact_bytes","total_artifact_bytes",
            "stdout_bytes","stderr_bytes","io_bytes","filesystem_write_bytes","per_path_file_count","total_file_count");

    record Definition(String id,String traceControl,String field,String layer,String metric,String scope,long limit,String unit,
                      String mode,String mechanism) {
        Definition {
            if(limit<0||!id.startsWith(traceControl+"#"))throw invalid("Invalid resource control identity or bound");
        }
        R8GuardEvidence.ControlRequirement bind(String operationId,R8GuardEvidence.ActualControl actual){
            return new R8GuardEvidence.ControlRequirement(id,List.of(field),layer,operationId,metric,scope,limit,unit,mode,mechanism,actual);
        }
    }
    /** Required resource fields for the actual admitted stage population, shared with the publication gate. */
    static Set<String> requiredFields(Set<R8Product.Stage> stages){
        Set<String> fields=new HashSet<>(Set.of("id","version","approval_ref","allowed_ops","filesystem_roots","authorization_expiry",
                "aggregate_stage_budgets","process_tree_limit","child_count","compile_cpu_time","compile_peak_memory","compile_wall_time",
                "aggregate_input_bytes","per_file_bytes","stream_seekability_and_byte_cap","artifact_bytes","total_artifact_bytes",
                "filesystem_write_bytes","per_path_file_count","total_file_count","stdout_bytes","stderr_bytes","io_bytes","commit_start_deadline"));
        if(!java.util.Collections.disjoint(stages,Set.of(R8Product.Stage.PARSE_VALIDATE,R8Product.Stage.EDIT_CHECK,R8Product.Stage.LOWER,R8Product.Stage.ENCODE,R8Product.Stage.OBJECT_WRITE)))
            fields.addAll(GRAPH_FIELDS);
        if(!java.util.Collections.disjoint(stages,Set.of(R8Product.Stage.MODEL_PREPARE,R8Product.Stage.MODEL_INVOKE,R8Product.Stage.EXTRACT))){
            fields.addAll(MODEL_FIELDS);fields.add("model_cost");
        }
        if(stages.contains(R8Product.Stage.EXECUTE))fields.addAll(Set.of("native_cpu_time","native_memory","native_wall_time","native_steps",
                "native_heap","native_stack_depth","native_threads"));
        if(!stages.isEmpty())fields.addAll(Set.of("per_stage_cpu","per_stage_memory","per_stage_wall"));
        return Set.copyOf(fields);
    }
    private final List<Definition> definitions;
    private final Set<String> absentFields;

    private R8ControlInventory(List<Definition> definitions,Set<String> absent) {
        this.definitions=List.copyOf(definitions);absentFields=Set.copyOf(absent);
    }
    List<Definition> definitions(){return definitions;}
    Set<String> absentFields(){return absentFields;}
    Set<String> ids(){var ids=new HashSet<String>();for(Definition d:definitions)ids.add(d.id());return Set.copyOf(ids);}

    /** Required field/stage scope comes from the already validated operation
     * plan. An unavailable required limit cannot be replaced by an exemption. */
    void requireScope(Set<String> requiredFields,Set<R8Product.Stage> requiredStages){
        if(!requiredFields.containsAll(Set.of("id","version","approval_ref","allowed_ops","filesystem_roots",
                "authorization_expiry","process_tree_limit","child_count","aggregate_stage_budgets"))
                || !requiredStages.isEmpty()&&!requiredFields.containsAll(Set.of("per_stage_wall","per_stage_cpu","per_stage_memory")))
            throw invalid("Accepted resource scope omitted mandatory authority or stage controls");
        var available=new HashSet<String>();for(Definition d:definitions)available.add(d.field());
        if(!available.containsAll(requiredFields))throw invalid("Required resource field has no admitted limit");
        for(R8Product.Stage stage:requiredStages){
            for(String field:List.of("per_stage_wall","per_stage_cpu","per_stage_memory"))
                if(definitions.stream().noneMatch(d->d.field().equals(field)&&d.scope().equals("STAGE:"+stage.name())))
                    throw invalid("Required stage resource control unavailable: "+stage.name()+"/"+field);
        }
    }

    List<R8GuardEvidence.ControlRequirement> bind(String operationId,Function<Definition,R8GuardEvidence.ActualControl> actualProducer){
        if(operationId==null||operationId.isBlank())throw invalid("Exact guard operation identity required");
        var result=new ArrayList<R8GuardEvidence.ControlRequirement>();
        for(Definition definition:definitions){
            // Host measurement is bound to actual pre-release OS readback at ARM.
            R8GuardEvidence.ActualControl actual=MEASURED.equals(definition.mode())?null:actualProducer.apply(definition);
            result.add(definition.bind(operationId,actual));
        }
        return List.copyOf(result);
    }

    List<R8GuardEvidence.ControlRequirement> bindScope(String operationId,Set<String> requiredFields,
                                                        Set<R8Product.Stage> requiredStages,
                                                        Function<Definition,R8GuardEvidence.ActualControl> actualProducer){
        requireScope(requiredFields,requiredStages);
        if(operationId==null||operationId.isBlank())throw invalid("Exact guard operation identity required");
        var bound=new ArrayList<R8GuardEvidence.ControlRequirement>();
        for(Definition definition:definitions){
            if(!requiredFields.contains(definition.field()))continue;
            if(definition.scope().startsWith("STAGE:")&&!requiredStages.contains(R8Product.Stage.valueOf(definition.scope().substring(6))))continue;
            R8GuardEvidence.ActualControl actual=MEASURED.equals(definition.mode())?null:actualProducer.apply(definition);
            bound.add(definition.bind(operationId,actual));
        }
        return List.copyOf(bound);
    }

    static R8ControlInventory from(R8Policy.Grant grant) {
        R8Budget.Profile profile=grant.profile();
        Map<String,Set<String>> coverage=new HashMap<>();
        for(Map<String,Object> row:R8Product.current().linesAsset("DP20_Revised52FieldCoverage.jsonl")){
            String field=Json.text(row.get("field"));
            Set<String> refs=Set.copyOf(Json.array(row.get("current_control_refs")).stream().map(Json::text).toList());
            if(refs.isEmpty()||coverage.putIfAbsent(field,refs)!=null)throw invalid("Frozen 52-field control mapping differs");
        }
        if(coverage.size()!=52)throw invalid("Frozen resource field population differs");
        List<Definition> all=new ArrayList<>();
        for(Map.Entry<String,Long> entry:profile.numericLimits().entrySet()){
            String field=entry.getKey();long limit=entry.getValue();
            switch(field){
                case "compile_cpu_time" -> host(all,MEASURE_CONTROL,field,"cpu_total_ns","COMPILER",limit,"ms");
                case "compile_peak_memory" -> host(all,MEASURE_CONTROL,field,"rss_sum_bytes","COMPILER",limit,"bytes");
                case "native_cpu_time" -> host(all,MEASURE_CONTROL,field,"cpu_total_ns","NATIVE",limit,"ms");
                case "native_memory" -> host(all,MEASURE_CONTROL,field,"rss_sum_bytes","NATIVE",limit,"bytes");
                case "native_heap" -> logical(all,"G20-NATIVE-HEAP",field,"MANAGED_RUNTIME","NATIVE",limit,"bytes");
                case "native_stack_depth","native_threads" -> logical(all,"G20-NATIVE-STACK",field,"MANAGED_RUNTIME","NATIVE",limit,"count");
                case "native_steps" -> logical(all,"G20-NATIVE-STEPS",field,"MANAGED_RUNTIME","NATIVE",limit,"semantic_steps");
                case "process_tree_limit","child_count" -> logical(all,ACTORS,field,"COMPILER","WHOLE_RUN",limit,"count");
                case "compile_wall_time" -> logical(all,DOMAIN,field,"COMPILER","COMPILER",limit,"ms");
                case "native_wall_time" -> logical(all,DOMAIN,field,"MANAGED_RUNTIME","NATIVE",limit,"ms");
                case "commit_start_deadline" -> logical(all,"DP20-REVISED-PUBLISH-GATE",field,"COMPILER","WHOLE_RUN",limit,"ms");
                default -> {
                    if(GRAPH_FIELDS.contains(field))logical(all,GRAPH,field,"COMPILER","COMPILER",limit,"count");
                    else if(MODEL_FIELDS.contains(field))logical(all,MODEL,field,"COMPILER","MODEL",limit,field.endsWith("bytes")?"bytes":field.endsWith("time")?"ms":field.endsWith("tokens")?"tokens":"count");
                    else if(IO_FIELDS.contains(field))logical(all,IO,field,"COMPILER","WHOLE_RUN",limit,field.endsWith("bytes")?"bytes":"count");
                    else throw invalid("Unmapped adopted numeric resource field: "+field);
                }
            }
        }
        for(String field:List.of("id","version","approval_ref","allowed_ops","filesystem_roots"))
            logical(all,LAYERS,field,"COMPILER","GRANT",1,"exact_identity");
        logical(all,"DP20-REVISED-PUBLISH-GATE","authorization_expiry","COMPILER","GRANT",grant.expiry().toEpochMilli(),"epoch_ms");
        logical(all,IO,"stream_seekability_and_byte_cap","COMPILER","INPUT",profile.streamCap(),"bytes");
        logical(all,MODEL,"model_cost","COMPILER","MODEL",profile.modelCost().movePointRight(6).longValueExact(),"microUSD");
        var aggregate=profile.aggregateLimits();
        host(all,DOMAIN,"aggregate_stage_budgets","cpu_total_ns","WHOLE_RUN",aggregate.get("cpu_ms"),"ms");
        host(all,DOMAIN,"aggregate_stage_budgets","rss_sum_bytes","WHOLE_RUN",aggregate.get("memory_bytes"),"bytes");
        add(all,DOMAIN,"aggregate_stage_budgets","COMPILER","wall_ms","WHOLE_RUN",aggregate.get("wall_ms"),"ms",LOGICAL,"Monotonic whole-run deadline");
        add(all,DOMAIN,"aggregate_stage_budgets","COMPILER","artifact_bytes","WHOLE_RUN",aggregate.get("artifact_bytes"),"bytes",LOGICAL,"Exact private artifact reservation");
        for(String field:List.of("per_stage_wall","per_stage_cpu","per_stage_memory")){
            for(Map.Entry<String,Long> stage:profile.stageLimits(field).entrySet()){
                String scope="STAGE:"+stage.getKey();
                if(field.equals("per_stage_wall"))logical(all,DOMAIN,field,"COMPILER",scope,stage.getValue(),"ms");
                else host(all,MEASURE_CONTROL,field,field.endsWith("cpu")?"cpu_total_ns":"rss_sum_bytes",scope,stage.getValue(),field.endsWith("cpu")?"ms":"bytes");
            }
        }
        all.sort(java.util.Comparator.comparing(Definition::id));
        Set<String> ids=new HashSet<>(),fields=new HashSet<>();
        for(Definition d:all){
            Set<String> traces=coverage.get(d.field());
            if(traces==null||!traces.contains(d.traceControl())||!ids.add(d.id()))throw invalid("Derived guard metric does not match adopted coverage: "+d.id());
            fields.add(d.field());
        }
        Set<String> absent=new HashSet<>(coverage.keySet());absent.removeAll(fields);
        return new R8ControlInventory(all,absent);
    }

    private static void host(List<Definition> all,String trace,String field,String metric,String scope,long limit,String unit){
        add(all,trace,field,"HOST",metric,scope,limit,unit,MEASURED,"Actual host control readback and bounded independent OS measurement");
    }
    private static void logical(List<Definition> all,String trace,String field,String layer,String scope,long limit,String unit){
        add(all,trace,field,layer,field,scope,limit,unit,LOGICAL,"Actual typed admission, reservation and consumption producer");
    }
    private static void add(List<Definition> all,String trace,String field,String layer,String metric,String scope,long limit,String unit,String mode,String mechanism){
        String id=trace+"#"+field+"#"+scope+"#"+metric;
        all.add(new Definition(id,trace,field,layer,metric,scope,limit,unit,mode,mechanism));
    }
    private static AicException invalid(String reason){return new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
}
