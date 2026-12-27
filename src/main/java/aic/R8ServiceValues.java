package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8LogicalValue.Value;
import aic.R8LogicalValue.Protected;
import aic.R8TypedCore.Component;
import aic.R8TypedCore.Graph;
import aic.R8TypedCore.Type;
import aic.R8TypedCore.TypeKind;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/** D10 exact nominal service payloads. No result or continuation is inferred from an unobserved effect. */
final class R8ServiceValues {
    private R8ServiceValues(){}
    enum Kind { COMPLETED,KNOWN_ERROR,PARTIAL,NOT_STARTED,UNKNOWN }
    enum Observed { NOT_OCCURRED,OCCURRED,UNKNOWN }
    enum Progress { NONE,ACTUAL_PREFIX,COMPLETE,PARTIAL_STATE,UNKNOWN }
    record Observation(BigInteger eventSequence,Observed state,Progress progress,BigInteger actualCount,ContentRef evidence){
        Observation{if(!R8LogicalValue.isU64(eventSequence)||actualCount!=null&&!R8LogicalValue.isU64(actualCount)||evidence==null||!evidence.present())throw defect("Actual effect observation is incomplete");Objects.requireNonNull(state);Objects.requireNonNull(progress);}
    }
    record Payload(Kind kind,Value value,Value error,Observation observation,ContentRef evidence){
        Payload{
            Objects.requireNonNull(kind);if(evidence==null||!evidence.present())throw defect("Actual service result evidence missing");
            switch(kind){
                case COMPLETED->{if(error!=null||observation==null||observation.state()==Observed.UNKNOWN||observation.progress()==Progress.UNKNOWN)throw defect("Completed service result cannot contain uncertain effect or known-error carrier");}
                case KNOWN_ERROR->{if(value!=null||error==null||observation==null||observation.state()==Observed.UNKNOWN||observation.progress()==Progress.UNKNOWN)throw defect("Known error lacks exact known error/observation");}
                case PARTIAL->{if(value==null||observation==null||observation.state()==Observed.UNKNOWN||!Set.of(Progress.ACTUAL_PREFIX,Progress.PARTIAL_STATE).contains(observation.progress()))throw defect("Actual partial result needs known exact partial/progress evidence");}
                case NOT_STARTED->{if(value!=null||error==null||observation!=null&&observation.state()!=Observed.NOT_OCCURRED)throw defect("A not-started result has no observed effect value");}
                case UNKNOWN->{if(value!=null||error!=null||observation==null||observation.state()!=Observed.UNKNOWN)throw defect("Unknown effect cannot carry a guessed value or error");}
            }
        }
    }
    record Shape(Graph graph,Type carrier,Type complete,Type error,Type partial,String domain,Type effectValue,Type continuation){
        Shape{Objects.requireNonNull(graph);Objects.requireNonNull(carrier);Objects.requireNonNull(error);Objects.requireNonNull(partial);Objects.requireNonNull(domain);}
    }
    static Shape shape(Graph graph,Type result,String t,String e,String p,String d,R8SymbolJson.Checkpoint checkpoint){
        R8ResultTypes registry=new R8ResultTypes(graph,null,checkpoint);Type exact=registry.instantiate("EffectOutcome",List.of(t,e,p,d));
        if(!exact.equals(result)||result.kind()!=TypeKind.TUPLE||result.components().size()!=2)throw defect("Service result differs from exact admitted EffectOutcome<T,E,P,D>");
        Type complete=t.equals("void")?null:type(graph,t);return new Shape(graph,result,complete,type(graph,e),type(graph,p),d,component(graph,result,"outcome"),component(graph,result,"continuation"));
    }
    static Value make(Shape shape,Payload payload,Protected token,R8LogicalValue.IdentityAuthority authority,R8EvidenceStore store,R8SymbolJson.Checkpoint checkpoint){
        store.verifyPresent(payload.evidence());if(payload.observation()!=null)store.verifyPresent(payload.observation().evidence());
        Graph graph=shape.graph();Type variant=shape.effectValue();Value active;
        switch(payload.kind()){
            case COMPLETED->{match(shape.complete(),payload.value());active=alternative(graph,variant,"COMPLETED",payload.value());}
            case KNOWN_ERROR->{match(shape.error(),payload.error());Type body=variantPayload(graph,variant,"KNOWN_ERROR");Value observed=observation(graph,component(graph,body,"observation"),payload.observation());active=alternative(graph,variant,"KNOWN_ERROR",record(graph,body,Map.of("error",payload.error(),"observation",observed)));}
            case PARTIAL->{match(shape.partial(),payload.value());if(payload.error()!=null)match(shape.error(),payload.error());Type body=variantPayload(graph,variant,"PARTIAL");Value observed=observation(graph,component(graph,body,"observation"),payload.observation());active=alternative(graph,variant,"PARTIAL",record(graph,body,Map.of("observed",payload.value(),"error",option(graph,component(graph,body,"error"),payload.error()),"observation",observed)));}
            case NOT_STARTED->{match(shape.error(),payload.error());active=alternative(graph,variant,"NOT_STARTED",payload.error());}
            case UNKNOWN->{if(token!=null)throw defect("Unknown effect cannot carry a live successor token");active=alternative(graph,variant,"UNKNOWN",observation(graph,variantPayload(graph,variant,"UNKNOWN"),payload.observation()));}
            default->throw defect("Unknown service outcome branch");
        }
        Value continuation;if(token==null)continuation=alternative(graph,shape.continuation(),"CLOSED",null);
        else{Type expected=variantPayload(graph,shape.continuation(),"AVAILABLE");match(expected,token);if(token.type().kind()!=TypeKind.EFFECT_TOKEN||!token.type().field("effect_domain").equals(shape.domain()))throw defect("Continuation token exact admitted domain differs");verify(token,authority,checkpoint);continuation=alternative(graph,shape.continuation(),"AVAILABLE",token);}
        Value result=R8LogicalValue.sequence(graph,shape.carrier(),List.of(active,continuation));verify(result,authority,checkpoint);return result;
    }
    static Value observation(Graph graph,Type type,Observation actual){
        if(actual==null)throw defect("Missing actual service event observation");return record(graph,type,Map.of(
                "event_sequence",integer(graph,component(graph,type,"event_sequence"),actual.eventSequence()),
                "observed_state",alternative(graph,component(graph,type,"observed_state"),actual.state().name(),null),
                "progress",alternative(graph,component(graph,type,"progress"),actual.progress().name(),null),
                "actual_count",option(graph,component(graph,type,"actual_count"),actual.actualCount()==null?null:integer(graph,variantPayload(graph,component(graph,type,"actual_count"),"SOME"),actual.actualCount()))));
    }
    static Value error(Graph graph,String serviceId,Type type,String code,String actualPublicNativeCode,R8SymbolJson.Checkpoint checkpoint){
        Type service=new R8ResultTypes(graph,null,checkpoint).instantiate("ServiceError",List.of());if(!type.equals(service))throw defect("Exact ServiceError TypeRef required");
        Map<String,Object> selected=null;for(Map<String,Object> row:R8Product.current().linesAsset("DP10_FinalServiceErrorRegistry.jsonl")){checkpoint.check();if(code.equals(row.get("code"))&&Json.array(row.get("permitted_service_ids")).contains(serviceId)){if(selected!=null)throw defect("Duplicate registered service error code");selected=row;}}
        if(selected==null)throw defect("Error code not admitted for actual selected service: "+serviceId);
        Type nativeOption=component(graph,type,"native_code");Value nativeCode=actualPublicNativeCode==null?null:text(variantPayload(graph,nativeOption,"SOME"),actualPublicNativeCode,checkpoint);
        return record(graph,type,Map.of("category",alternative(graph,component(graph,type,"category"),Json.text(selected.get("category")),null),"code",text(component(graph,type,"code"),code,checkpoint),"native_code",option(graph,nativeOption,nativeCode)));
    }
    static Value foreignError(Graph graph,Type type,String member,R8SymbolJson.Checkpoint checkpoint){Type exact=new R8ResultTypes(graph,null,checkpoint).instantiate("ForeignError",List.of());match(exact,type);return alternative(graph,type,member,null);}
    static Type type(Graph graph,String id){Type t=graph.types().get(id);if(t==null||t.isVoid())throw defect("Exact nonvoid service TypeRef unavailable: "+id);return t;}
    static Type component(Graph graph,Type type,String id){Component found=R8LogicalValue.member(type,id);return found.typeId()==null?null:type(graph,found.typeId());}
    static Type variantPayload(Graph graph,Type type,String member){if(type==null||type.kind()!=TypeKind.VARIANT)throw defect("Exact typed variant required");return component(graph,type,member);}
    static Value record(Graph graph,Type type,Map<String,Value> values){
        if(type==null||type.kind()!=TypeKind.RECORD&&type.kind()!=TypeKind.TUPLE||values.size()!=type.components().size())throw defect("Exact service record/tuple field population required");List<Value> ordered=new ArrayList<>();
        for(Component field:type.components()){Value value=values.get(field.id());match(type(graph,field.typeId()),value);ordered.add(value);}return R8LogicalValue.sequence(graph,type,ordered);
    }
    static Value field(Value value,String id){if(!(value instanceof R8LogicalValue.Sequence sequence))throw defect("Exact logical record/tuple required");return sequence.values().get(R8LogicalValue.componentIndex(sequence.type(),id));}
    static Value alternative(Graph graph,Type type,String member,Value payload){if(type==null||type.kind()!=TypeKind.VARIANT)throw defect("Exact nominal variant required");Component choice=R8LogicalValue.member(type,member);match(choice.typeId()==null?null:type(graph,choice.typeId()),payload);return R8LogicalValue.variant(graph,type,choice.tag(),payload);}
    static String active(Value value){if(!(value instanceof R8LogicalValue.Variant variant))throw defect("Actual typed variant required");return R8LogicalValue.alternative(variant.type(),variant.tag()).id();}
    static Value selected(Value value){if(!(value instanceof R8LogicalValue.Variant variant))throw defect("Actual typed variant required");return variant.payload();}
    static Value option(Graph graph,Type type,Value value){return alternative(graph,type,value==null?"NONE":"SOME",value);}
    static Value integer(Graph graph,Type type,BigInteger value){if(type==null||type.kind()!=TypeKind.INT)throw defect("Exact integer result required");R8NumericValue.ScalarType scalar=R8NumericValue.ScalarType.of(type.id());if(value.compareTo(scalar.min())<0||value.compareTo(scalar.max())>0)throw defect("Actual integer exceeds declared result width");return R8LogicalValue.numeric(graph,type,R8NumericValue.Scalar.fromInteger(scalar,value));}
    static Value bool(Graph graph,Type type,boolean value){return R8LogicalValue.numeric(graph,type,R8NumericValue.Scalar.bool(value));}
    static BigInteger unsigned(Value value){if(!(value instanceof R8LogicalValue.Numeric n)||!(n.value() instanceof R8NumericValue.Scalar s)||!s.type().id().equals("u64"))throw defect("Exact u64 service operand required");return s.unsigned();}
    static boolean bool(Value value){if(!(value instanceof R8LogicalValue.Numeric n)||!(n.value() instanceof R8NumericValue.Scalar s)||!s.type().id().equals("bool"))throw defect("Exact boolean service field required");return s.booleanValue();}
    static Value text(Type type,String text,R8SymbolJson.Checkpoint checkpoint){byte[] utf8=text.getBytes(StandardCharsets.UTF_8);if(!new String(utf8,StandardCharsets.UTF_8).equals(text))throw defect("Actual public service text contains invalid Unicode");return R8LogicalValue.text(type,utf8,checkpoint);}
    static void match(Type type,Value value){if(type==null?value!=null:value==null||!type.equals(value.type()))throw defect("Actual typed service payload differs from selected exact TypeRef");}
    private static void match(Type a,Type b){if(a==null||!a.equals(b))throw defect("Exact nominal service TypeRef differs");}
    static void verify(Value root,R8LogicalValue.IdentityAuthority authority,R8SymbolJson.Checkpoint checkpoint){
        if(root==null)return;ArrayDeque<Value> pending=new ArrayDeque<>();pending.push(root);
        while(!pending.isEmpty()){
            checkpoint.check();Value current=pending.pop();if(current instanceof Protected p){if(authority==null)throw defect("Protected value requires actual identity registry");authority.verifyCurrent(p.type(),p.identity());}
            else if(current instanceof R8LogicalValue.SymbolicAddress)throw defect("Unresolved compile-side address is not actual service result");
            else if(current instanceof R8LogicalValue.Sequence seq)for(Value value:seq.values())pending.push(value);
            else if(current instanceof R8LogicalValue.Union union)pending.push(union.payload());else if(current instanceof R8LogicalValue.Variant variant&&variant.payload()!=null)pending.push(variant.payload());
        }
    }
    private static AicException defect(String message){return new AicException("E_TYPE",message);}
}
