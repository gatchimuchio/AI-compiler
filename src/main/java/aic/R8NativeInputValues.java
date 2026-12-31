package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8RequestOracle.Input;
import aic.R8RequestOracle.Readiness;
import aic.R8TypedCore.Function;
import aic.R8TypedCore.Graph;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.HashSet;
import java.util.Set;

/** Bind independently fixed input-bank literals to the actual accepted entry signature. */
final class R8NativeInputValues {
    private R8NativeInputValues(){}

    record EntryValue(R8LogicalValue.Value literal,R8NativeEntryInput.Source protectedSource,ContentRef sourceRef,ContentRef planRef){}
    static List<R8LogicalValue.Value> read(R8EvidenceStore store,Input input,Graph graph,Function function,
                                           R8Budget.Profile budget,R8SymbolJson.Checkpoint check){
        return readEntry(store,input,graph,function,budget,check).stream().map(value->{
            if(value.literal()==null)throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Independent external ABI consumer requires actual protected entry transport");
            return value.literal();
        }).toList();
    }

    static List<EntryValue> readEntry(R8EvidenceStore store,Input input,Graph graph,Function function,
                                      R8Budget.Profile budget,R8SymbolJson.Checkpoint check){
        check.check();store.checkpointGuarded();
        require(input!=null&&input.readiness()==Readiness.READY&&input.signatureProof()!=null,"Actual independently admitted input-bank entry required");
        require(graph.functions().get(function.id())==function&&input.entryId().equals(function.id()),"Selected input entry differs from actual accepted function");
        var proof=input.signatureProof();
        require(proof.check().state()==Readiness.READY&&proof.entryId().equals(input.entryId())&&proof.signatureRef().equals(input.signature()),"Actual input signature admission differs");
        store.verifyPresent(input.signature());store.verifyPresent(proof.canonicalRef());
        for(ContentRef ref:proof.check().evidence())store.verifyPresent(ref);
        Map<String,Object> canonical=store.readJson(proof.canonicalRef());
        require(canonical.equals(proof.canonicalSignature())&&canonical.equals(R8ForeignBinding.wire(function.signature().syntax())),"Independently declared signature differs from actual accepted entry signature");
        for(var declared:proof.typeDeclarations().entrySet()){
            check.check();var actual=graph.types().get(declared.getKey());require(actual!=null&&declared.getValue().equals(R8ForeignBinding.wire(actual.syntax())),"Actual accepted input/result type declaration differs from independent domain: "+declared.getKey());
        }
        for(var declared:proof.nestedSignatures().entrySet()){
            check.check();var actual=graph.signatures().get(declared.getKey());require(actual!=null&&declared.getValue().equals(R8ForeignBinding.wire(actual.syntax())),"Actual accepted nested signature differs from independent domain: "+declared.getKey());
        }
        require(input.arguments().size()==proof.actualArguments().size(),"Exact typed input argument population differs");
        ContentRef planRef=null;R8NativeEntryInput.Plan plan=null;
        if(R8NativeEntryInput.isPlan(input.initialState())){
            planRef=ContentRef.read(input.initialState().get("value"));store.verifyPresent(planRef);
            plan=R8NativeEntryInput.parsePlan(store.readJson(planRef));
        }else require(input.initialState().get("state").equals("NOT_APPLICABLE"),"Actual typed initial runtime state is unresolved");
        store.verifyPresent(input.origin());List<EntryValue> result=new ArrayList<>();
        List<R8NativeEntryInput.Binding> bindings=new ArrayList<>();Set<String> domains=new HashSet<>();
        long maximum=Math.min(budget.cap("per_file_bytes"),budget.streamCap());
        for(int i=0;i<input.arguments().size();i++){
            check.check();Map<String,Object> row=input.arguments().get(i);var parameter=proof.actualArguments().get(i);
            require(parameter.id().equals(row.get("parameter_id"))&&parameter.typeId().equals(row.get("type_id")),"Typed input argument order or identity differs from admitted signature");
            var type=graph.types().get(parameter.typeId());require(type!=null,"Actual accepted argument TypeId unavailable");
            ContentRef source=ContentRef.read(row.get("typed_value_ref"));store.verifyPresent(source);
            byte[] exact=store.readVerified(source);require(exact.length==source.sizeBytes()&&exact.length<=maximum,"Typed input extent differs from admitted source");
            if(R8NativeEntryInput.supports(type)){
                require(planRef!=null&&i<function.signature().parameters().size()&&"MOVE".equals(function.signature().parameters().get(i).passMode()),"Actual protected input requires fixed direct MOVE");
                var requested=R8NativeEntryInput.parseSource(store.readJson(source));
                require(parameter.id().equals(requested.parameterId()),"Actual protected argument parameter differs");
                R8NativeEntryInput.validateType(requested,type);
                if("EFFECT_TOKEN".equals(requested.kind()))require(domains.add(requested.effectDomain()),"Duplicate startup effect token domain");
                bindings.add(new R8NativeEntryInput.Binding(parameter.id(),parameter.typeId(),source.sha256()));
                result.add(new EntryValue(null,requested,source,planRef));continue;
            }
            try{
                var raw=R8SymbolJson.parse(exact,maximum,Math.toIntExact(budget.cap("parse_depth")),check);
                var literal=R8TypedCore.record(R8SymbolCodec.decodeLiteral(raw,R8Product.SEMANTIC_VERSION,R8SymbolCodec.Limits.from(budget),check));
                R8CoreTypes.validateLiteral(type,literal,graph.types(),check);
                result.add(new EntryValue(R8ConstantData.literal(graph,type,literal,budget.cap("native_heap"),check),null,source,null));
            }catch(R8TypedCore.Fault failure){throw new AicException(failure.code(),failure.getMessage());}
            catch(R8SymbolJson.Fault failure){throw new AicException(failure.code(),failure.getMessage());}
        }
        if(plan!=null)R8NativeEntryInput.verifyPlan(plan,input.entryId(),input.signature(),bindings);
        else require(bindings.isEmpty(),"Protected startup input lacks independently fixed initialization");
        return List.copyOf(result);
    }
    private static void require(boolean condition,String detail){if(!condition)throw new AicException("E_INPUT",detail);}
}
