package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8NativeCompilerPreflight.IncomingKind;
import aic.R8NativeHelperPlans.FunctionEntry;
import aic.R8TypedCore.*;
import aic.R8SymbolCodec.RecordValue;
import java.util.*;
import java.util.function.Supplier;

/** Product-owned incoming callbacks to a callee, from all actual accepted/legalized D10 peer sources. */
final class R8NativeExternalIncomingMaterial {
    private R8NativeExternalIncomingMaterial(){}
    record Peer(R8SemanticValidation.Accepted accepted,R8LegalIR.Result legal,R8ServiceDomain services){Peer{for(Object value:List.of(accepted,legal,services))Objects.requireNonNull(value);require(accepted.graph()==legal.graph(),"Actual peer legalized graph differs");}}
    record Key(R8ModuleResolver.ModuleKey caller,IncomingKind kind,String operation,String importId,String function){Key{for(Object value:List.of(caller,kind,operation,importId,function))Objects.requireNonNull(value);}}
    record Source(IncomingKind kind,Signature signature,R8ServiceDomain.Binding service){}
    record Expected(Key key,Peer peer,R8LegalIR.Operation operation,Signature signature,R8ServiceDomain.Binding service,R8ModuleResolver.Import dependency,FunctionEntry target){}
    static Source source(Peer caller,R8LegalIR.Operation operation){
        if(operation.node()==null)return null;String service=R8ServiceRegistry.selected(operation.node()),signature;IncomingKind kind;R8ServiceDomain.Binding binding=null;
        if("thread.spawn".equals(service)||"task.spawn".equals(service)||"once.run".equals(service)){
            binding=caller.services().binding(caller.accepted(),operation.source().function(),operation.node().id());require(service.equals(binding.serviceId())&&!binding.argumentTypes().isEmpty()&&binding.argumentTypes().get(0).kind()==TypeKind.FUNCTION_REF,"Actual accepted callback argument signature unavailable");signature=binding.argumentTypes().get(0).field("signature");kind="once.run".equals(service)?IncomingKind.ONCE_CALLBACK:IncomingKind.ACTOR_CALLBACK;
        }else if(operation.opcode().equals("cleanup.register")){var raw=R8SymbolCodec.content(operation.node().attributes().field("signature"));signature=raw instanceof RecordValue ref?R8TypedCore.text(ref,"id"):R8TypedCore.text(raw);kind=IncomingKind.CLEANUP_CALLBACK;}
        else return null;
        Signature actual=caller.legal().graph().signatures().get(signature);require(actual!=null,"Actual typed callback signature not resolved");return new Source(kind,actual,binding);
    }
    static List<R8NativeCompilerPreflight.ExternalIncoming> build(R8NativeCompilerPreflight.Context context,R8ModuleResolver.ResolvedGraph resolved,Map<String,FunctionEntry> entries,List<Peer> peers,
                                                                  Map<Key,R8NativeCompilerMaterial.TransportSource> supplied,Set<R8GuardChannel.Ref> pinned,Supplier<String> ids){
        R8EvidenceStore store=context.store();Map<Key,Expected> expected=expected(store,context.legal(),resolved,entries,peers,context.checkpoint());
        require(expected.keySet().equals(supplied.keySet()),"Actual external incoming transport population differs from complete resolved peer callback sources");List<R8NativeCompilerPreflight.ExternalIncoming> result=new ArrayList<>();
        for(Expected selected:expected.values()){
            context.checkpoint().check();var source=supplied.get(selected.key());require(source.adapter()==null,"Owning callee incoming callback cannot substitute caller-native worker body");verifyPinned(store,pinned,source.installedProvider());for(ContentRef ref:List.of(source.actualTransport(),source.resource(),source.effect(),source.guard(),selected.dependency().evidence(),selected.target().ref()))store.verifyPresent(ref);
            Key key=selected.key();Map<String,Object> proof=store.readJson(source.actualTransport());same(proof,"state","COMPILE_PLAN");same(proof,"installed_provider_ref",source.installedProvider().wire());same(proof,"typed_ir_ref",selected.peer().accepted().typedRef().wire());same(proof,"source_kind",key.kind().name());same(proof,"site_id",key.operation());same(proof,"actual_source",selected.operation().source().wire());same(proof,"function_entry_ref",selected.target().ref().wire());same(proof,"actual_import_id",key.importId());same(proof,"actual_dependency_resolution_ref",selected.dependency().evidence().wire());same(proof,"actual_resolved_graph_ref",resolved.graphRef().wire());same(proof,"runtime_profile_ref",context.actualRuntime().wire());same(proof,"resource_ref",source.resource().wire());same(proof,"effect_ref",source.effect().wire());same(proof,"guard_ref",source.guard().wire());if(selected.service()!=null){store.verifyPresent(selected.service().ref());same(proof,"actual_service_binding_ref",selected.service().ref().wire());}
            ContentRef transport=retain(context,ids.get()+"-external-callback-transport",Json.obj("kind","NATIVE_REGISTERED_EXTERNAL_CALLBACK_TRANSPORT_PLAN","state","COMPILE_PLAN","source_kind",key.kind().name(),"site_id",key.operation(),"function_id",key.function(),"actual_caller_module",key.caller().wire(),"typed_ir_ref",selected.peer().accepted().typedRef().wire(),"function_entry_ref",selected.target().ref().wire(),"actual_native_transport_source_ref",source.actualTransport().wire(),"installed_provider_ref",source.installedProvider().wire(),"actual_import_id",key.importId(),"actual_dependency_resolution_ref",selected.dependency().evidence().wire(),"actual_resolved_graph_ref",resolved.graphRef().wire(),"resource_ref",source.resource().wire(),"effect_ref",source.effect().wire(),"guard_ref",source.guard().wire(),"runtime_admission","NOT_RUN"));
            ContentRef incoming=retain(context,ids.get()+"-external-incoming-source",Json.obj("schema","AIC.NativeRegisteredIncoming/1","state","COMPILE_PLAN","kind",key.kind().name(),"site_id",key.operation(),"function_id",key.function(),"typed_ir_ref",selected.peer().accepted().typedRef().wire(),"function_entry_ref",selected.target().ref().wire(),"signature_sha256",R8ForeignBinding.signatureHash(selected.target().function().signature(),context.checkpoint()),"actual_source",selected.operation().source().wire(),"actual_import_id",key.importId(),"actual_dependency_resolution_ref",selected.dependency().evidence().wire(),"actual_resolved_graph_ref",resolved.graphRef().wire(),"actual_transport_binding_ref",transport.wire(),"resource_ref",source.resource().wire(),"effect_ref",source.effect().wire(),"guard_ref",source.guard().wire()));
            var registration=new R8NativeCompilerPreflight.Incoming(key.kind(),key.operation(),key.function(),incoming,transport,source.resource(),source.effect(),source.guard());result.add(new R8NativeCompilerPreflight.ExternalIncoming(registration,selected.peer().accepted(),selected.peer().legal(),selected.operation(),selected.signature(),key.importId(),selected.dependency().evidence()));
        }
        return List.copyOf(result);
    }
    static Map<Key,Expected> expected(R8EvidenceStore store,R8LegalIR.Result legal,R8ModuleResolver.ResolvedGraph resolved,Map<String,FunctionEntry> entries,List<Peer> peers,R8SymbolJson.Checkpoint check){
        Graph callee=legal.graph();Map<Graph,Peer> actualPeers=new IdentityHashMap<>();Set<Graph> expectedPeers=Collections.newSetFromMap(new IdentityHashMap<>());
        for(var m:resolved.resolution().modules())if(m.graph()!=callee)expectedPeers.add(m.graph());
        for(Peer peer:peers){check.check();require(actualPeers.putIfAbsent(peer.legal().graph(),peer)==null&&expectedPeers.contains(peer.legal().graph()),"Unexpected or duplicate actual peer legalization");for(ContentRef ref:List.of(peer.accepted().typedRef(),peer.accepted().reportRef(),peer.legal().ref(),peer.legal().sourceMap(),peer.legal().chargeMap()))store.verifyPresent(ref);Map<String,Object> report=store.readJson(peer.accepted().reportRef());require("PASS".equals(report.get("status"))&&peer.accepted().typedRef().wire().equals(report.get("typed_ir_ref")),"Actual peer typed acceptance receipt differs");}
        require(actualPeers.keySet().equals(expectedPeers),"Complete actual resolved peer legalizations unavailable for incoming callback prepass");
        Map<Key,Expected> expected=new LinkedHashMap<>();for(var module:resolved.resolution().modules())if(module.graph()!=callee){Peer peer=actualPeers.get(module.graph());for(var operation:peer.legal().operations()){
            check.check();Source callback=source(peer,operation);if(callback==null)continue;
            for(var dependency:R8NativeExternalCallbacks.expected(resolved,module.graph(),callback.signature(),check))if(dependency.module().graph()==callee){
                FunctionEntry target=Objects.requireNonNull(entries.get(dependency.function().id()),"Actual callback callee function entry unavailable");require(target.function()==dependency.function(),"Actual D10 import refers to another local callee definition");Key key=new Key(module.key(),callback.kind(),operation.id(),dependency.declaration().id(),target.function().id());require(expected.putIfAbsent(key,new Expected(key,peer,operation,callback.signature(),callback.service(),dependency,target))==null,"Duplicate exact actual external incoming callback source");}
        }}
        return Collections.unmodifiableMap(expected);
    }
    private static ContentRef retain(R8NativeCompilerPreflight.Context context,String id,Object value){return context.store().putBytes(id,"application/json",Json.canonicalBytes(value,context.grant().profile().cap("per_file_bytes"),Math.toIntExact(context.grant().profile().cap("parse_depth")),context.checkpoint()::check));}
    private static void verifyPinned(R8EvidenceStore store,Set<R8GuardChannel.Ref> pinned,ContentRef ref){store.verifyPresent(ref);require(pinned.contains(store.guardRef(ref)),"Actual external incoming provider outside installed guard sources");}
    private static void same(Map<String,Object> proof,String field,Object expected){require(Objects.equals(proof.get(field),expected),"Actual external incoming source differs: "+field);}
    private static void require(boolean actual,String reason){if(!actual)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
}
