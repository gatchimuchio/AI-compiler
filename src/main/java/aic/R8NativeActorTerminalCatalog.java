package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeActorServices.Kind;
import aic.R8NativeActorWorkerThunk.Binding;
import aic.R8NativeHelperPlans.ActorTerminalSource;
import aic.R8NativeHelperPlans.FrameShape;
import aic.R8NativeHelperPlans.FunctionEntry;
import aic.R8NativeHelperPlans.PacketChoice;
import aic.R8NativeManagedLowering.Environment;
import aic.R8TypedCore.Graph;
import java.util.*;
import static aic.R8NativeGuardLowering.*;

/** Exact whole resolved program actor entry and terminal payload population, independent of a particular runtime actor. */
final class R8NativeActorTerminalCatalog {
    private record Key(R8ModuleResolver.ModuleKey caller,String operation,R8ModuleResolver.ModuleKey owner,String function,String importId){}
    private record ShapeKey(Kind kind,long functionIndex,String layout,String packetKind,long packetCode,long typeIndex){}
    private record Expected(R8NativeExternalIncomingMaterial.Peer peer,R8LegalIR.Operation operation,R8TypedCore.Function function,Kind kind){}
    record Candidate(Kind kind,FunctionEntry function,FrameShape layout,PacketChoice choice,List<ActorTerminalSource> sources){
        Candidate{sources=List.copyOf(sources);if(sources.isEmpty()||sources.stream().anyMatch(s->s.selected().entry()!=function))throw invalid("Exact registered terminal source population required");}
        String resultId(){var type=function.function().signature().resultType();return type==null||type.isVoid()?"void":type.id();}
        boolean canonical(){return choice==null;}
        boolean accepts(ActorTerminalSource source){return sources.stream().anyMatch(s->s==source);}
        boolean shape(FrameShape actual){return actual!=null&&actual.ref().sha256().equals(layout.ref().sha256());}
        boolean acceptsProjection(R8NativeActorResultProjection.Source actual){return actual!=null&&actual.function()==function&&shape(actual.layout())&&Objects.equals(actual.choice(),choice)&&(canonical()?actual.canonical()!=null&&accepts(actual.canonical()):actual.canonical()==null);}
    }
    record Snapshot(Reg packet,Reg entryPlan,Reg registration,Reg storage,Reg functionIndex,List<Reg> digest,Reg terminalKind){
        Snapshot{for(Object value:List.of(packet,entryPlan,registration,storage,functionIndex,terminalKind))Objects.requireNonNull(value);digest=List.copyOf(digest);if(digest.size()!=4)throw invalid("Exact actor terminal layout digest required");}
    }
    record ObservedBacking(Reg entryPlan,Reg registration,R8NativeActorResultTransport.Backing backing){ObservedBacking{Objects.requireNonNull(entryPlan);Objects.requireNonNull(registration);Objects.requireNonNull(backing);}}
    record Dispatch(Candidate candidate,Label label){}
    private final R8ModuleResolver.ResolvedGraph resolved;
    private final List<Candidate> candidates;
    private final ContentRef proof;
    private R8NativeActorTerminalCatalog(R8ModuleResolver.ResolvedGraph resolved,List<Candidate> candidates,ContentRef proof){this.resolved=resolved;this.candidates=List.copyOf(candidates);this.proof=proof;}
    R8ModuleResolver.ResolvedGraph resolved(){return resolved;}
    ContentRef proof(){return proof;}
    boolean contains(ActorTerminalSource source){return candidates.stream().anyMatch(c->c.accepts(source));}

    static R8NativeActorTerminalCatalog create(R8EvidenceStore store,R8Budget.Profile budget,R8ModuleResolver.ResolvedGraph resolved,List<R8NativeExternalIncomingMaterial.Peer> peers,List<Binding> bindings,String artifactId,R8SymbolJson.Checkpoint check){
        store.verifyPresent(resolved.graphRef());Map<Graph,R8ModuleResolver.ModuleKey> modules=new IdentityHashMap<>();for(var module:resolved.resolution().modules())if(modules.putIfAbsent(module.graph(),module.key())!=null)throw invalid("Duplicate actual resolved module graph");Map<Graph,R8NativeExternalIncomingMaterial.Peer> sources=new IdentityHashMap<>();for(var peer:peers){if(!modules.containsKey(peer.legal().graph())||sources.putIfAbsent(peer.legal().graph(),peer)!=null)throw invalid("Actual terminal catalog peer population differs from resolved graph");for(ContentRef ref:List.of(peer.accepted().typedRef(),peer.accepted().reportRef(),peer.legal().ref()))store.verifyPresent(ref);var acceptance=store.readJson(peer.accepted().reportRef());if(!"PASS".equals(acceptance.get("status"))||!peer.accepted().typedRef().wire().equals(acceptance.get("typed_ir_ref")))throw invalid("Actual accepted terminal catalog peer unavailable");}if(!sources.keySet().equals(modules.keySet()))throw invalid("Complete accepted resolved terminal catalog source population required");
        Map<Key,Expected> expected=new LinkedHashMap<>();for(var module:resolved.resolution().modules()){
            var peer=sources.get(module.graph());for(var operation:peer.legal().operations()){
                check.check();var source=R8NativeExternalIncomingMaterial.source(peer,operation);if(source==null||source.kind()!=R8NativeCompilerPreflight.IncomingKind.ACTOR_CALLBACK)continue;Kind kind="thread.spawn".equals(R8ServiceRegistry.selected(operation.node()))?Kind.THREAD:Kind.TASK;
                for(var function:module.graph().functions().values())if(function.signature().id().equals(source.signature().id()))add(expected,new Key(module.key(),operation.id(),module.key(),function.id(),null),new Expected(peer,operation,function,kind));
                for(var dependency:R8NativeExternalCallbacks.expected(resolved,module.graph(),source.signature(),check))add(expected,new Key(module.key(),operation.id(),dependency.module().key(),dependency.function().id(),dependency.declaration().id()),new Expected(peer,operation,dependency.function(),kind));
            }
        }
        Map<Key,Binding> actual=new LinkedHashMap<>();for(Binding binding:bindings){check.check();var owner=binding.call().actual().entry();var source=binding.terminalSource();String importId=binding.call().external()==null?null:binding.call().external().importId();Key key=new Key(modules.get(binding.sourceGraph()),binding.operation().id(),modules.get(owner.graph()),owner.function().id(),importId);Expected row=expected.get(key);if(row==null||row.operation()!=binding.operation()||row.function()!=owner.function()||row.kind()!=binding.kind()||row.peer().legal().graph()!=source.caller().graph()||source.operation()!=binding.operation()||source.selected()!=binding.call().actual()||actual.putIfAbsent(key,binding)!=null)throw invalid("Unexpected, repeated or changed actual actor terminal source binding");for(ContentRef ref:List.of(source.ref(),source.selected().ref(),binding.registration(),owner.ref()))store.verifyPresent(ref);var registration=store.readJson(binding.registration());if(!source.ref().wire().equals(registration.get("actual_terminal_source_ref"))||!source.selected().ref().wire().equals(registration.get("call_plan_ref")))throw invalid("Actual actor terminal source has different worker registration");}
        if(!actual.keySet().equals(expected.keySet()))throw invalid("Complete actual registered actor terminal source population unavailable");List<Candidate> cases=new ArrayList<>();Map<ShapeKey,Integer> byShape=new LinkedHashMap<>();for(Key key:expected.keySet()){
            check.check();Binding binding=actual.get(key);var source=binding.terminalSource();FunctionEntry function=source.selected().entry();if(source.layout()!=null)candidate(cases,byShape,binding.kind(),function,source.layout(),null,source);else{
                for(PacketChoice choice:function.result().packet().choices())candidate(cases,byShape,binding.kind(),function,function.result(),choice,source);
                for(PacketChoice choice:function.actorStatus().packet().choices())if(binding.kind()!=Kind.THREAD||!choice.kind().equals("ACTOR_STATUS_CANCELLED"))candidate(cases,byShape,binding.kind(),function,function.actorStatus(),choice,source);
            }
        }
        List<Map<String,Object>> rows=new ArrayList<>();for(var candidate:cases)rows.add(Json.obj("actor_kind",candidate.kind().name(),"function_entry_ref",candidate.function().ref().wire(),"function_index",Long.toString(candidate.function().functionIndex()),"layout_ref",candidate.layout().ref().wire(),"packet_choice",candidate.choice()==null?null:candidate.choice().wire(),"registered_sources",candidate.sources().stream().map(s->s.ref().wire()).toList()));ContentRef ref=store.putBytes(artifactId,"application/json",Json.canonicalBytes(Json.obj("kind","NATIVE_ACTOR_TERMINAL_CATALOG","state","COMPILE_PLAN","resolved_graph_ref",resolved.graphRef().wire(),"actual_candidates",rows),budget.cap("per_file_bytes"),Math.toIntExact(budget.cap("parse_depth")),check::check));return new R8NativeActorTerminalCatalog(resolved,cases,ref);
    }
    private static void add(Map<Key,Expected> expected,Key key,Expected row){if(expected.putIfAbsent(key,row)!=null)throw invalid("Duplicate actual actor source in terminal catalog");}
    private static void candidate(List<Candidate> cases,Map<ShapeKey,Integer> indices,Kind kind,FunctionEntry function,FrameShape layout,PacketChoice choice,ActorTerminalSource source){
        ShapeKey key=new ShapeKey(kind,function.functionIndex(),layout.ref().sha256(),choice==null?"CANONICAL":choice.kind(),choice==null?0:choice.code(),choice==null?0:choice.typeIndex());Integer prior=indices.putIfAbsent(key,cases.size());if(prior==null){cases.add(new Candidate(kind,function,layout,choice,List.of(source)));return;}
        Candidate old=cases.get(prior);if(old.function()!=function||!Objects.equals(old.choice(),choice))throw invalid("Protected terminal function/layout identity aliases distinct registry entries");List<ActorTerminalSource> together=new ArrayList<>(old.sources());together.add(source);cases.set(prior,new Candidate(kind,function,old.layout(),old.choice(),together));
    }
    List<Candidate> eligible(Kind kind,Environment receiver,String resultId){
        if(resolved.resolution().modules().stream().noneMatch(m->m.graph()==receiver.graph()))throw invalid("Terminal consumer outside exact compiled resolved graph");List<Candidate> result=new ArrayList<>();for(var candidate:candidates){if(candidate.kind()!=kind||resultId!=null&&!candidate.resultId().equals(resultId))continue;if(resultId!=null&&candidate.choice()!=null&&candidate.choice().exception())continue;if(resultId!=null&&!resultId.equals("void")&&!Objects.equals(receiver.nativeTypeIndices().get(resultId),candidate.function().typeIndices().get(resultId)))continue;result.add(candidate);}return List.copyOf(result);
    }
    /** The caller holds monitor and directory gates; this only checks actual immutable backing and branches. */
    static List<Dispatch> dispatch(R8WordBuilder b,Reg directory,Snapshot actual,ObservedBacking observed,List<Candidate> choices,Label unknown){
        equal(b,actual.entryPlan(),observed.entryPlan(),unknown);equal(b,actual.registration(),observed.registration(),unknown);equal(b,actual.packet(),observed.backing().packet(),unknown);equal(b,actual.storage(),observed.backing().evidence(),unknown);for(Reg v:List.of(actual.packet(),actual.registration(),actual.entryPlan(),actual.storage()))nonzero(b,v,unknown);
        List<Dispatch> dispatch=new ArrayList<>();List<Reg> matches=new ArrayList<>();Reg count=b.literal(0);for(Candidate candidate:choices){
            Reg matched=b.fresh("actor-terminal-candidate-match");b.literal(matched,0);Label no=b.label("actor-terminal-candidate-next");Reg geometry=eq(b,actual.functionIndex(),b.literal(candidate.function().functionIndex()));List<Reg> expected=R8NativeActorResultTransport.layoutDigest(b,candidate.layout());for(int i=0;i<4;i++)geometry=and(b,geometry,eq(b,actual.digest().get(i),expected.get(i)));b.branchZero(geometry,no);
            var from=R8NativeActorResultTransport.frame(b,directory,candidate.layout(),field(b,directory,"MemoryDirectoryPrefix","runtime_instance"),observed.backing(),unknown);
            if(candidate.choice()!=null){var header=R8NativeValueFrame.readPacketHeader(b,from,unknown);Reg selected=and(b,eq(b,header.kind(),b.literal(candidate.choice().code())),eq(b,header.typeIndex(),b.literal(candidate.choice().typeIndex())));b.branchZero(selected,no);R8NativeActorResultTransport.internalTerminal(b,actual.terminalKind(),candidate.choice(),unknown);}
            b.literal(matched,1);b.mark(no);b.move(count,checkedAdd(b,count,matched,unknown));matches.add(matched);dispatch.add(new Dispatch(candidate,b.label("actor-terminal-selected")));
        }
        constant(b,count,1,unknown);for(int i=0;i<dispatch.size();i++)b.branchZero(not(b,matches.get(i)),dispatch.get(i).label());b.jump(unknown);return List.copyOf(dispatch);
    }
    static void preserveBacking(R8WordBuilder b,ObservedBacking selected,R8NativeActorResultTransport.Backing actual,Label unknown){
        var source=selected.backing();List<Reg> expected=List.of(source.packet(),source.frameSlice(),source.bitmapSlice(),source.frameBase(),source.bitmapBase(),source.frameGeneration(),source.bitmapGeneration(),source.frameCharge(),source.bitmapCharge(),source.evidence());List<Reg> found=List.of(actual.packet(),actual.frameSlice(),actual.bitmapSlice(),actual.frameBase(),actual.bitmapBase(),actual.frameGeneration(),actual.bitmapGeneration(),actual.frameCharge(),actual.bitmapCharge(),actual.evidence());for(int i=0;i<expected.size();i++)equal(b,expected.get(i),found.get(i),unknown);
    }
}
