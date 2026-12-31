package aic;

import aic.R8SymbolCodec.*;
import aic.R8SymbolJson.Checkpoint;
import aic.R8TypedCore.*;
import aic.R8OpcodeValidator.*;
import static aic.R8TypedCore.*;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Finite ownership/effect flow over the actual checked predecessor graph. */
final class R8CoreFlow {
    private R8CoreFlow(){}
    record FlowGuard(String functionId,String nodeId,String valueId,String reason,String transitionId){}
    record FlowResult(List<FlowGuard> guards,Map<String,Set<String>> functionEffects){FlowResult{guards=List.copyOf(guards);Map<String,Set<String>> copy=new LinkedHashMap<>();functionEffects.forEach((k,v)->copy.put(k,Set.copyOf(v)));functionEffects=ordered(copy);}}
    private static final int UNINITIALIZED=1,LIVE=2,PARTIAL=4,MOVED=8,CLOSED=16,UNKNOWN=32;
    private static final int USABLE=LIVE|PARTIAL;
    private static final Set<String> AGGREGATE_CONSTRUCT=Set.of("array.construct","record.construct","tuple.construct","union.construct","variant.construct");
    private static final Set<String> AGGREGATE_INSERT=Set.of("array.insert","record.insert","tuple.insert","union.insert","variant.insert");
    private static final Set<String> AGGREGATE_EXTRACT=Set.of("array.extract","record.extract","tuple.extract","union.extract","variant.extract");
    private static final Set<String> CONDITIONAL_CLOSE=Set.of("io.handle.close","thread.join","thread.detach","task.await","mutex.destroy","extern.region.release","ref.owner.transfer");
    private static final Set<String> DECLARED_EFFECTS=Set.of("READ","WRITE","ALLOCATE","RELEASE","NETWORK","SUBPROCESS","TIME","RANDOM","THREAD","SYNC","FOREIGN");
    private static final class State {
        final Map<String,Integer> values=new HashMap<>();final Map<String,Set<String>> partial=new HashMap<>(),definitePartial=new HashMap<>(),reservations=new HashMap<>();
        State copy(){State s=new State();s.values.putAll(values);copySets(partial,s.partial);copySets(definitePartial,s.definitePartial);copySets(reservations,s.reservations);return s;}
        int get(String id){return values.getOrDefault(id,UNINITIALIZED);}
        void put(String id,int state){if(state==UNINITIALIZED)values.remove(id);else values.put(id,state);}
        boolean merge(State incoming){boolean changed=false;Set<String> ids=new HashSet<>(values.keySet());ids.addAll(incoming.values.keySet());for(String id:ids){int old=get(id),joined=old|incoming.get(id);if(old!=joined){put(id,joined);changed=true;}}
            for(var e:definitePartial.entrySet())changed|=e.getValue().retainAll(incoming.definitePartial.getOrDefault(e.getKey(),Set.of()));
            return unionSets(partial,incoming.partial)|unionSets(reservations,incoming.reservations)|changed;}
        private static void copySets(Map<String,Set<String>> from,Map<String,Set<String>> to){from.forEach((k,v)->to.put(k,new HashSet<>(v)));}
        private static boolean unionSets(Map<String,Set<String>> current,Map<String,Set<String>> incoming){boolean changed=false;for(var e:incoming.entrySet())changed|=current.computeIfAbsent(e.getKey(),k->new HashSet<>()).addAll(e.getValue());return changed;}
        void release(String control){for(Set<String> active:reservations.values())active.remove(control);}
        void moveControl(String source,String result){for(Set<String> active:reservations.values())if(active.remove(source))active.add(result);Set<String> children=reservations.remove(source);if(children!=null)reservations.computeIfAbsent(result,k->new HashSet<>()).addAll(children);}
    }
    interface EffectResolver {Set<String> resolve(Graph graph,Function function,BoundNode node,Checkpoint checkpoint);}
    static FlowResult validate(Graph graph,BoundGraph bound,Checkpoint checkpoint){
        return validate(graph,bound,checkpoint,(actual,function,node,check)->{
            throw error("E_ENFORCEMENT_UNAVAILABLE","SERVICE_EFFECT_SCOPE_UNRESOLVED",node.node(),node.node().syntax(),"Actual registered service effect plan required");
        });
    }
    static FlowResult validate(Graph graph,BoundGraph bound,Checkpoint checkpoint,EffectResolver resolver){
        if(bound.graph()!=graph)throw new IllegalArgumentException("Flow graph differs from actual opcode-bound graph");
        Set<FlowGuard> guards=new LinkedHashSet<>();Map<String,BoundFunction> functions=new LinkedHashMap<>();for(BoundFunction f:bound.functions())if(functions.putIfAbsent(f.function().id(),f)!=null||graph.functions().get(f.function().id())!=f.function())throw new IllegalArgumentException("Opcode binding aliases function identity");
        if(!functions.keySet().equals(graph.functions().keySet()))throw new IllegalArgumentException("Incomplete actual opcode-bound function population");
        for(BoundFunction f:functions.values())new Flow(graph,f,guards,checkpoint).validate();return new FlowResult(List.copyOf(guards),effects(graph,functions,guards,checkpoint,resolver));
    }
    private static final class Flow {
        final Graph graph;final Function function;final Map<String,BoundNode> bound=new LinkedHashMap<>();final Set<FlowGuard> guards;final Checkpoint checkpoint;
        final Map<String,String> explicitMoveUse=new HashMap<>();final Set<String> packets=new HashSet<>();
        Flow(Graph graph,BoundFunction b,Set<FlowGuard> guards,Checkpoint checkpoint){this.graph=graph;function=b.function();this.guards=guards;this.checkpoint=checkpoint;
            for(BoundNode node:b.nodes())if(bound.putIfAbsent(node.node().id(),node)!=null||function.nodes().get(node.node().id())!=node.node())throw new IllegalArgumentException("Opcode binding aliases node identity");
            if(!bound.keySet().equals(function.nodes().keySet()))throw new IllegalArgumentException("Incomplete opcode-bound node population");
        }
        void validate(){
            packetOrigins();
            Map<String,State> inputs=new LinkedHashMap<>();ArrayDeque<String> queue=new ArrayDeque<>();Set<String> enqueued=new HashSet<>();State initial=new State();
            for(ValueDef def:function.values().values())if(def.kind()==ValueKind.PARAMETER&&def.type().linear())initial.put(def.id(),LIVE);
            for(Block block:function.blocks().values())if(function.dominance().verificationRoots().contains(block.id())){
                State root=initial.copy();if(!function.dominance().reachable(block.id()))for(Node phi:block.phis())if(linear(phi.id()))root.put(phi.id(),LIVE|UNKNOWN);
                inputs.put(block.id(),root);queue.add(block.id());enqueued.add(block.id());
            }
            while(!queue.isEmpty()){
                checkpoint.check();String id=queue.removeFirst();enqueued.remove(id);Block block=function.blocks().get(id);State after=block(block,inputs.get(id).copy(),false);
                for(String edgeId:function.successors().get(id)){
                    checkpoint.check();Edge edge=function.edges().get(edgeId);State next=edgeTransfer(edge,after.copy(),false);
                    if(!function.dominance().reachable(id)&&function.dominance().reachable(edge.targetBlock()))continue;
                    State before=inputs.get(edge.targetBlock());boolean changed;if(before==null){inputs.put(edge.targetBlock(),next);changed=true;}else changed=before.merge(next);
                    if(changed&&enqueued.add(edge.targetBlock()))queue.addLast(edge.targetBlock());
                }
            }
            if(!inputs.keySet().equals(function.blocks().keySet()))throw new IllegalStateException("Actual flow domains omit declared block");
            for(Block block:function.blocks().values()){
                checkpoint.check();State after=block(block,inputs.get(block.id()).copy(),true);for(String edgeId:function.successors().get(block.id()))edgeTransfer(function.edges().get(edgeId),after.copy(),true);
            }
        }
        private State block(Block block,State state,boolean report){for(Node node:block.instructions()){checkpoint.check();transition(node,state,report);}transition(block.terminator(),state,report);return state;}
        private void guard(Node node,String id,String reason,boolean report){if(report)guards.add(new FlowGuard(function.id(),node.id(),id,reason,bound.get(node.id()).transitionId()));}
        private boolean linear(String id){ValueDef value=function.values().get(id);return value!=null&&(value.type().linear()||packets.contains(id));}
        private void packetOrigins(){
            boolean changed=true;while(changed){changed=false;for(Node n:function.nodes().values()){
                checkpoint.check();if(n.resultType()==null||packets.contains(n.id()))continue;boolean packet=n.opId().equals("exception.landing_pad");
                if(n.phi())for(RecordValue incoming:records(n.syntax(),"incomings")){
                    RecordValue ref=record(incoming.field("value"));if(text(ref,"kind").equals("EDGE_PAYLOAD")){Edge edge=function.edges().get(text(ref,"edge_id"));packet|=edge.payloadKind()==PayloadKind.EXCEPTION||edge.payloadKind()==PayloadKind.ERROR_OUTCOME;}
                    else packet|=packets.contains(text(ref,"id"));
                }
                if(n.opId().equals("value.move")||n.opId().equals("variant.extract")&&text(n.attributes(),"transfer").equals("MOVE"))for(String id:references(n.operands().get(0)))packet|=packets.contains(id);
                if(packet)changed|=packets.add(n.id());
            }}
        }
        private Map<String,List<String>> slots(Node n){Map<String,List<String>> result=new LinkedHashMap<>();List<R8CodecRegistry.OperandSlot> row=R8CodecRegistry.current().operation(n.opId()).operands();
            for(int i=0;i<row.size();i++)result.put(row.get(i).role(),references(n.operands().get(i)));return result;}
        private void requireLive(State state,Node node,String id,boolean whole,String path,boolean report){
            if(!report||!linear(id))return;int actual=state.get(id);if((actual&USABLE)==0&&(actual&UNKNOWN)==0)throw error("E_MEMORY","LINEAR_VALUE_NOT_LIVE",node,node.syntax(),"Linear value "+id+" has no live ownership path");
            if((actual&~USABLE)!=0)guard(node,id,"Require actual live generation/owner before use",true);
            if((actual&PARTIAL)!=0){
                if(whole)throw error(actual==PARTIAL?"E_MEMORY":"E_ENFORCEMENT_UNAVAILABLE","PARTIAL_OWNER_WHOLE_USE",node,node.syntax(),"Whole-value use requires all owned components live: "+id);
                Set<String> moved=state.partial.getOrDefault(id,Set.of());if(path!=null&&!path.equals("*")&&state.definitePartial.getOrDefault(id,Set.of()).contains(path))throw error("E_MEMORY","MOVED_COMPONENT",node,node.syntax(),"Selected owned component already moved: "+id+"/"+path);
                if(path==null||path.equals("*")||moved.contains("*")||moved.contains(path))guard(node,id,"Require exact selected initialized/live component and no moved-path conflict",true);
            }
        }
        private void consume(State state,Node n,String id,int result,Set<String> consumed,boolean report){
            if(!linear(id))return;if(report&&!consumed.add(id))throw error("E_MEMORY","DUPLICATE_LINEAR_TRANSFER",n,n.syntax(),"Operation transfers the same linear value twice: "+id);
            requireUnreserved(state,n,id,report);state.put(id,result);state.partial.remove(id);state.definitePartial.remove(id);
        }
        private void requireUnreserved(State state,Node n,String id,boolean report){if(!report)return;Set<String> controls=state.reservations.getOrDefault(id,Set.of());for(String control:controls){int status=state.get(control);if(status==LIVE)throw error("E_MEMORY","LIVE_CLEANUP_OR_LEASE",n,n.syntax(),"Owner "+id+" is reserved by live scope obligation "+control);if((status&(USABLE|UNKNOWN))!=0)guard(n,id,"Require no active cleanup/borrow/share reservation before owner transfer",true);}}
        private void transition(Node n,State state,boolean report){
            String op=n.opId(),service=R8ServiceRegistry.selected(n);Map<String,List<String>> slots=slots(n);Set<String> consumed=new HashSet<>();
            for(var slot:slots.entrySet())for(String id:slot.getValue()){
                boolean projection=AGGREGATE_EXTRACT.contains(op)&&slot.getKey().equals("value"),replacement=AGGREGATE_INSERT.contains(op)&&slot.getKey().equals("value");
                boolean query=Set.of("union.active","variant.active").contains(op);requireLive(state,n,id,!(projection||replacement||query),projection?componentPath(n):null,report);
                if(report&&replacement&&(state.get(id)&PARTIAL)!=0)guard(n,id,"Retained aggregate paths must be complete and copyable before functional insert",true);
            }
            if(op.equals("value.copy")||op.equals("select"))for(List<String> refs:slots.values())for(String id:refs)if(function.values().get(id).type().linear()&&report)throw error("E_MEMORY","IMPLICIT_LINEAR_COPY",n,n.syntax(),"Copy/select cannot duplicate linear TypeId "+function.values().get(id).type().id());
            for(String id:slots.getOrDefault("effect",List.of()))if(function.values().get(id).type().kind()==TypeKind.EFFECT_TOKEN)consume(state,n,id,MOVED,consumed,report);
            if(op.equals("value.move"))for(String id:slots.getOrDefault("value",List.of())){consume(state,n,id,MOVED,consumed,report);if(linear(id))state.moveControl(id,n.id());}
            if(op.equals("free"))consumeRole(state,n,slots,"base",CLOSED,consumed,report);
            if(CONDITIONAL_CLOSE.contains(op)){
                String role=switch(op){case "thread.join","thread.detach"->"thread";case "task.await"->"task";case "mutex.destroy"->"mutex";case "io.handle.close"->"handle";default->"base";};
                for(String id:slots.getOrDefault(role,List.of()))if(linear(id)){consume(state,n,id,LIVE|CLOSED|UNKNOWN,consumed,report);guard(n,id,"Conditional close or transfer settles actual ownership only on observed outcome",report);}
            }
            if(op.equals("service.call")&&service!=null){
                if(Set.of("io.handle.close","mutex.destroy","sync.once.destroy","sync.condition.destroy","sync.semaphore.destroy","process.handle.close").contains(service))
                    for(String id:slots.getOrDefault("capability",List.of()))if(linear(id)){consume(state,n,id,LIVE|CLOSED|UNKNOWN,consumed,report);guard(n,id,"Generic service close settles exact actual owning handle only after observation",report);}
                if(service.equals("memory.release"))for(String id:slots.getOrDefault("args",List.of()))if(linear(id)){consume(state,n,id,LIVE|CLOSED|UNKNOWN,consumed,report);guard(n,id,"Generic memory release requires actual owning allocation retirement",report);}
            }
            if("thread.spawn".equals(service)||"task.spawn".equals(service))actorTransfers(n,state,slots,consumed,report);
            if(op.equals("ref.borrow.release"))for(String id:slots.getOrDefault("borrow",List.of())){
                Type t=function.values().get(id).type();boolean sync=t.kind()==TypeKind.REFERENCE&&t.field("ownership").equals("SHARED_SYNC");consume(state,n,id,sync?LIVE|CLOSED|UNKNOWN:CLOSED,consumed,report);
                if(sync)guard(n,id,"Synchronized lease release restores owner only after observed quiescence",report);else state.release(id);
            }
            if(Set.of("cleanup.register","ref.borrow.read","ref.borrow.write","ref.share.sync").contains(op)){
                String role=op.equals("cleanup.register")?"resource":op.equals("ref.share.sync")?"base":"owner";
                for(String id:slots.getOrDefault(role,List.of()))if(linear(id)){if(!op.equals("ref.borrow.read"))requireUnreserved(state,n,id,report);else guard(n,id,"Read borrow compatible with all existing lease ranges",report);state.reservations.computeIfAbsent(id,k->new HashSet<>()).add(n.id());}
            }
            if(op.equals("cleanup.disarm")||op.equals("cleanup.execute"))cleanup(n,state,slots,consumed,report);
            if(AGGREGATE_CONSTRUCT.contains(op)||op.equals("dynamic_array.new"))for(String role:List.of("values","payload","initial_values"))explicitConsume(state,n,slots,role,MOVED,consumed,report);
            if(AGGREGATE_INSERT.contains(op)||op.equals("dynamic_array.set"))explicitConsume(state,n,slots,"replacement",MOVED,consumed,report);
            if(op.equals("dynamic_array.push")||op.equals("global.write")||op.equals("tls.store"))explicitConsume(state,n,slots,"value",MOVED,consumed,report);
            if(op.equals("store"))explicitConsume(state,n,slots,"v",MOVED,consumed,report);
            if(op.equals("dynamic_array.resize"))explicitConsume(state,n,slots,"fill",LIVE|MOVED|UNKNOWN,consumed,report);
            if(AGGREGATE_EXTRACT.contains(op)&&text(n.attributes(),"transfer").equals("MOVE")&&linear(n.id()))for(String id:slots.getOrDefault("value",List.of())){
                requireUnreserved(state,n,id,report);state.put(id,PARTIAL);String path=componentPath(n);state.partial.computeIfAbsent(id,k->new HashSet<>()).add(path);if(!path.equals("*"))state.definitePartial.computeIfAbsent(id,k->new HashSet<>()).add(path);guard(n,id,"Move selected owned path atomically after exact component/lease check",report);
            }
            if(op.equals("load")&&text(n.attributes(),"transfer").equals("MOVE"))for(String id:slots.getOrDefault("p",List.of()))guard(n,id,"Move live exclusively owned initialized stored component",report);
            if(Set.of("call.direct","call.indirect","call.foreign","invoke").contains(op))callTransfers(n,state,slots,consumed,report);
            if(Set.of("ret","error.return","exception.raise","resume").contains(op))finishTransfer(n,state,slots,consumed,report);
            if(linear(n.id()))newOwner(n,state,report);
            if(n.terminator()&&function.successors().get(n.blockId()).isEmpty())exitObligations(n,state,report);
        }
        private void consumeRole(State state,Node n,Map<String,List<String>> slots,String role,int result,Set<String> consumed,boolean report){for(String id:slots.getOrDefault(role,List.of()))consume(state,n,id,result,consumed,report);}
        private void explicitConsume(State state,Node n,Map<String,List<String>> slots,String role,int result,Set<String> consumed,boolean report){
            for(String id:slots.getOrDefault(role,List.of()))if(linear(id)){
                if(report){Node source=function.nodes().get(id);if(source==null||!source.opId().equals("value.move"))throw error("E_MEMORY","EXPLICIT_MOVE_REQUIRED",n,n.syntax(),"Linear consuming role "+role+" must use exact value.move result: "+id);
                    String prior=explicitMoveUse.putIfAbsent(id,n.id());if(prior!=null&&!prior.equals(n.id()))throw error("E_MEMORY","MOVE_RESULT_MULTIPLE_CONSUMERS",n,n.syntax(),"One explicit move result designates multiple consuming operations");}
                consume(state,n,id,result,consumed,report);if(result!=MOVED)guard(n,id,"Consume explicit moved input only on actual permitted transition",report);
            }
        }
        private void newOwner(Node n,State state,boolean report){int old=state.get(n.id());if(report&&(old&USABLE)!=0){
            if((old&~USABLE)==0&&!conditionalOwned(n.resultType()))throw error("E_MEMORY","LIVE_OWNER_REDEFINITION",n,n.syntax(),"Re-entered definition would overwrite a live prior dynamic owner");
            guard(n,n.id(),"Before defining new dynamic slot require no remaining prior live owner",true);
        }state.put(n.id(),LIVE);state.partial.remove(n.id());state.definitePartial.remove(n.id());}
        private String componentPath(Node n){
            return switch(n.opId()){
                case "record.extract"->"FIELD/"+text(record(n.operands().get(1)),"id");case "tuple.extract"->"POSITION/"+text(record(n.operands().get(1)),"id");
                case "union.extract"->"MEMBER/"+text(n.attributes(),"member");case "variant.extract"->"TAG/"+text(record(n.attributes().field("tag")),"value");default->"*";
            };
        }
        private void cleanup(Node n,State state,Map<String,List<String>> slots,Set<String> consumed,boolean report){
            for(String token:slots.getOrDefault("cleanup_token",List.of())){
                List<String> resources=new ArrayList<>();for(var e:state.reservations.entrySet())if(e.getValue().contains(token))resources.add(e.getKey());
                if(resources.size()!=1)guard(n,token,"Resolve exact live exclusive cleanup reservation and resource generation",report);
                state.release(token);consume(state,n,token,CLOSED,consumed,report);
                if(n.opId().equals("cleanup.execute"))for(String id:resources){
                    Value signatureRef=n.attributes().field("signature");Signature sig=null;if(signatureRef!=null){RecordValue ref=record(signatureRef);sig=graph.signatures().get(text(ref,"id"));}
                    if(sig==null||sig.parameters().isEmpty())guard(n,id,"Exact cleanup signature and resource pass mode required before execution",report);
                    else if(sig.parameters().get(0).passMode().equals("MOVE"))consume(state,n,id,LIVE|MOVED|UNKNOWN,consumed,report);
                    guard(n,id,"Cleanup consumes entry once and settles actual resource transition",report);
                }
            }
        }
        private Signature callee(Node n){RecordValue ref=record(n.operands().get(0));String id=text(ref,"id");return switch(text(ref,"kind")){
            case "FUNCTION"->R8ForeignBinding.internalSignature(graph,id);case "IMPORT"->{Decl target=graph.imports().get(id);yield target==null?null:target.signature();}
            case "VALUE"->{ValueDef d=function.values().get(id);yield d!=null&&d.type().kind()==TypeKind.FUNCTION_REF?graph.signatures().get(d.type().field("signature")):null;}default->null;};}
        private void callTransfers(Node n,State state,Map<String,List<String>> slots,Set<String> consumed,boolean report){
            Signature signature=callee(n);List<String> args=slots.getOrDefault("args",List.of());if(signature==null){if(report)throw error("E_ENFORCEMENT_UNAVAILABLE","CALL_TRANSFER_SIGNATURE",n,n.syntax(),"Exact call ownership signature is unavailable");return;}
            for(int i=0;i<args.size();i++){String id=args.get(i);if(!linear(id))continue;
                if(i>=signature.parameters().size()){guard(n,id,"Variadic pack ownership and actual adapter transfer required",report);continue;}
                ParamSpec spec=signature.parameters().get(i);if(spec.passMode().equals("MOVE"))consume(state,n,id,n.opId().equals("call.foreign")?LIVE|MOVED|UNKNOWN:MOVED,consumed,report);
                else if(spec.passMode().equals("COPY")&&function.values().get(id).type().linear()&&report)throw error("E_MEMORY","LINEAR_CALL_COPY",n,n.syntax(),"Call COPY would duplicate linear operand");
                else if(Set.of("BORROW","SHARE_SYNC").contains(spec.passMode()))guard(n,id,"Exact scoped lease and call/return lifetime",report);
            }
        }
        private void actorTransfers(Node n,State state,Map<String,List<String>> slots,Set<String> consumed,boolean report){
            List<String> args=slots.getOrDefault("args",List.of());List<String> entry=slots.getOrDefault("entry",List.of());
            if(n.opId().equals("service.call")&&!args.isEmpty()){entry=List.of(args.get(0));args=args.subList(1,args.size());}
            Type entryType=entry.size()==1?function.values().get(entry.get(0)).type():null;
            Signature signature=entryType!=null&&entryType.kind()==TypeKind.FUNCTION_REF?graph.signatures().get(entryType.field("signature")):null;
            if(signature==null){if(report)throw error("E_ENFORCEMENT_UNAVAILABLE","ACTOR_TRANSFER_SIGNATURE",n,n.syntax(),"Exact actor entry ownership signature unavailable");return;}
            for(int i=0;i<args.size();i++){
                String id=args.get(i);if(!linear(id))continue;
                if(i>=signature.parameters().size()){guard(n,id,"Require actual bounded actor variadic ownership admission",report);continue;}
                String pass=signature.parameters().get(i).passMode();
                if(pass.equals("MOVE")){consume(state,n,id,LIVE|MOVED|UNKNOWN,consumed,report);guard(n,id,"Move only on actual actor start and retain unknown ownership on interruption",report);}
                else if(pass.equals("COPY")&&report)throw error("E_MEMORY","ACTOR_LINEAR_COPY",n,n.syntax(),"Actor COPY would duplicate linear argument");
                else if(Set.of("BORROW","SHARE_SYNC").contains(pass))guard(n,id,"Require exact approved cross-actor loan or shared scope and observed quiescence",report);
            }
        }
        private void finishTransfer(Node n,State state,Map<String,List<String>> slots,Set<String> consumed,boolean report){
            String op=n.opId(),role=op.equals("ret")?"value":op.equals("error.return")?"error":"exception";
            for(String id:slots.getOrDefault(role,List.of())){
                if(op.equals("resume")){if(report&&!packets.contains(id))throw error("E_MEMORY","RESUME_PACKET_PROVENANCE",n,n.syntax(),"resume has no actual exception-packet provenance");guard(n,id,"Require live active exception packet in exact unwind scope",report);}
                if(op.equals("ret")&&linear(id)){
                    RecordValue policy=record(record(function.syntax().field("attributes")).field("result_policy"));String kind=text(policy,"kind");
                    if(report&&!Set.of("MOVE","RETURN_BORROW","RETURN_SYNC_REFERENCE").contains(kind))throw error("E_MEMORY","RETURN_LINEAR_TRANSFER",n,n.syntax(),"Linear result requires explicit return transfer policy");
                    if(!kind.equals("MOVE"))guard(n,id,"Exact source lifetime and approved returned lease scope",report);
                }
                consume(state,n,id,MOVED,consumed,report);
            }
        }
        private void exitObligations(Node terminal,State state,boolean report){
            if(!report)return;String cause=switch(terminal.opId()){case "ret"->"NORMAL_RETURN";case "error.return"->"RETURN_ERROR";case "exception.raise","resume"->"TYPED_UNWIND";case "trap"->"TRAP_EXIT";default->"";};
            for(var item:state.values.entrySet()){
                String id=item.getKey();int actual=item.getValue();if((actual&(USABLE|UNKNOWN))==0)continue;ValueDef def=function.values().get(id);if(def==null)continue;
                if(packets.contains(id)){guard(terminal,id,"Finish remaining active exception packet only through actual handler/frame outcome",true);continue;}
                if(def.kind()==ValueKind.PARAMETER){RecordValue attrs=record(def.syntax().field("attributes")),binding=record(attrs.field("binding"));if(text(binding,"kind").equals("FIXED")){
                    ParamSpec parameter=function.signature().parameters().stream().filter(p->p.id().equals(text(binding,"signature_param_id"))).findFirst().orElse(null);
                    if(parameter!=null&&Set.of("BORROW","SHARE_SYNC").contains(parameter.passMode())){guard(terminal,id,"Terminate actual call-scoped parameter lease",true);continue;}
                    if(parameter!=null&&parameter.passMode().equals("MOVE")&&cause.equals("NORMAL_RETURN")&&def.type().kind()==TypeKind.CAPABILITY_HANDLE&&"ROOT".equals(def.type().field("kind_id"))
                            &&seq(graph.module().field("entrypoints")).stream().map(R8TypedCore::record).anyMatch(entry->function.id().equals(text(entry,"id")))){
                        guard(terminal,id,"End the exact trusted startup ROOT authority in its original actor scope after normal return and external ownership settlement",true);continue;
                    }
                }}
                Node origin=function.nodes().get(id);if(origin!=null&&origin.opId().equals("alloc")&&text(origin.attributes(),"kind").equals("STACK")){guard(terminal,id,"Release actual frame-owned stack storage at frame exit",true);continue;}
                if(origin!=null&&origin.opId().equals("cleanup.register")&&set(record(origin.attributes().field("condition")),"on_exit").contains(cause)){guard(terminal,id,"Execute matching registered cleanup entry once at actual exit",true);continue;}
                if(def.type().kind()==TypeKind.EFFECT_TOKEN){guard(terminal,id,"Require explicit authorized effect-domain end-of-scope or live successor transfer",true);continue;}
                if(def.type().kind()==TypeKind.REFERENCE&&Set.of("BORROW_READ","BORROW_WRITE").contains(def.type().field("ownership"))){guard(terminal,id,"End exact frame-bounded borrow lease before frame release",true);continue;}
                if(def.type().kind()==TypeKind.REFERENCE&&def.type().field("ownership").equals("NONOWNING")){guard(terminal,id,"End exact nonowning bounded reference scope",true);continue;}
                if(conditionalOwned(def.type())){guard(terminal,id,"Resolve actual active alternative or nullable owned paths before exit",true);continue;}
                boolean cleanup=false;for(String control:state.reservations.getOrDefault(id,Set.of())){
                    Node entry=function.nodes().get(control);if((state.get(control)&(USABLE|UNKNOWN))==0)continue;
                    if(entry!=null&&entry.opId().equals("cleanup.register")){RecordValue condition=record(entry.attributes().field("condition"));if(set(condition,"on_exit").contains(cause)){cleanup=true;break;}}
                    else{cleanup=true;break;}
                }
                if(cleanup||cause.equals("TRAP_EXIT")||(actual&~USABLE)!=0){guard(terminal,id,"Resolve all remaining live ownership and matching armed cleanup before terminal settlement",true);continue;}
                throw error("E_MEMORY","LIVE_OWNER_AT_EXIT",terminal,terminal.syntax(),"Frame exits while exact linear owner remains live without transfer or cleanup: "+id);
            }
        }
        private State edgeTransfer(Edge edge,State state,boolean report){
            Block target=function.blocks().get(edge.targetBlock());State old=state.copy();Set<String> sources=new HashSet<>();Map<String,String> transfers=new LinkedHashMap<>();
            for(Node phi:target.phis())if(linear(phi.id())){
                RecordValue incoming=records(phi.syntax(),"incomings").stream().filter(i->text(i,"edge_id").equals(edge.id())).findFirst().orElseThrow();RecordValue ref=record(incoming.field("value"));
                if(text(ref,"kind").equals("VALUE")){String id=text(ref,"id");if(linear(id)){requireLive(old,phi,id,true,null,report);requireUnreserved(old,phi,id,report);if(!sources.add(id)&&report)throw error("E_MEMORY","PHI_LINEAR_DUPLICATE",phi,ref,"Simultaneous Phi transfer duplicates one existing owner");transfers.put(id,phi.id());}}
            }
            for(String source:sources){state.put(source,MOVED);state.partial.remove(source);state.definitePartial.remove(source);}
            state.reservations.clear();for(var reservation:old.reservations.entrySet()){
                String owner=transfers.getOrDefault(reservation.getKey(),reservation.getKey());Set<String> controls=state.reservations.computeIfAbsent(owner,k->new HashSet<>());
                for(String control:reservation.getValue())controls.add(transfers.getOrDefault(control,control));
            }
            for(Node phi:target.phis())if(linear(phi.id()))newOwner(phi,state,report);
            return state;
        }
        private boolean conditionalOwned(Type type){return type.kind()==TypeKind.VARIANT||type.kind()==TypeKind.UNION||type.kind()==TypeKind.REFERENCE&&bool(type.definition(),"nullable");}
    }
    private static List<String> references(Value raw){List<String> out=new ArrayList<>();ArrayDeque<Value> pending=new ArrayDeque<>();pending.push(raw);while(!pending.isEmpty()){
        Value v=R8SymbolCodec.content(pending.pop());if(v instanceof RecordValue r){if(r.definition().equals("Ref_VALUE"))out.add(text(r,"id"));else for(int i=r.fields().size()-1;i>=0;i--)pending.push(r.fields().get(i).value());}
        else if(v instanceof SequenceValue seq)for(int i=seq.values().size()-1;i>=0;i--)pending.push(seq.values().get(i));
    }return List.copyOf(out);}
    private static Map<String,Set<String>> effects(Graph graph,Map<String,BoundFunction> functions,Set<FlowGuard> guards,Checkpoint checkpoint,EffectResolver resolver){
        Map<String,Set<String>> effects=new LinkedHashMap<>(),calls=new LinkedHashMap<>();for(BoundFunction f:functions.values()){
            Set<String> set=new LinkedHashSet<>(),direct=new LinkedHashSet<>();effects.put(f.function().id(),set);calls.put(f.function().id(),direct);
            for(BoundNode bound:f.nodes()){
                checkpoint.check();Node node=bound.node();set.addAll(localEffects(graph,f.function(),bound,guards,checkpoint,resolver));
                if(Set.of("call.direct","call.indirect","call.foreign","invoke").contains(node.opId())){
                    RecordValue callee=record(node.operands().get(0));String kind=text(callee,"kind"),id=text(callee,"id");
                    if(kind.equals("FUNCTION")&&graph.functions().containsKey(id))direct.add(id);
                    else{Signature sig=resolvedSignature(graph,f.function(),callee);if(sig==null)throw error("E_ENFORCEMENT_UNAVAILABLE","EFFECT_CALL_SIGNATURE",node,callee,"Actual call effect signature unavailable");set.addAll(sig.effects());}
                }
                if(node.opId().equals("cleanup.register")||node.opId().equals("cleanup.execute")||node.opId().equals("once.run")){
                    Signature sig=cleanupOrInitializerSignature(graph,f.function(),node);if(sig==null)throw error("E_ENFORCEMENT_UNAVAILABLE","CLEANUP_EFFECT_SIGNATURE",node,node.syntax(),"Exact cleanup/initializer transitive effect signature unavailable");set.addAll(sig.effects());
                }
            }
        }
        boolean changed=true;while(changed){changed=false;for(String id:effects.keySet())for(String callee:calls.get(id)){checkpoint.check();changed|=effects.get(id).addAll(effects.get(callee));}}
        for(Function function:graph.functions().values())if(!function.effects().containsAll(effects.get(function.id()))||!function.signature().effects().containsAll(effects.get(function.id())))throw error("E_TYPE","DECLARED_EFFECT_CLOSURE",function.syntax().field("effects"),"Actual function/callee effect set exceeds declared Function/Signature effects: "+effects.get(function.id()));
        return effects;
    }
    private static Signature resolveSignatureRef(Graph graph,Value ref){Value actual=R8SymbolCodec.content(ref);if(actual instanceof RecordValue r)return graph.signatures().get(text(r,"id"));return graph.signatures().get(text(actual));}
    private static Signature cleanupOrInitializerSignature(Graph graph,Function function,Node node){
        Value declared=node.attributes().field("signature");boolean once=node.opId().equals("once.run");if(once&&declared!=null)declared=option(declared);Signature explicit=declared==null?null:resolveSignatureRef(graph,declared);
        if(declared!=null&&explicit==null)return null;
        if(node.opId().equals("cleanup.execute"))return explicit;
        RecordValue ref=record(node.operands().get(1));Signature actual=resolvedSignature(graph,function,ref);
        if(actual==null||explicit!=null&&!actual.id().equals(explicit.id()))return null;return actual;
    }
    private static Signature resolvedSignature(Graph graph,Function function,RecordValue ref){String id=text(ref,"id");return switch(text(ref,"kind")){
        case "FUNCTION"->R8ForeignBinding.internalSignature(graph,id);case "IMPORT"->{Decl d=graph.imports().get(id);yield d==null?null:d.signature();}
        case "VALUE"->{ValueDef d=function.values().get(id);yield d!=null&&d.type().kind()==TypeKind.FUNCTION_REF?graph.signatures().get(d.type().field("signature")):null;}default->null;};}
    private static Set<String> localEffects(Graph graph,Function function,BoundNode bound,Set<FlowGuard> guards,Checkpoint checkpoint,EffectResolver resolver){
        Node n=bound.node();String op=n.opId(),service=R8ServiceRegistry.selected(n);Set<String> out=new LinkedHashSet<>();
        if(service!=null){
            if(R8ServiceRegistry.managedVector(n))out.add(op.endsWith("load")?"READ":"WRITE");
            else{
                Set<String> actual=resolver.resolve(graph,function,bound,checkpoint);
                if(actual==null)throw error("E_ENFORCEMENT_UNAVAILABLE","SERVICE_EFFECT_SCOPE_UNRESOLVED",n,n.syntax(),"Actual registered service effect plan unavailable");
                out.addAll(actual);
            }
        }else if(bound.row().get("effects") instanceof Map<?,?> raw){
            Map<String,Object> effects=Json.object(raw);if(effects.get("possible_declared_effects")!=null)out.addAll(Json.array(effects.get("possible_declared_effects")).stream().map(Json::text).toList());
            if(op.equals("load")&&text(n.attributes(),"transfer").equals("COPY"))out.remove("WRITE");
        }else switch(op){
            case "ref.borrow.release"->{out.add("RELEASE");Type reference=operandType(function,n.operands().get(0));if(reference!=null&&reference.kind()==TypeKind.REFERENCE&&reference.field("ownership").equals("SHARED_SYNC"))out.add("SYNC");}
            case "ref.share.sync"->out.add("SYNC");case "ref.subobject"->{ }
            default->throw error("E_ENFORCEMENT_UNAVAILABLE","EFFECT_ROW_UNRESOLVED",n,n.syntax(),"Actual frozen effect row lacks a closed binding");
        }
        if(!DECLARED_EFFECTS.containsAll(out))throw error("E_TYPE","EFFECT_KIND",n,n.syntax(),"Actual effect closure contains unknown kind");return out;
    }
    private static Type operandType(Function function,Value operand){List<String> refs=references(operand);if(refs.size()!=1)return null;ValueDef def=function.values().get(refs.get(0));return def==null?null:def.type();}
}
