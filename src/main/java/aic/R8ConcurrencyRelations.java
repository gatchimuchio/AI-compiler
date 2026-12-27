package aic;

import java.math.BigInteger;
import java.util.*;

/** Finite observed-event consistency, with the same DP11 relations for live and retained witnesses. */
final class R8ConcurrencyRelations {
    private record E(String id,String actor,BigInteger sequence,String operation,String kind,String observation,
                     Map<String,Object> location,String order,Object read,Object write,String rf,String mo,String sc,Set<String> sw,boolean memory){}
    private record Pair(String from,String to){}
    private static final Set<String> ATOMIC=Set.of("INITIALIZE","ATOMIC_READ","ATOMIC_WRITE","ATOMIC_RMW","CAS_FAILED");
    private static final class Reach {
        final Map<String,Set<String>> next=new HashMap<>();final R8SymbolJson.Checkpoint checkpoint;
        Reach(R8SymbolJson.Checkpoint checkpoint){this.checkpoint=checkpoint;}
        void add(String a,String b){require(!a.equals(b),"Reflexive concurrency relation");next.computeIfAbsent(a,k->new LinkedHashSet<>()).add(b);}
        boolean has(String a,String b){
            if(a.equals(b))return false;Set<String> seen=new HashSet<>();ArrayDeque<String> todo=new ArrayDeque<>(next.getOrDefault(a,Set.of()));
            while(!todo.isEmpty()){checkpoint.check();String v=todo.removeFirst();if(v.equals(b))return true;if(seen.add(v))todo.addAll(next.getOrDefault(v,Set.of()));}return false;
        }
        void acyclic(){Map<String,Integer> indegree=new HashMap<>();for(var e:next.entrySet()){indegree.putIfAbsent(e.getKey(),0);for(String b:e.getValue())indegree.merge(b,1,Integer::sum);}
            ArrayDeque<String> ready=new ArrayDeque<>();indegree.forEach((id,n)->{if(n==0)ready.add(id);});int count=0;
            while(!ready.isEmpty()){checkpoint.check();String a=ready.removeFirst();count++;for(String b:next.getOrDefault(a,Set.of()))if(indegree.merge(b,-1,Integer::sum)==0)ready.add(b);}
            require(count==indegree.size(),"Actual concurrency relation cycle");}
    }
    static void validate(List<Map<String,Object>> eventRows,List<Map<String,Object>> relationRows,R8SymbolJson.Checkpoint checkpoint){
        Map<String,E> events=new LinkedHashMap<>();
        for(Map<String,Object> row:eventRows){
            checkpoint.check();boolean memory="MemoryEvent".equals(row.get("kind"));Map<String,Object> actor=Json.object(row.get("actor"));
            String id=text(row,"event_id"),worker=text(actor,"actor_id")+"/"+text(actor,"generation");
            E e=new E(id,worker,new BigInteger(text(row,"sequence")),memory?text(row,"operation"):"actor",memory?text(row,"semantic_event"):"ACTOR",
                    memory?text(row,"observation"):"KNOWN",memory?optionalMap(row.get("location")):null,memory?optionalText(row.get("order")):null,
                    memory?optional(row.get("read_bits")):null,memory?optional(row.get("write_bits")):null,memory?optionalText(row.get("rf_source")):null,
                    memory?optionalText(row.get("mo_predecessor")):null,memory?optionalText(row.get("sc_predecessor")):null,
                    memory?new LinkedHashSet<>(Json.array(row.get("sw_sources")).stream().map(Json::text).toList()):Set.of(),memory);
            require(events.putIfAbsent(id,e)==null,"Duplicate actual concurrency event identity");
            require(!"UNKNOWN".equals(e.observation),"Unknown event cannot establish complete relations");
        }
        Map<String,Set<Pair>> relations=new HashMap<>();Reach hb=new Reach(checkpoint),dependencies=new Reach(checkpoint);
        for(Map<String,Object> row:relationRows){
            checkpoint.check();String source=text(row,"source"),destination=text(row,"destination"),kind=text(row,"kind");
            require(events.containsKey(source)&&events.containsKey(destination)&&!source.equals(destination),"Actual relation references foreign/self event");
            require(relations.computeIfAbsent(kind,k->new HashSet<>()).add(new Pair(source,destination)),"Duplicate actual relation edge");
            if(kind.equals("SB")||kind.equals("SW"))hb.add(source,destination);
            if(kind.equals("RF")||kind.endsWith("_DEPENDENCY"))dependencies.add(source,destination);
        }
        hb.acyclic();dependencies.acyclic();
        Set<Pair> sb=relations.getOrDefault("SB",Set.of()),sw=relations.getOrDefault("SW",Set.of());
        Map<String,List<E>> actors=new LinkedHashMap<>();
        for(E e:events.values())if(e.memory||sb.stream().anyMatch(p->p.from.equals(e.id)||p.to.equals(e.id)))if(e.observation.equals("KNOWN"))actors.computeIfAbsent(e.actor,k->new ArrayList<>()).add(e);
        Set<Pair> exactSb=new HashSet<>();
        for(List<E> actor:actors.values()){
            actor.sort(Comparator.comparing(E::sequence));E prior=null;
            for(E e:actor){if(prior!=null){require(prior.sequence.compareTo(e.sequence)<0,"Actor sequence is ambiguous");exactSb.add(new Pair(prior.id,e.id));}prior=e;}
        }
        require(sb.equals(exactSb),"Actual SB relation differs from actor program sequence");
        for(Pair edge:relations.getOrDefault("HB",Set.of()))require(hb.has(edge.from,edge.to),"Claimed HB is not SB/SW closure");
        Map<Map<String,Object>,List<E>> locations=new HashMap<>();List<E> scEvents=new ArrayList<>();
        for(E e:events.values())if(e.memory&&e.observation.equals("KNOWN")){
            if(ATOMIC.contains(e.kind)){require(e.location!=null,"Atomic location evidence absent");locations.computeIfAbsent(e.location,k->new ArrayList<>()).add(e);}
            if("SEQ_CST".equals(e.order))scEvents.add(e);
            checkRecorded(e.id,e.rf,relations.getOrDefault("RF",Set.of()),"RF");
            checkRecorded(e.id,e.mo,relations.getOrDefault("MO",Set.of()),"MO");
            checkRecorded(e.id,e.sc,relations.getOrDefault("SC",Set.of()),"SC");
            require(e.sw.equals(incoming(e.id,sw)),"SW event and edge populations differ");
        }
        Map<String,Integer> order=scOrder(scEvents,events);Map<String,Integer> mo=new HashMap<>(),rf=new HashMap<>();Map<String,List<E>> chains=new HashMap<>();
        for(List<E> population:locations.values())validateLocation(population,events,hb,mo,rf,chains,checkpoint);
        validateSw(events,chains,mo,rf,sw,checkpoint);
        for(E a:scEvents)for(E b:scEvents)if(hb.has(a.id,b.id))require(order.get(a.id)<order.get(b.id),"Actual SC order violates happens-before");
        for(List<E> chain:chains.values()){
            for(E a:chain)for(E b:chain){
                checkpoint.check();if(a==b)continue;
                if(hb.has(a.id,b.id))coherence(a,b,mo,rf);
                if(coherentBefore(a,b,mo,rf)){
                    List<E> left=new ArrayList<>(),right=new ArrayList<>();
                    if(order.containsKey(a.id))left.add(a);if(order.containsKey(b.id))right.add(b);
                    for(E fence:scEvents)if(fence.kind.equals("FENCE")){if(hb.has(fence.id,a.id))left.add(fence);if(hb.has(b.id,fence.id))right.add(fence);}
                    for(E x:left)for(E y:right)require(order.get(x.id)<order.get(y.id),"Actual SC order violates coherence/fence constraint");
                }
            }
        }
        validateRaces(events,hb,chains,checkpoint);
    }
    private static void checkRecorded(String destination,String source,Set<Pair> edges,String kind){
        Set<String> actual=incoming(destination,edges);require(source==null?actual.isEmpty():actual.equals(Set.of(source)),"Actual "+kind+" predecessor population differs");
    }
    private static Set<String> incoming(String id,Set<Pair> edges){Set<String> result=new HashSet<>();for(Pair p:edges)if(p.to.equals(id))result.add(p.from);return result;}
    private static Map<String,Integer> scOrder(List<E> scEvents,Map<String,E> events){
        Map<String,E> next=new HashMap<>();E first=null;for(E e:scEvents)if(e.sc==null){require(first==null,"Multiple actual SC roots");first=e;}
        else {E pred=events.get(e.sc);require(pred!=null&&"SEQ_CST".equals(pred.order)&&next.putIfAbsent(e.sc,e)==null,"Invalid actual SC successor");}
        Map<String,Integer> result=new HashMap<>();for(E e=first;e!=null;e=next.get(e.id))require(result.putIfAbsent(e.id,result.size())==null,"Actual SC cycle");
        require(result.size()==scEvents.size(),"Actual SC order is not complete");return result;
    }
    private static void validateLocation(List<E> population,Map<String,E> events,Reach hb,Map<String,Integer> mo,Map<String,Integer> rf,Map<String,List<E>> chains,R8SymbolJson.Checkpoint checkpoint){
        List<E> writes=population.stream().filter(e->e.write!=null).toList();Map<String,E> next=new HashMap<>();List<E> roots=new ArrayList<>();
        for(E e:writes){
            require(e.kind.equals("INITIALIZE")==(e.mo==null),"Atomic MO requires actual initialization root");
            if(e.mo==null)roots.add(e);else {E prior=events.get(e.mo);require(prior!=null&&Objects.equals(prior.location,e.location)&&prior.write!=null&&next.putIfAbsent(e.mo,e)==null,"Invalid atomic MO successor");}
        }
        Set<String> visited=new HashSet<>();Map<String,String> chainByEvent=new HashMap<>();
        for(E root:roots){List<E> chain=new ArrayList<>();int ordinal=0;
            for(E e=root;e!=null;e=next.get(e.id)){checkpoint.check();require(visited.add(e.id),"MO cycle");mo.put(e.id,ordinal++);chainByEvent.put(e.id,root.id);chain.add(e);}
            chains.put(root.id,chain);
        }
        require(visited.size()==writes.size()&&!roots.isEmpty(),"Actual MO population incomplete");
        for(E e:population)if(e.read!=null){
            E source=events.get(e.rf);require(source!=null&&source.write!=null&&Objects.equals(source.location,e.location)&&Objects.equals(source.write,e.read)&&mo.containsKey(source.id),"Actual RF source/type/bits differ");
            rf.put(e.id,mo.get(source.id));String chain=chainByEvent.get(source.id);
            if(e.write!=null)require(e.kind.equals("ATOMIC_RMW")&&Objects.equals(e.mo,e.rf)&&Objects.equals(chain,chainByEvent.get(e.id)),"RMW must read immediate MO predecessor");
            else chains.get(chain).add(e);
        }else require(e.rf==null,"RF without observed read");
        for(E e:population){
            if(Set.of("ATOMIC_READ","CAS_FAILED").contains(e.kind))require(e.read!=null&&e.write==null&&e.mo==null,"Invalid atomic read or failed CAS observation");
            if(e.kind.equals("ATOMIC_WRITE")||e.kind.equals("INITIALIZE"))require(e.read==null&&e.write!=null,"Invalid actual atomic store");
            if(e.kind.equals("ATOMIC_RMW"))require(e.read!=null&&e.write!=null,"Incomplete actual RMW observation");
        }
        for(E a:roots)for(E b:roots)if(a!=b){
            require(hb.has(a.id,b.id)||hb.has(b.id,a.id),"Atomic initialization epochs lack ordered retirement");
            if(!hb.has(a.id,b.id))continue;
            boolean retired=events.values().stream().anyMatch(e->"ref.borrow.release".equals(e.operation)&&"SYNC".equals(e.kind)&&Objects.equals(e.location,a.location)&&hb.has(a.id,e.id)&&hb.has(e.id,b.id));
            require(retired,"Atomic location was reinitialized without actual retirement");
        }
    }
    private static void validateSw(Map<String,E> events,Map<String,List<E>> chains,Map<String,Integer> mo,Map<String,Integer> rf,Set<Pair> sw,R8SymbolJson.Checkpoint checkpoint){
        Map<String,List<E>> byModification=new HashMap<>();
        for(List<E> chain:chains.values()){List<E> mods=chain.stream().filter(e->e.write!=null).sorted(Comparator.comparingInt(e->mo.get(e.id))).toList();for(E e:mods)byModification.put(e.id,mods);}
        for(E destination:events.values())if(destination.memory&&destination.observation.equals("KNOWN")){
            checkpoint.check();Set<String> actual=incoming(destination.id,sw),expected=new LinkedHashSet<>();
            if(destination.rf!=null&&acquire(destination.order))releaseSources(events,byModification,destination.rf,expected);
            if(destination.kind.equals("FENCE")&&acquire(destination.order))for(E read:events.values())
                if(read.rf!=null&&read.actor.equals(destination.actor)&&read.sequence.compareTo(destination.sequence)<0)releaseSources(events,byModification,read.rf,expected);
            if(ATOMIC.contains(destination.kind)||destination.kind.equals("FENCE"))require(actual.equals(expected),"Actual atomic/fence synchronizes-with relation differs from RF/release sequence");
            else if(!actual.isEmpty()){
                require(Set.of("SYNC","ACTOR").contains(destination.kind),"SW cannot arise from ordinary access");
                for(String source:actual)require(Set.of("SYNC","ACTOR").contains(events.get(source).kind),"Actual non-atomic SW source lacks matching sync/actor event");
            }
        }
    }
    private static void releaseSources(Map<String,E> events,Map<String,List<E>> byModification,String rf,Set<String> result){
        List<E> mods=byModification.get(rf);require(mods!=null,"Release sequence source absent from MO");int index=0;
        while(index<mods.size()&&!mods.get(index).id.equals(rf))index++;
        require(index<mods.size(),"Actual RF source absent from MO sequence");
        for(int i=index;i>=0;i--){
            E write=mods.get(i);if(release(write.order))result.add(write.id);
            for(E fence:events.values())if(fence.kind.equals("FENCE")&&release(fence.order)&&fence.actor.equals(write.actor)&&fence.sequence.compareTo(write.sequence)<0)result.add(fence.id);
            if(!write.kind.equals("ATOMIC_RMW"))break;
        }
    }
    private static void coherence(E a,E b,Map<String,Integer> mo,Map<String,Integer> rf){
        Integer am=mo.get(a.id),bm=mo.get(b.id),ar=rf.get(a.id),br=rf.get(b.id);
        if(am!=null&&bm!=null)require(am<bm,"Write-write coherence violated");
        if(am!=null&&br!=null)require(am<=br,"Write-read coherence violated");
        if(ar!=null&&bm!=null)require(ar<bm,"Read-write coherence violated");
        if(ar!=null&&br!=null)require(ar<=br,"Read-read coherence violated");
    }
    private static boolean coherentBefore(E a,E b,Map<String,Integer> mo,Map<String,Integer> rf){
        Integer am=mo.get(a.id),bm=mo.get(b.id),ar=rf.get(a.id),br=rf.get(b.id);
        return am!=null&&bm!=null&&am<bm||am!=null&&br!=null&&am<=br||ar!=null&&bm!=null&&ar<bm||ar!=null&&br!=null&&ar<br;
    }
    private static void validateRaces(Map<String,E> events,Reach hb,Map<String,List<E>> chains,R8SymbolJson.Checkpoint checkpoint){
        Map<String,E> initialization=new HashMap<>();
        for(var chain:chains.entrySet())for(E event:chain.getValue())initialization.put(event.id,events.get(chain.getKey()));
        List<E> memory=events.values().stream().filter(e->e.location!=null&&e.observation.equals("KNOWN")).toList();
        for(int i=0;i<memory.size();i++)for(int j=i+1;j<memory.size();j++){
            checkpoint.check();E a=memory.get(i),b=memory.get(j);if(!overlap(a.location,b.location))continue;
            boolean ordinaryA=a.kind.startsWith("ORDINARY_"),ordinaryB=b.kind.startsWith("ORDINARY_");
            if(ordinaryA&&ordinaryB&&!a.actor.equals(b.actor)&&(a.kind.equals("ORDINARY_WRITE")||b.kind.equals("ORDINARY_WRITE")))
                require(hb.has(a.id,b.id)||hb.has(b.id,a.id),"Actual checked ordinary access race");
            if(ordinaryA&&ATOMIC.contains(b.kind)||ordinaryB&&ATOMIC.contains(a.kind)){
                E ordinary=ordinaryA?a:b,atomic=ordinaryA?b:a;
                E initial=initialization.get(atomic.id);
                boolean beforeInit=initial!=null&&hb.has(ordinary.id,initial.id);
                boolean afterRetire=events.values().stream().anyMatch(e->e.kind.equals("SYNC")&&e.operation.equals("ref.borrow.release")&&Objects.equals(e.location,atomic.location)
                        &&hb.has(atomic.id,e.id)&&hb.has(e.id,ordinary.id));
                require(beforeInit||afterRetire,"Ordinary access overlaps live registered atomic location");
            }
            if(ATOMIC.contains(a.kind)&&ATOMIC.contains(b.kind)&&!Objects.equals(a.location,b.location))
                require(events.values().stream().anyMatch(e->e.kind.equals("SYNC")&&e.operation.equals("ref.borrow.release")
                        &&(Objects.equals(e.location,a.location)&&hb.has(a.id,e.id)&&hb.has(e.id,b.id)||Objects.equals(e.location,b.location)&&hb.has(b.id,e.id)&&hb.has(e.id,a.id))),
                        "Overlapping atomic locations have different live keys");
        }
    }
    private static boolean overlap(Map<String,Object> a,Map<String,Object> b){
        if(!Objects.equals(a.get("allocation_id"),b.get("allocation_id"))||!Objects.equals(a.get("generation"),b.get("generation")))return false;
        BigInteger ao=new BigInteger(text(a,"offset_bytes")),bo=new BigInteger(text(b,"offset_bytes"));
        return ao.compareTo(bo.add(new BigInteger(text(b,"size_bytes"))))<0&&bo.compareTo(ao.add(new BigInteger(text(a,"size_bytes"))))<0;
    }
    private static boolean acquire(String o){return o!=null&&Set.of("ACQUIRE","ACQ_REL","SEQ_CST").contains(o);}
    private static boolean release(String o){return o!=null&&Set.of("RELEASE","ACQ_REL","SEQ_CST").contains(o);}
    private static Object optional(Object raw){Map<String,Object> map=Json.object(raw);return "KNOWN".equals(map.get("kind"))?map.get("value"):null;}
    private static String optionalText(Object raw){Object value=optional(raw);return value==null?null:Json.text(value);}
    private static Map<String,Object> optionalMap(Object raw){Object value=optional(raw);return value==null?null:Json.object(value);}
    private static String text(Map<String,Object> map,String key){return Json.text(map.get(key));}
    private static void require(boolean condition,String reason){if(!condition)throw new AicException("E_ARTIFACT_CONFLICT",reason);}
}
