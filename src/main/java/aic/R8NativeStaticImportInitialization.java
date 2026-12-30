package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeFrameAdmission.Root;
import aic.R8NativeGuardLowering.NativeContext;
import aic.R8TypedCore.Graph;
import java.math.BigInteger;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.Supplier;
import static aic.R8NativeGuardLowering.*;

/** Windows DLL address constants in private process data require the actual loader-bound IAT value. */
final class R8NativeStaticImportInitialization {
    private R8NativeStaticImportInitialization(){}
    record Entry(Graph graph,String globalId,String symbolId,long offset,BigInteger addend,String importId,
                 R8NativeSymbolAddress.Binding source,R8NativeSymbolAddress.Binding destination,
                 ContentRef staticSource,ContentRef slotPlan,ContentRef importResolution,ContentRef dependency){
        Entry{
            for(Object v:List.of(graph,globalId,symbolId,addend,importId,source,destination,staticSource,slotPlan,importResolution,dependency))Objects.requireNonNull(v);
            var from=source.request();var to=destination.request();BigInteger bound=BigInteger.ONE.shiftLeft(63);
            if(offset<0||offset%8!=0||addend.compareTo(bound.negate())<0||addend.compareTo(bound)>=0
                    ||!from.target().equals(graph.target())||!to.target().equals(graph.target())
                    ||!from.moduleId().equals(graph.moduleId())||!to.moduleId().equals(graph.moduleId())
                    ||!from.logicalSymbolId().equals(importId)||from.route()!=R8NativeSymbolAddress.Route.IMPORT_INDIRECT
                    ||from.addend().signum()!=0||!to.logicalSymbolId().equals(globalId)||!to.objectSymbolId().equals(symbolId)
                    ||to.route()!=R8NativeSymbolAddress.Route.DIRECT_LOCAL||!to.addend().equals(BigInteger.valueOf(offset)))
                throw invalid("Actual static import pointer binding differs");
        }
        MapWire wire(){return new MapWire(graph.moduleId(),globalId,symbolId,offset,addend.toString(),importId,
                source.evidence(),destination.evidence(),staticSource,slotPlan,importResolution,dependency);}
    }
    private record MapWire(String module,String global,String symbol,long offset,String addend,String imported,
                           ContentRef source,ContentRef destination,ContentRef staticSource,ContentRef slot,ContentRef resolution,ContentRef dependency){
        java.util.Map<String,Object> value(){return Json.obj("module_id",module,"global_id",global,"symbol_id",symbol,
                "offset_bytes",Long.toString(offset),"addend",addend,"import_id",imported,"source_binding_ref",source.wire(),
                "destination_binding_ref",destination.wire(),"static_data_ref",staticSource.wire(),"slot_ref",slot.wire(),
                "import_resolution_ref",resolution.wire(),"dependency_ref",dependency.wire());}
    }
    static final class Plan {
        private final R8ModuleResolver.ResolvedGraph resolved;private final Graph owner;private final List<Entry> entries;private final ContentRef evidence;
        private final R8NativeSymbolAddress.Binding state;private final boolean loaderRequired;
        private final java.util.Set<Entry> entryIdentities;
        private Plan(R8ModuleResolver.ResolvedGraph resolved,Graph owner,List<Entry> entries,R8NativeSymbolAddress.Binding state,boolean loaderRequired,ContentRef evidence){
            this.resolved=resolved;this.owner=owner;this.entries=List.copyOf(entries);this.state=state;this.loaderRequired=loaderRequired;this.evidence=evidence;
            var identities=java.util.Collections.newSetFromMap(new java.util.IdentityHashMap<Entry,Boolean>());
            identities.addAll(entries);this.entryIdentities=java.util.Collections.unmodifiableSet(identities);
        }
        R8ModuleResolver.ResolvedGraph resolved(){return resolved;}Graph owner(){return owner;}List<Entry> entries(){return entries;}ContentRef evidence(){return evidence;}
        R8NativeSymbolAddress.Binding state(){return state;} boolean loaderRequired(){return loaderRequired;}
        boolean containsEntry(Entry entry){return entryIdentities.contains(entry);}
    }
    static Plan bind(R8EvidenceStore store,R8ModuleResolver.ResolvedGraph resolved,Graph owner,List<Entry> entries,R8NativeSymbolAddress.Binding state,boolean loaderRequired,R8Budget.Profile budget,
                     String id,R8SymbolJson.Checkpoint check){
        store.verifyPresent(resolved.graphRef());store.verifyPresent(resolved.nativeLinkPlan());
        var modules=resolved.resolution().modules().stream().filter(m->m.graph()==owner).toList();
        if(modules.size()!=1||entries.isEmpty()!=(state==null)||loaderRequired&&entries.isEmpty())throw invalid("Actual static import owner or state population differs");
        var module=modules.get(0);
        if(state!=null){
            store.verifyPresent(state.evidence());var request=state.request();
            Map<String,Object> binding=store.readJson(state.evidence());ContentRef declaration=ContentRef.read(binding.get("declaration_ref"));
            store.verifyPresent(declaration);Map<String,Object> actual=store.readJson(declaration);
            if(request.route()!=R8NativeSymbolAddress.Route.DIRECT_LOCAL||request.addend().signum()!=0
                    ||!request.moduleId().equals(module.key().moduleId())||!request.target().equals(owner.target())
                    ||!"NATIVE_STATIC_IMPORT_STATE".equals(actual.get("kind"))||!resolved.graphRef().wire().equals(actual.get("resolved_graph_ref"))
                    ||!module.key().wire().equals(actual.get("module"))||!request.objectSymbolId().equals(actual.get("symbol_id"))
                    ||!"8".equals(actual.get("size_bytes"))||!"8".equals(actual.get("alignment_bytes"))||!"0".equals(actual.get("initial_state")))
                throw invalid("Actual private static import state differs");
        }
        var seen=new LinkedHashSet<String>();
        for(Entry entry:entries){
            check.check();if(owner!=entry.graph()
                    ||!seen.add(entry.globalId()+"/"+entry.offset()))throw invalid("Actual static import initialization population differs");
            for(ContentRef ref:List.of(entry.source().evidence(),entry.destination().evidence(),entry.staticSource(),entry.slotPlan(),entry.importResolution(),entry.dependency()))
                store.verifyPresent(ref);
        }
        ContentRef evidence=store.putBytes(id,"application/json",Json.canonicalBytes(Json.obj("kind","NATIVE_STATIC_IMPORT_INITIALIZATION_PLAN",
                "state","COMPILE_PLAN","resolved_graph_ref",resolved.graphRef().wire(),"module",module.key().wire(),"native_link_plan_ref",resolved.nativeLinkPlan().wire(),
                "entries",entries.stream().map(e->e.wire().value()).toList(),"state_binding_ref",state==null?null:state.evidence().wire(),"loader_required",loaderRequired,
                "runtime_initialization","NOT_RUN"),
                budget.cap("per_file_bytes"),Math.toIntExact(budget.cap("parse_depth")),check::check));
        return new Plan(resolved,owner,entries,state,loaderRequired,evidence);
    }
    /** A private per-image atomic state prevents duplicate initialization, including after an unresolved attempt. */
    static void emit(R8WordBuilder b,Root root,Plan plan,Graph emittingModule,Supplier<String> ids,Label denied,Label unknown){
        if(plan.entries().isEmpty())return;
        if(plan.owner()!=emittingModule)
            throw invalid("Static import initializer cannot reference another object's local symbols");
        Reg absent=b.literal(0);
        R8NativeFrameAdmission.verifyRoot(b,new NativeContext(root.context(),absent,absent,absent),root,denied);
        Reg state=b.fresh("static-import-state");R8NativeSymbolAddress.emitPrivate(b,state,plan.state(),ids,unknown);
        pointer(b,state,8,unknown);
        if(plan.loaderRequired()){
            constant(b,loadWord(b,state,0),2,unknown);physicalFence(b);return;
        }
        initialize(b,plan,state,ids,unknown,false);
    }
    /** Bounded CRT initialization runs before externally reachable process data is published. */
    static void emitLoader(R8WordBuilder b,Plan plan,Supplier<String> ids,Label unknown){
        if(!plan.loaderRequired()||plan.entries().isEmpty())throw invalid("Actual Windows static import loader plan missing");
        Reg state=b.fresh("static-import-loader-state");R8NativeSymbolAddress.emitPrivate(b,state,plan.state(),ids,unknown);
        pointer(b,state,8,unknown);initialize(b,plan,state,ids,unknown,true);
    }
    private static void initialize(R8WordBuilder b,Plan plan,Reg state,Supplier<String> ids,Label unknown,boolean loader){
        Label claim=b.label("static-imports-claim"),occupied=b.label("static-imports-occupied"),
                notRunning=b.label("static-imports-not-running"),publish=b.label("static-imports-publish"),ready=b.label("static-imports-ready");
        b.mark(claim);
        Reg claimed=compareExchangeStatic(b,state,b.literal(0),b.literal(1));b.branchZero(claimed,occupied);
        // Retain preflighted addresses in bounded private stack storage, not in one
        // live virtual register per entry. No process data is changed until all
        // bindings have been resolved and checked.
        long bytes=Math.multiplyExact((long)plan.entries().size(),16L);
        Reg saved=b.scratch(bytes,8).base();
        long slot=0;
        for(Entry entry:plan.entries()){
            Reg value=b.fresh("static-import-value"),destination=b.fresh("static-import-destination");
            R8NativeSymbolAddress.emitPrivate(b,value,entry.source(),ids,unknown);nonzero(b,value,unknown);
            BigInteger addend=entry.addend();
            if(addend.signum()>0)b.move(value,checkedAdd(b,value,b.literal(addend),unknown));
            else if(addend.signum()<0)b.move(value,checkedSubtract(b,value,b.literal(addend.negate()),unknown));
            nonzero(b,value,unknown);
            R8NativeSymbolAddress.emitPrivate(b,destination,entry.destination(),ids,unknown);pointer(b,destination,8,unknown);
            b.storeWord(saved,slot,destination);b.storeWord(saved,Math.addExact(slot,8),value);
            slot=Math.addExact(slot,16);
        }
        Reg destination=b.fresh("static-import-saved-destination"),value=b.fresh("static-import-saved-value");
        for(long offset=0;offset<bytes;offset=Math.addExact(offset,16)){
            b.loadWord(destination,saved,offset);
            b.pointer(destination,plan.entries().get(Math.toIntExact(offset/16)).destination().request().addressSpace());
            b.loadWord(value,saved,Math.addExact(offset,8));
            b.storeWord(destination,0,value);
        }
        physicalFence(b);
        for(long offset=0;offset<bytes;offset=Math.addExact(offset,16)){
            b.loadWord(destination,saved,offset);
            b.pointer(destination,plan.entries().get(Math.toIntExact(offset/16)).destination().request().addressSpace());
            b.loadWord(value,saved,Math.addExact(offset,8));
            equal(b,loadWord(b,destination,0),value,unknown);
        }
        physicalFence(b);
        // An exclusive-store reservation may be lost without changing the state.
        // Only the owner may publish; an unexpected state remains unresolved.
        b.mark(publish);
        Label published=b.label("static-imports-published");
        Reg committed=compareExchangeStatic(b,state,b.literal(1),b.literal(2));b.branchZero(committed,published);
        b.jump(ready);
        b.mark(published);
        if(loader)b.jump(unknown);
        else {constant(b,loadWord(b,state,0),1,unknown);b.jump(publish);}
        b.mark(occupied);
        Reg observed=loadWord(b,state,0);physicalFence(b);
        if(loader){
            // The loader callback must never wait while the loader lock is held.
            constant(b,observed,2,unknown);
        }else{
            // A lost reservation can leave EMPTY. STARTED is never reset or reclaimed.
            b.branchZero(observed,claim);
            b.branchZero(eq(b,observed,b.literal(1)),notRunning);
            b.jump(occupied);
            b.mark(notRunning);
            constant(b,observed,2,unknown);
        }
        b.mark(ready);
    }
    private static AicException invalid(String text){return new AicException("E_ENFORCEMENT_UNAVAILABLE",text);}
}
