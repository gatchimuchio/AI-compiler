package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeFrameAdmission.Root;
import aic.R8TypedCore.Graph;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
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
        private final R8ModuleResolver.ResolvedGraph resolved;private final List<Entry> entries;private final ContentRef evidence;
        private Plan(R8ModuleResolver.ResolvedGraph resolved,List<Entry> entries,ContentRef evidence){
            this.resolved=resolved;this.entries=List.copyOf(entries);this.evidence=evidence;
        }
        R8ModuleResolver.ResolvedGraph resolved(){return resolved;}List<Entry> entries(){return entries;}ContentRef evidence(){return evidence;}
    }
    static Plan bind(R8EvidenceStore store,R8ModuleResolver.ResolvedGraph resolved,List<Entry> entries,R8Budget.Profile budget,
                     String id,R8SymbolJson.Checkpoint check){
        store.verifyPresent(resolved.graphRef());store.verifyPresent(resolved.nativeLinkPlan());
        var seen=new LinkedHashSet<String>();
        for(Entry entry:entries){
            check.check();if(resolved.resolution().modules().size()!=1||resolved.resolution().root().graph()!=entry.graph()
                    ||!seen.add(entry.globalId()+"/"+entry.offset()))throw invalid("Actual static import initialization population differs");
            for(ContentRef ref:List.of(entry.source().evidence(),entry.destination().evidence(),entry.staticSource(),entry.slotPlan(),entry.importResolution(),entry.dependency()))
                store.verifyPresent(ref);
        }
        ContentRef evidence=store.putBytes(id,"application/json",Json.canonicalBytes(Json.obj("kind","NATIVE_STATIC_IMPORT_INITIALIZATION_PLAN",
                "state","COMPILE_PLAN","resolved_graph_ref",resolved.graphRef().wire(),"native_link_plan_ref",resolved.nativeLinkPlan().wire(),
                "entries",entries.stream().map(e->e.wire().value()).toList(),"runtime_initialization","NOT_RUN"),
                budget.cap("per_file_bytes"),Math.toIntExact(budget.cap("parse_depth")),check::check));
        return new Plan(resolved,entries,evidence);
    }
    /** The provider owns protected, once-only admission. Abandoned claims remain unknown and cannot be retried. */
    record Claim(Reg initialize,Reg token){Claim{Objects.requireNonNull(initialize);Objects.requireNonNull(token);}}
    interface Authority {
        Claim beginStaticImports(R8WordBuilder b,Root root,Plan plan,Label denied,Label unknown);
        Reg completeStaticImports(R8WordBuilder b,Root root,Plan plan,Claim claim,Label unknown);
    }
    /** Preflight every loaded address before the first store; publish completion only under the admitted claim. */
    static void emit(R8WordBuilder b,Root root,Plan plan,Authority authority,Supplier<String> ids,Label denied,Label unknown){
        if(plan.entries().isEmpty())return;
        Claim claim=Objects.requireNonNull(authority.beginStaticImports(b,root,plan,denied,unknown));
        Label ready=b.label("static-imports-ready"),owner=b.label("static-imports-owner");
        b.branchZero(claim.initialize(),ready);constant(b,claim.initialize(),1,unknown);nonzero(b,claim.token(),unknown);b.jump(owner);b.mark(owner);
        List<Reg> destinations=new ArrayList<>(),values=new ArrayList<>();
        for(Entry entry:plan.entries()){
            Reg value=b.fresh("static-import-value"),destination=b.fresh("static-import-destination");
            R8NativeSymbolAddress.emitPrivate(b,value,entry.source(),ids,unknown);nonzero(b,value,unknown);
            BigInteger addend=entry.addend();
            if(addend.signum()>0)b.move(value,checkedAdd(b,value,b.literal(addend),unknown));
            else if(addend.signum()<0)b.move(value,checkedSubtract(b,value,b.literal(addend.negate()),unknown));
            nonzero(b,value,unknown);
            R8NativeSymbolAddress.emitPrivate(b,destination,entry.destination(),ids,unknown);nonzero(b,destination,unknown);
            destinations.add(destination);values.add(value);
        }
        for(int i=0;i<destinations.size();i++)b.storeWord(destinations.get(i),0,values.get(i));
        Reg completed=Objects.requireNonNull(authority.completeStaticImports(b,root,plan,claim,unknown));nonzero(b,completed,unknown);
        b.mark(ready);
    }
    private static AicException invalid(String text){return new AicException("E_ENFORCEMENT_UNAVAILABLE",text);}
}
