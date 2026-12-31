package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8NativeCompilerPreflight.External;
import aic.R8NativeCompilerPreflight.IndirectPopulation;
import aic.R8NativeHelperPlans.FunctionCall;
import aic.R8TypedCore.*;
import aic.R8SymbolCodec.RecordValue;
import java.util.*;

/** Whole resolved program native preselection before any source or generated body is emitted. */
final class R8NativeResolvedCompilation {
    private R8NativeResolvedCompilation(){}
    record Unit(R8NativeCompilation compilation,R8LegalIR.Result legal,R8LoweringPasses.Prepared passes){Unit{for(Object v:List.of(compilation,legal,passes))Objects.requireNonNull(v);}}
    record SemanticCall(Graph caller,R8LegalIR.Operation operation,R8ModuleResolver.Import dependency,R8NativePlanProducer.Call plan,ContentRef owningRegistration){
        SemanticCall{for(Object v:List.of(caller,operation,dependency,plan,owningRegistration))Objects.requireNonNull(v);}
    }
    record LifecycleCall(R8ModuleLifecycle.Entry occurrence,R8NativePlanProducer.Call plan,ContentRef owningRegistration){}
    static Map<Graph,R8NativeSelector.Boundary> prepare(R8EvidenceStore store,List<Unit> units,R8SymbolJson.Checkpoint check){
        if(units.isEmpty())throw invalid("Complete actual resolved native module population required");var resolved=units.get(0).compilation().resolvedGraph();Map<Graph,Unit> byGraph=new IdentityHashMap<>();for(Unit unit:units){check.check();if(unit.compilation().resolvedGraph()!=resolved||unit.passes().legal()!=unit.legal()||byGraph.putIfAbsent(unit.legal().graph(),unit)!=null)throw invalid("Actual resolved native unit identity differs or is duplicated");}
        List<Unit> ordered=new ArrayList<>();for(var module:resolved.resolution().modules()){Unit unit=byGraph.get(module.graph());if(unit==null)throw invalid("Actual resolved module has no admitted native preparation: "+module.key().moduleId());ordered.add(unit);}if(ordered.size()!=units.size())throw invalid("Unresolved native module preparation supplied");
        Map<Graph,R8NativeSectionProducer> sections=new IdentityHashMap<>();for(Unit unit:ordered)sections.put(unit.legal().graph(),unit.compilation().sectionsProducer());
        for(Unit unit:ordered)sections.get(unit.legal().graph()).bindDataReexports(resolved,sections);
        for(Unit unit:ordered)sections.get(unit.legal().graph()).bindFunctionReexports(resolved,sections);
        for(Unit unit:ordered)sections.get(unit.legal().graph()).bindNativeArtifactReexports(resolved);
        for(Unit unit:ordered)sections.get(unit.legal().graph()).prepareGlobalGroups(resolved);
        for(Unit unit:ordered)sections.get(unit.legal().graph()).bindResolvedDataImports(resolved,sections);
        Unit root=byGraph.get(resolved.resolution().root().graph());var sites=new R8NativeActorLowering.Catalog(resolved,ordered.stream().map(Unit::legal).toList());ContentRef siteCatalog=store.putBytes(root.compilation().resolvedArtifactId("semantic-site-catalog"),"application/json",Json.canonicalBytes(sites.wire(),root.compilation().budgetProfile().cap("per_file_bytes"),Math.toIntExact(root.compilation().budgetProfile().cap("parse_depth")),check::check));
        for(Unit unit:ordered)unit.compilation().prepareEntries(unit.legal(),unit.passes(),sites,siteCatalog);List<R8NativeExternalIncomingMaterial.Peer> peers=ordered.stream().map(u->u.compilation().peer()).toList();
        for(Unit unit:ordered)unit.compilation().prepareOwned(peers.stream().filter(p->p.legal().graph()!=unit.legal().graph()).toList());
        for(Unit unit:ordered)sections.get(unit.legal().graph()).bindResolvedFunctionImports(resolved,sections);
        for(Unit unit:ordered){
            check.check();Graph owner=unit.legal().graph();var section=sections.get(owner);
            var entries=section.prepareStaticImportInitialization(resolved);
            var plan=R8NativeStaticImportInitialization.bind(store,resolved,owner,entries,section.staticImportState(),section.staticImportLoaderRequired(),
                    unit.compilation().budgetProfile(),unit.compilation().resolvedArtifactId("static-import-initialization"),check);
            section.installStaticImportInitialization(plan);
        }
        List<R8NativeCompilerMaterial.OwningCallback> callbacks=new ArrayList<>();for(Unit unit:ordered)callbacks.addAll(unit.compilation().material().publishOwningCallbacks());
        List<SemanticCall> semantic=new ArrayList<>();for(Unit unit:ordered)semantic.addAll(semanticCalls(store,resolved,unit,byGraph,check));
        Map<Graph,R8NativeSelector.Boundary> selected=new IdentityHashMap<>();for(Unit unit:ordered){check.check();Graph caller=unit.legal().graph();var compilation=unit.compilation();var lifecycle=new LinkedHashMap<String,LifecycleCall>();if(caller==resolved.resolution().root().graph()&&compilation.requiresExternalLifecycle())for(var occurrences:List.of(resolved.lifecycle().init(),resolved.lifecycle().fini()))for(var occurrence:occurrences)if(occurrence.module().graph()!=caller){var owner=byGraph.get(occurrence.module().graph());var plan=owner.compilation().material().owningLifecycle(occurrence);var actual=new LifecycleCall(occurrence,plan,owner.compilation().publishOwningLifecycle(occurrence,plan));if(lifecycle.putIfAbsent(occurrence.occurrenceId(),actual)!=null)throw invalid("Duplicate actual dependency lifecycle occurrence");}
            selected.put(caller,compilation.bindExternal(callbacks.stream().filter(c->c.caller()==caller).toList(),semantic.stream().filter(c->c.caller()==caller).toList(),lifecycle));}
        List<R8NativeActorWorkerThunk.Binding> workers=new ArrayList<>();for(Unit unit:ordered)workers.addAll(unit.compilation().terminalSources());var catalog=R8NativeActorTerminalCatalog.create(store,root.compilation().budgetProfile(),resolved,peers,workers,root.compilation().resolvedArtifactId("terminal-catalog"),check);for(Unit unit:ordered)unit.compilation().installTerminalCatalog(catalog);
        return Collections.unmodifiableMap(selected);
    }
    private static List<SemanticCall> semanticCalls(R8EvidenceStore store,R8ModuleResolver.ResolvedGraph resolved,Unit caller,Map<Graph,Unit> byGraph,R8SymbolJson.Checkpoint check){
        Graph graph=caller.legal().graph();var compilation=caller.compilation();var source=compilation.material().compilerPreflight();List<SemanticCall> result=new ArrayList<>();for(var operation:caller.legal().operations()){
            check.check();if(!Set.of("call.direct","call.indirect","invoke").contains(operation.opcode()))continue;Node node=operation.node();RecordValue declaration=R8TypedCore.record(node.operands().get(0));String selector=R8TypedCore.text(declaration,"kind"),id=R8TypedCore.text(declaration,"id");if(selector.equals("FUNCTION")&&graph.functions().containsKey(id))continue;
            var raw=R8SymbolCodec.content(node.attributes().field(node.opId().equals("call.indirect")?"expected_signature":"signature"));String signatureId=raw instanceof RecordValue ref?R8TypedCore.text(ref,"id"):R8TypedCore.text(raw);Signature signature=Objects.requireNonNull(graph.signatures().get(signatureId),"Actual typed semantic call signature absent");boolean indirect=selector.equals("VALUE");if(!indirect&&!Set.of("FUNCTION","IMPORT").contains(selector))throw invalid("Actual private semantic call source selector unavailable");
            List<R8ModuleResolver.Import> dependencies=R8NativeExternalCallbacks.expected(resolved,graph,signature,check);if(!indirect){dependencies=dependencies.stream().filter(d->d.declaration().id().equals(id)).toList();if(dependencies.size()!=1)throw invalid("Actual direct private semantic import not independently resolved");}
            var kind=indirect?R8AbiEvidence.CalleeKind.AIC_INDIRECT:R8AbiEvidence.CalleeKind.AIC_IMPORT;List<External> registered=new ArrayList<>();for(var dependency:dependencies){
                check.check();Unit owning=Objects.requireNonNull(byGraph.get(dependency.module().graph()));var entry=Objects.requireNonNull(owning.compilation().entries().get(dependency.function().id()));if(entry.function()!=dependency.function())throw invalid("Actual owning native semantic function entry differs from D10 resolution");var authority=source.externalAuthority(operation,entry,kind,dependency.evidence());var plan=owning.compilation().ownSemanticCall(entry,authority);ContentRef registration=owning.compilation().publishOwningSemantic(graph,operation,dependency,plan);result.add(new SemanticCall(graph,operation,dependency,plan,registration));registered.add(new External(operation.id(),dependency.declaration().id(),plan.actual(),dependency.evidence()));
            }
            if(!indirect)source.registerImported(registered.get(0));else{
                ContentRef proof=store.putBytes(compilation.resolvedArtifactId("indirect-external-population"),"application/json",Json.canonicalBytes(Json.obj("schema","AIC.NativeIndirectExternalPopulation/1","state","CLOSED","operation_id",operation.id(),"typed_ir_ref",compilation.peer().accepted().typedRef().wire(),"signature_sha256",R8ForeignBinding.signatureHash(signature,check),"resolved_graph_ref",resolved.graphRef().wire(),"exact_external_entry_refs",registered.stream().map(c->c.call().entry().ref().wire()).toList(),"exact_external_call_refs",registered.stream().map(c->c.call().ref().wire()).toList(),"exact_dependency_resolution_refs",registered.stream().map(c->c.actualResolution().wire()).toList()),compilation.budgetProfile().cap("per_file_bytes"),Math.toIntExact(compilation.budgetProfile().cap("parse_depth")),check::check));source.registerIndirect(new IndirectPopulation(operation.id(),proof,registered));
            }
        }return List.copyOf(result);
    }
    private static AicException invalid(String message){return new AicException("E_ENFORCEMENT_UNAVAILABLE",message);}
}
