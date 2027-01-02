package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8ObjectModel.*;
import aic.R8Product.Target;
import aic.R8StaticLinker.*;
import aic.R8SymbolJson.Checkpoint;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.util.*;

/** D15 controlled complete-input selection: re-emit actual surviving source contributions as relocatable objects. */
final class R8NativeLinkStaging {
    private static final String MEDIA = "application/octet-stream";
    private R8NativeLinkStaging() {}

    record Source(String objectId, ContentRef object, ContentRef format, ContentRef sourceMap) {
        Source { identity(objectId); Objects.requireNonNull(object); Objects.requireNonNull(format); Objects.requireNonNull(sourceMap); }
    }
    record Staged(String objectId, ContentRef original, ContentRef object, ContentRef observation, ContentRef provenance, Plan plan) {}
    record Result(List<Staged> objects, ContentRef selection, ContentRef groupSelection, ContentRef ordersAndSymbols,
                  ContentRef sections, ContentRef relocations, List<Obligation> adapterObligations) {
        Result { objects = List.copyOf(objects); adapterObligations = List.copyOf(adapterObligations); }
    }
    record Selection(R8NativeLinkBindings.Bound bindings, Result staging, List<R8NativeLinkCommand.Export> publicExports) {
        Selection { Objects.requireNonNull(bindings); Objects.requireNonNull(staging); publicExports=List.copyOf(publicExports); }
    }

    /** Resolve and stage the actual completed object population against the retained D10 graph. */
    static Selection select(R8EvidenceStore store,R8StageJournal journal,R8ModuleResolver.ResolvedGraph resolved,
            List<R8NativeObjectPipeline.Written> written,List<R8NativeLinkBindings.RuntimeRegistration> startup,
            long logicalBase,long maximumBytes,R8Budget.Profile budget,String prefix,Checkpoint check){
        check.check();store.checkpointGuarded();require(!written.isEmpty()&&maximumBytes>0
                &&maximumBytes<=budget.cap("total_artifact_bytes"),"Actual native object selection population or bound differs");
        var target=resolved.resolution().root().graph().target();
        List<R8NativeLinkBindings.ObjectEvidence> objects=new ArrayList<>();List<Source> sources=new ArrayList<>();
        Set<String> exports=new LinkedHashSet<>();
        for(var item:written){
            check.check();var actual=item.actual();
            require(journal.view(item.operation()).status()==R8StageJournal.Status.PASS
                    &&item.encoded().lower().context().actualPlatform().compilerInstallation().resolved()==resolved
                    &&journal.requireOutput(item.operation(),R8StageJournal.Role.OBJECT,"ACTUAL_OBJECT_BYTES").equals(actual.emitted().objectRef()),
                    "Actual native object is not the completed selected build occurrence");
            objects.add(actual);var output=actual.emitted();
            sources.add(new Source(actual.id(),output.objectRef(),output.formatRef(),output.sourceMap()));
            for(var export:actual.exports()){
                if(!export.nativeArtifactReexport()){exports.add(export.nativeName());continue;}
                var symbol=actual.symbols().stream().filter(s->s.symbol().id().equals(export.symbolId())).toList();
                require(symbol.size()==1,"Native artifact re-export lacks its exact emitted import symbol");
                exports.add(symbol.get(0).symbol().name());
            }
        }
        var bindings=R8NativeLinkBindings.bind(store,target,resolved,objects,startup,budget,prefix+"-bindings",check);
        List<R8StaticLinker.Input> inputs=bindings.objects().values().stream()
                .map(R8StaticLinker.ObjectInput::new).map(x->(R8StaticLinker.Input)x).toList();
        var request=new R8StaticLinker.Request(target,inputs,List.copyOf(exports),false,logicalBase,maximumBytes,
                bindings.approvedSelections(),bindings.dependencies());
        var selected=R8StaticLinker.resolve(request,check);
        ContentRef proof=evidence(store,budget,prefix+"-selection",selected.wire(),check);
        Result staged=retain(store,selected,proof,sources,budget,prefix+"-staged",check);
        return new Selection(bindings,staged,publicExports(store,objects,bindings,selected,staged,budget,prefix,check));
    }

    private record PublicCandidate(SymbolId symbol,R8NativeSectionProducer.ExportBinding binding,
                                   R8ObjectWriter.SymbolInput input) {}
    private record PeForwarder(String module,String targetName,R8NativeLinkBindings.LockedArtifact provider,
                               R8NativeLinkBindings.LockedArtifact importLibrary,Map<String,Object> export,
                               Map<String,Object> importBinding,long memberOffset) {}
    private record MachReexport(String installName,R8NativeLinkBindings.LockedArtifact provider,Map<String,Object> export) {}

    /** Project explicitly declared exports onto the actual selected native definitions. */
    private static List<R8NativeLinkCommand.Export> publicExports(R8EvidenceStore store,
            List<R8NativeLinkBindings.ObjectEvidence> objects,R8NativeLinkBindings.Bound bindings,
            R8StaticLinker.Result selected,Result staged,R8Budget.Profile budget,String prefix,Checkpoint check){
        Map<SymbolId,SymbolBinding> resolutions=new LinkedHashMap<>();
        for(SymbolBinding binding:selected.symbols())
            require(resolutions.putIfAbsent(binding.reference(),binding)==null,"Duplicate native selected symbol binding");
        Map<String,List<PublicCandidate>> byName=new LinkedHashMap<>();
        Map<String,Staged> stagedObjects=new LinkedHashMap<>();
        for(Staged object:staged.objects())require(stagedObjects.putIfAbsent(object.objectId(),object)==null,"Duplicate staged native object");
        List<R8NativeLinkCommand.Export> result=new ArrayList<>();
        var target=objects.get(0).emitted().plan().target();
        for(var object:objects)for(var export:object.exports()){
            check.check();store.verifyPresent(export.proof());
            var found=object.symbols().stream().filter(s->s.symbol().id().equals(export.symbolId())).toList();
            require(found.size()==1,"Declared native export lacks its exact produced symbol");
            var input=found.get(0);var symbol=input.symbol();Map<String,Object> proof=store.readJson(export.proof());
            String exportKind=linkExportKind(symbol.kind());
            require("NATIVE_EXPORT_BINDING".equals(proof.get("kind"))&&export.declarationModule().wire().equals(proof.get("declared_module"))&&export.declarationId().equals(proof.get("declared_export_id"))
                    &&input.planRef().wire().equals(proof.get("actual_symbol_plan")),"Declared native export differs from its actual typed symbol plan");
            SymbolId id=new SymbolId(object.id(),symbol.id());
            if(export.peForwarder()){
                require((target==Target.T_WX||target==Target.T_WA)&&symbol.definition().equals("UNDEFINED")
                        &&Objects.equals(export.forwarderProviderName(),proof.get("native_forwarder_provider_name"))
                        &&Objects.equals(export.forwarderDependencyId(),proof.get("native_forwarder_dependency_id")),
                        "Declared PE forwarder differs from its exact native import binding");
                Linkage linkage=bindings.objects().get(object.id()).linkage().get(symbol.id());
                SymbolBinding resolution=resolutions.get(id);
                require(linkage!=null&&export.forwarderDependencyId().equals(linkage.dependencyId())&&resolution!=null
                        &&resolution.state().equals("NATIVE_DEPENDENCY_REQUIRED")&&resolution.definition()==null
                        &&export.forwarderDependencyId().equals(resolution.dependencyId()),
                        "Declared PE forwarder does not retain its exact unresolved native dependency");
                Map<String,Object> route=store.readJson(ContentRef.read(proof.get("actual_binding_proof")));
                require("NATIVE_PE_FORWARDER_REEXPORT_DECLARATION".equals(route.get("kind"))
                        &&target.id.equals(route.get("target"))&&export.forwarderProviderName().equals(route.get("provider_native_name"))
                        &&export.forwarderDependencyId().equals(route.get("provider_dependency_id")),
                        "Declared PE forwarder source differs from the selected D10 provider");
                String providerKind=Json.text(route.get("provider_kind"));
                require(exportKind.equals(providerExportKind(providerKind)),"PE forwarder source and locked provider export kinds differ");
                PeForwarder forwarder=peForwarder(store,bindings,linkage,export.forwarderProviderName(),symbol.name(),providerKind,check);
                Staged selectedObject=stagedObjects.get(object.id());
                require(selectedObject!=null,"Selected PE forwarder import has no actual staged source object");
                String visibility=Json.text(Json.object(route.get("d10_export_symbol")).get("visibility"));
                if(Set.of("HIDDEN","INTERNAL").contains(visibility))continue;
                require(Set.of("DEFAULT","PROTECTED").contains(visibility),"Unrecognized PE re-export visibility");
                String name=export.nativeName(),targetName=forwarder.targetName();
                ContentRef publicProof=evidence(store,budget,prefix+"-pe-forwarder-export-"+result.size(),Json.obj(
                        "kind","ACTUAL_NATIVE_PE_FORWARDER_EXPORT","state","SELECTED","target",target.id,"native_name",name,"actual_symbol_name",targetName,"export_kind",exportKind,
                        "declared_export_id",export.declarationId(),
                        "version",null,"ordinal",null,"noname",false,"selected_symbol",id.wire(),
                        "selected_object_ref",selectedObject.object().wire(),"selected_object_observation_ref",selectedObject.observation().wire(),
                        "actual_selection_ref",staged.selection().wire(),
                        "actual_declarations",List.of(Json.obj("symbol",id.wire(),"declaration_ref",export.proof().wire(),"original_symbol_plan_ref",input.planRef().wire())),
                        "forwarder_module",forwarder.module(),"forwarder_name",export.forwarderProviderName(),"forwarder_target",targetName,
                        "provider_dependency_id",linkage.dependencyId(),"provider_artifact_ref",forwarder.provider().artifact().wire(),
                        "provider_resolution_ref",forwarder.provider().resolution().wire(),"provider_dependency_lock_ref",forwarder.provider().dependencyLock().wire(),
                        "provider_sha256",forwarder.provider().artifact().sha256(),"provider_native_export",forwarder.export(),
                        "provider_native_declaration_ref",route.get("provider_native_declaration_ref"),
                        "import_library_ref",forwarder.importLibrary().artifact().wire(),"import_library_resolution_ref",forwarder.importLibrary().resolution().wire(),
                        "import_member_header_offset",forwarder.memberOffset(),"import_binding",forwarder.importBinding(),
                        "d10_forwarder_declaration_ref",ContentRef.read(proof.get("actual_binding_proof")).wire(),
                        "d10_export_symbol",route.get("d10_export_symbol")),check);
                result.add(new R8NativeLinkCommand.Export(name,targetName,null,null,false,publicProof,"PE_FORWARDER",
                        export.forwarderProviderName(),export.forwarderDependencyId(),forwarder.module(),export.declarationId(),exportKind));
                continue;
            }
            if(export.machReexport()){
                require((target==Target.T_MX||target==Target.T_MA)&&symbol.definition().equals("UNDEFINED")
                        &&Objects.equals(export.forwarderProviderName(),proof.get("native_artifact_provider_name"))
                        &&Objects.equals(export.forwarderDependencyId(),proof.get("native_artifact_dependency_id")),
                        "Declared Mach-O re-export differs from its exact native import binding");
                Linkage linkage=bindings.objects().get(object.id()).linkage().get(symbol.id());
                SymbolBinding resolution=resolutions.get(id);
                require(linkage!=null&&export.forwarderDependencyId().equals(linkage.dependencyId())&&resolution!=null
                        &&resolution.state().equals("NATIVE_DEPENDENCY_REQUIRED")&&resolution.definition()==null
                        &&export.forwarderDependencyId().equals(resolution.dependencyId()),
                        "Declared Mach-O re-export does not retain its exact unresolved native dependency");
                Map<String,Object> route=store.readJson(ContentRef.read(proof.get("actual_binding_proof")));
                require("NATIVE_MACHO_EXTERNAL_ARTIFACT_REEXPORT_DECLARATION".equals(route.get("kind"))
                        &&target.id.equals(route.get("target"))&&export.forwarderProviderName().equals(route.get("provider_native_name"))
                        &&export.forwarderDependencyId().equals(route.get("provider_dependency_id")),
                        "Declared Mach-O re-export source differs from the selected D10 provider");
                MachReexport reexport=machReexport(store,target,bindings,linkage,export.forwarderProviderName(),check);
                Staged selectedObject=stagedObjects.get(object.id());
                require(selectedObject!=null,"Selected Mach-O re-export import has no actual staged source object");
                String visibility=Json.text(Json.object(route.get("d10_export_symbol")).get("visibility"));
                if(Set.of("HIDDEN","INTERNAL").contains(visibility))continue;
                require(Set.of("DEFAULT","PROTECTED").contains(visibility),"Unrecognized Mach-O re-export visibility");
                String name=export.nativeName(),providerName=export.forwarderProviderName();
                ContentRef publicProof=evidence(store,budget,prefix+"-macho-reexport-export-"+result.size(),Json.obj(
                        "kind","ACTUAL_NATIVE_MACHO_REEXPORT_EXPORT","state","SELECTED","target",target.id,"native_name",name,"actual_symbol_name",providerName,"export_kind",exportKind,
                        "version",null,"ordinal",null,"noname",false,"declared_export_id",export.declarationId(),"selected_symbol",id.wire(),
                        "selected_object_ref",selectedObject.object().wire(),"selected_object_observation_ref",selectedObject.observation().wire(),
                        "actual_selection_ref",staged.selection().wire(),
                        "actual_declarations",List.of(Json.obj("symbol",id.wire(),"declaration_ref",export.proof().wire(),"original_symbol_plan_ref",input.planRef().wire())),
                        "provider_native_name",providerName,"provider_dependency_id",linkage.dependencyId(),"provider_install_name",reexport.installName(),
                        "provider_artifact_ref",reexport.provider().artifact().wire(),"provider_resolution_ref",reexport.provider().resolution().wire(),
                        "provider_dependency_lock_ref",reexport.provider().dependencyLock().wire(),"provider_sha256",reexport.provider().artifact().sha256(),
                        "provider_native_export",reexport.export(),"provider_native_declaration_ref",route.get("provider_native_declaration_ref"),
                        "d10_reexport_declaration_ref",ContentRef.read(proof.get("actual_binding_proof")).wire(),"d10_export_symbol",route.get("d10_export_symbol"),
                        "visibility",visibility),check);
                result.add(new R8NativeLinkCommand.Export(name,providerName,null,null,false,publicProof,"MACHO_REEXPORT",
                        providerName,linkage.dependencyId(),reexport.installName(),export.declarationId(),exportKind));
                continue;
            }
            require(symbol.name().equals(export.nativeName())&&symbol.definition().equals("SECTION")&&Set.of("GLOBAL","WEAK").contains(symbol.binding())
                    &&bindings.objects().get(object.id()).linkage().containsKey(symbol.id())&&resolutions.containsKey(id),
                    "Declared native export lacks exact selected native definition");
            byName.computeIfAbsent(export.nativeName(),unused->new ArrayList<>()).add(new PublicCandidate(id,export,input));
        }
        int ordinal=0;
        for(var entry:byName.entrySet()){
            check.check();String name=entry.getKey();SymbolId winner=null;String visibility=null;
            List<Map<String,Object>> candidates=new ArrayList<>();
            for(PublicCandidate candidate:entry.getValue()){
                SymbolBinding resolution=resolutions.get(candidate.symbol());
                require(resolution.definition()!=null,"Declared native export has no selected definition: "+name);
                if(winner==null){winner=resolution.definition();visibility=candidate.input().symbol().visibility();}
                require(winner.equals(resolution.definition())&&visibility.equals(candidate.input().symbol().visibility()),
                        "Declared native export candidates disagree on selected definition or visibility: "+name);
                candidates.add(Json.obj("symbol",candidate.symbol().wire(),"declaration_ref",candidate.binding().proof().wire(),
                        "original_symbol_plan_ref",candidate.input().planRef().wire()));
            }
            Staged object=stagedObjects.get(winner.objectId());
            require(object!=null,"Selected public native definition has no staged object: "+name);
            SymbolId selectedId=winner;
            var matches=object.plan().symbols().stream().filter(s->s.id().equals(selectedId.symbolId())).toList();
            require(matches.size()==1,"Selected public native symbol is absent from staged object: "+name);
            Symbol symbol=matches.get(0);
            String exportKind=linkExportKind(symbol.kind());
            require(symbol.definition().equals("SECTION")&&Set.of("GLOBAL","WEAK").contains(symbol.binding())
                    &&name.equals(symbol.name())&&visibility.equals(symbol.visibility()),"Selected native export definition differs: "+name);
            Linkage linkage=bindings.objects().get(winner.objectId()).linkage().get(winner.symbolId());
            require(linkage!=null&&linkage.version().equals("UNVERSIONED"),"Declared AIC export has an unexpected native symbol version");
            // Hidden and internal symbols remain available to the linker without entering the dynamic export table.
            if(Set.of("HIDDEN","INTERNAL").contains(visibility))continue;
            require(Set.of("DEFAULT","PROTECTED").contains(visibility),"Unrecognized native export visibility");
            ContentRef proof=evidence(store,budget,prefix+"-public-export-"+ordinal++,Json.obj(
                    "kind","ACTUAL_NATIVE_PUBLIC_EXPORT","state","SELECTED","native_name",name,"actual_symbol_name",symbol.name(),"export_kind",exportKind,
                    "version",null,"ordinal",null,"noname",false,"visibility",visibility,"selected_symbol",winner.wire(),
                    "selected_object_ref",object.object().wire(),"selected_object_observation_ref",object.observation().wire(),
                    "actual_selection_ref",staged.selection().wire(),"actual_declarations",candidates),check);
            result.add(new R8NativeLinkCommand.Export(name,symbol.name(),null,null,false,proof,null,null,null,null,null,exportKind));
        }
        return List.copyOf(result);
    }

    private static String linkExportKind(String symbolKind){
        return switch(symbolKind){case "FUNCTION"->"CODE";case "OBJECT"->"DATA";case "TLS"->"TLS";default->throw new AicException("E_LINK","Declared public symbol has no supported native export kind");};
    }
    private static String providerExportKind(String providerKind){
        return switch(providerKind){case "FUNCTION"->"CODE";case "DATA"->"DATA";default->throw new AicException("E_LINK","PE forwarder provider has no supported native export kind");};
    }

    /** Resolve the exact PE module token through a locked import-library member and its locked DLL. */
    private static PeForwarder peForwarder(R8EvidenceStore store,R8NativeLinkBindings.Bound bindings,Linkage linkage,
            String providerName,String importSymbol,String providerKind,Checkpoint check){
        require(Set.of("FUNCTION","DATA").contains(providerKind)&&linkage.dependencyId()!=null,
                "PE forwarder lacks a typed native provider dependency");
        List<R8NativeLinkBindings.LockedArtifact> providers=bindings.nativeArtifacts().stream()
                .filter(a->a.id().equals(linkage.dependencyId())&&a.role().equals("LOADER_IMAGE")).toList();
        require(providers.size()==1,"PE forwarder provider is not one exact locked loader image");
        var provider=providers.get(0);store.verifyPresent(provider.artifact());store.verifyPresent(provider.resolution());
        List<Map<String,Object>> providerExports=Json.array(provider.nativeObservation().get("exports")).stream().map(Json::object)
                .filter(e->providerName.equals(e.get("name"))&&(providerKind.equals("FUNCTION")?"CODE":"DATA").equals(e.get("kind"))).toList();
        require(providerExports.size()==1,"Locked PE provider lacks one direct named export of the requested kind");
        Map<String,Object> resolution=store.readJson(provider.resolution());
        Map<String,Object> acquisition=Json.object(resolution.get("actual_acquisition"));
        String absolute=Json.text(acquisition.get("absolute_path"));
        String base=java.nio.file.Path.of(absolute).getFileName().toString();
        Map<String,Object> loader=Json.object(provider.nativeObservation().get("loader"));
        Set<String> moduleNames=new LinkedHashSet<>();moduleNames.add(base.toLowerCase(Locale.ROOT));
        if(loader.get("export_library") instanceof String exported&&!exported.isBlank())moduleNames.add(exported.toLowerCase(Locale.ROOT));
        List<PeForwarder> matches=new ArrayList<>();
        for(var library:bindings.nativeArtifacts()){
            check.check();if(!library.role().equals("IMPORT_LIBRARY")||!library.loaderProviders().contains(provider.id()))continue;
            for(Object raw:Json.array(library.nativeObservation().get("members"))){
                Map<String,Object> member=Json.object(raw);if(!"SHORT_IMPORT".equals(member.get("member_kind")))continue;
                Map<String,Object> binding=Json.object(member.get("import_binding"));String dll=Json.text(binding.get("dll"));
                String importType=String.valueOf(binding.get("import_type"));boolean typed=providerKind.equals("FUNCTION")?importType.equals("0")
                        :Set.of("1","2").contains(importType);
                if(moduleNames.contains(dll.toLowerCase(Locale.ROOT))&&providerName.equals(binding.get("imported_name"))&&typed
                        &&Json.array(member.get("eligible_symbols")).contains(importSymbol))
                    matches.add(new PeForwarder(dll,dll+"."+providerName,provider,library,providerExports.get(0),binding,
                            exactJsonLong(member.get("header_offset"))));
            }
            for(Object raw:Json.array(library.nativeObservation().getOrDefault("long_form_import_bindings",List.of()))){
                Map<String,Object> binding=Json.object(raw);String dll=Json.text(binding.get("dll"));
                boolean symbolMatch=providerKind.equals("FUNCTION")?importSymbol.equals(binding.get("public_symbol"))
                        :importSymbol.equals(binding.get("pointer_symbol"))&&binding.get("public_symbol")==null;
                if(moduleNames.contains(dll.toLowerCase(Locale.ROOT))&&providerName.equals(binding.get("imported_name"))&&symbolMatch)
                    matches.add(new PeForwarder(dll,dll+"."+providerName,provider,library,providerExports.get(0),binding,
                            exactJsonLong(binding.get("member_header_offset"))));
            }
        }
        require(matches.size()==1,"PE forwarder lacks one exact locked import-library-to-DLL symbol binding");
        return matches.get(0);
    }

    /** Resolve an exact Mach-O re-export against one directly locked provider dylib and export-trie entry. */
    private static MachReexport machReexport(R8EvidenceStore store,Target target,R8NativeLinkBindings.Bound bindings,Linkage linkage,
            String providerName,Checkpoint check){
        require(target==Target.T_MX||target==Target.T_MA,"Mach-O re-export provider is requested for a non-Mach target");
        require(linkage.dependencyId()!=null,"Mach-O re-export lacks its native provider dependency identity");
        List<R8NativeLinkBindings.LockedArtifact> providers=bindings.nativeArtifacts().stream()
                .filter(a->a.id().equals(linkage.dependencyId())&&a.role().equals("LOCKED_LIBRARY")).toList();
        require(providers.size()==1,"Mach-O re-export provider is not one exact locked library");
        var provider=providers.get(0);store.verifyPresent(provider.artifact());store.verifyPresent(provider.resolution());store.verifyPresent(provider.dependencyLock());
        require("MACHO64".equals(provider.nativeObservation().get("format"))&&target.id.equals(provider.nativeObservation().get("target")),
                "Locked Mach-O re-export provider image format/target differs");
        Map<String,Object> loader=Json.object(provider.nativeObservation().get("loader"));
        String installName=Json.text(loader.get("install_name"));
        List<Map<String,Object>> exports=Json.array(provider.nativeObservation().get("exports")).stream().map(Json::object)
                .filter(row->providerName.equals(row.get("name"))&&row.get("address")!=null&&row.get("provider")==null&&row.get("resolver")==null).toList();
        require(!installName.isBlank()&&exports.size()==1,"Locked Mach-O provider lacks one exact install name and direct native export");
        check.check();
        return new MachReexport(installName,provider,exports.get(0));
    }

    private static long exactJsonLong(Object value){
        if(!(value instanceof java.math.BigDecimal number))throw invalid("PE forwarder import-library member offset is not an exact JSON integer");
        try{return number.longValueExact();}catch(ArithmeticException failure){throw invalid("PE forwarder import-library member offset exceeds the supported range");}
    }

    private record Span(long oldOffset, long size, long newOffset, String kind, List<String> sources) {
        Span { sources = List.copyOf(sources); }
        long oldEnd() { return oldOffset + size; }
        long newEnd() { return newOffset + size; }
        Map<String, Object> wire() { return Json.obj("original_offset", n(oldOffset), "size_bytes", n(size), "staged_offset", n(newOffset),
                "kind", kind, "source_ids", sources); }
    }
    private record SectionRewrite(Section original, Section staged, List<Span> kept, List<Map<String,Object>> retired, boolean repacked) {
        SectionRewrite { kept = List.copyOf(kept); retired = List.copyOf(retired); }
        boolean removed() { return staged == null; }
        long coordinate(long old, long width) {
            require(old >= 0 && width >= 0 && old <= original.logicalSize() && width <= original.logicalSize() - old, "Original selected object reference exceeds source extent");
            if (removed()) return -1;
            if (!repacked) return old;
            for (Span span : kept) if (old >= span.oldOffset() && old < span.oldEnd()) {
                require(width <= span.oldEnd() - old, "Selected relocation/symbol crosses multiple metadata contributions");
                return span.newOffset() + old - span.oldOffset();
            }
            if (width == 0 && old == original.logicalSize() && !kept.isEmpty() && kept.get(kept.size()-1).oldEnd() == old)
                return staged.logicalSize();
            if (width > 0) for (Span span : kept) require(old + width <= span.oldOffset() || old >= span.oldEnd(),
                    "Selected original relocation/symbol begins in a retired contribution and overlaps a retained one");
            return -1;
        }
        Map<String, Object> wire() {
            return Json.obj("section_id", original.id(), "native_name", original.name(), "kind", original.kind(), "state", removed() ? "RETIRED" : repacked ? "REPACKED" : "RETAINED",
                    "original_size", n(original.logicalSize()), "staged_size", removed() ? null : n(staged.logicalSize()),
                    "original_sha256", original.zeroFill() ? null : Archive.sha256(original.raw()), "staged_sha256", removed() || staged.zeroFill() ? null : Archive.sha256(staged.raw()),
                    "retained_spans", kept.stream().map(Span::wire).toList(), "retired_spans", retired);
        }
    }
    private record Mutation(SelectedObject source, Plan plan, boolean changed, List<Map<String,Object>> sections,
                            List<Map<String,Object>> symbols, List<Map<String,Object>> relocations) {}
    private record NativeResult(Written encoded, Map<String,Object> observation) {}

    /** Actual retained private staging artifacts; original artifacts and their original FormatRecord remain intact. */
    static Result retain(R8EvidenceStore store, R8StaticLinker.Result selection, ContentRef actualSelection,
                         List<Source> origins, R8Budget.Profile budget, String prefix, Checkpoint check) {
        check.check(); store.checkpointGuarded(); store.verifyPresent(actualSelection); identity(prefix);
        require(Arrays.equals(canonical(store.readJson(actualSelection), budget, check), canonical(selection.wire(), budget, check)),
                "Actual native static selection differs from retained selected-object evidence");
        Map<String, Source> originalRefs = new LinkedHashMap<>();
        for (Source source : origins) require(originalRefs.putIfAbsent(source.objectId(), source) == null, "Duplicate original staged link object identity");
        Map<SymbolId, SymbolBinding> bindings = new LinkedHashMap<>();
        for (SymbolBinding binding : selection.symbols()) require(bindings.putIfAbsent(binding.reference(), binding) == null, "Duplicate actual internal symbol binding");
        Set<SectionId> discarded = new LinkedHashSet<>(selection.discardedSections());
        require(discarded.size() == selection.discardedSections().size(), "Duplicate discarded actual source section");
        Set<SectionId> authorizedRetirements = new LinkedHashSet<>();
        for (GroupDecision decision : selection.groups()) authorizedRetirements.addAll(decision.discarded());
        require(authorizedRetirements.equals(discarded), "Selected section retirements differ from actual complete group decisions");
        Map<String, SelectedObject> selected = new LinkedHashMap<>();
        for (SelectedObject object : selection.selectedObjects()) require(selected.putIfAbsent(object.object().id(), object) == null, "Duplicate actual selected link object");
        require(originalRefs.keySet().containsAll(selected.keySet()), "Selected source link object has no original retained evidence");
        for (SectionId id : discarded) {
            SelectedObject object = selected.get(id.objectId());
            require(object != null && object.object().plan().sections().stream().anyMatch(s -> s.id().equals(id.sectionId())), "Discarded section identity is not actual selected source input");
        }
        List<Mutation> mutations = new ArrayList<>();
        for (SelectedObject object : selected.values()) {
            check.check(); Source source = originalRefs.get(object.object().id()); verifyOriginal(store, selection, object, source, budget, check);
            mutations.add(rewrite(selection, object, selected, discarded, bindings, check));
        }

        List<Staged> result = new ArrayList<>(); List<Map<String,Object>> actualObjects = new ArrayList<>();
        List<Map<String,Object>> sectionMaps = new ArrayList<>(), symbolMaps = new ArrayList<>(), relocationMaps = new ArrayList<>();
        int ordinal = 0;
        for (Mutation mutation : mutations) {
            check.check(); String objectId = mutation.source().object().id(), id = prefix + "-" + ordinal++;
            Source source = originalRefs.get(objectId);
            if (mutation.plan() == null) {
                ContentRef proof = evidence(store, budget, id + "-provenance", Json.obj("kind", "RETIRED_COMPLETE_OBJECT", "object_id", objectId,
                        "actual_selection_ref", actualSelection.wire(), "original_object_ref", source.object().wire(), "original_format_ref", source.format().wire(),
                        "section_rewrites", mutation.sections(), "symbol_rewrites", mutation.symbols(), "relocation_rewrites", mutation.relocations()), check);
                actualObjects.add(Json.obj("object_id", objectId, "original_object_ref", source.object().wire(), "state", "RETIRED", "provenance_ref", proof.wire()));
                continue;
            }
            Plan plan = mutation.plan(); ContentRef object;
            NativeResult nativeResult;
            if (mutation.changed()) {
                long limit = Math.min(plan.maximumBytes(), store.payloadCapacity(id + "-object", MEDIA));
                plan = new Plan(plan.target(), plan.targetProfile(), plan.sections(), plan.symbols(), plan.relocations(), limit,
                        plan.sdkVerified(), plan.machSubsections(), plan.bigObjVerified());
                nativeResult = emit(plan, check, budget);
                byte[] bytes = nativeResult.encoded().bytes(); store.requirePayloadCapacity(id + "-object", MEDIA, bytes.length);
                object = store.putBytes(id + "-object", MEDIA, bytes);
            } else {
                object = source.object(); nativeResult = null;
            }
            byte[] retained = store.readVerified(object);
            Map<String,Object> observed = R8ObjectWriter.read(plan.target(), retained, plan.maximumBytes(), check);
            if (nativeResult != null) {
                require(Arrays.equals(retained, nativeResult.encoded().bytes()) && Arrays.equals(canonical(observed, budget, check), canonical(nativeResult.observation(), budget, check)),
                        "Actual retained staged object differs from independently observed rebuilt native object");
            } else {
                Map<String,Object> originalFormat = store.readJson(source.format()); Map<String,Object> originalObservation = store.readJson(ContentRef.read(originalFormat.get("validation_record_ref")));
                require(Arrays.equals(canonical(observed, budget, check), canonical(originalObservation.get("actual_observation"), budget, check)), "Unchanged staged object differs from original independent observation");
            }
            ContentRef observation = evidence(store, budget, id + "-observation", Json.obj("kind", "INDEPENDENT_STAGED_OBJECT_OBSERVATION", "object_id", objectId,
                    "staged_object_ref", object.wire(), "actual_observation", observed, "target_profile", plan.targetProfile()), check);
            ContentRef proof = evidence(store, budget, id + "-provenance", Json.obj("kind", mutation.changed() ? "REEMITTED_SELECTED_OBJECT" : "RETAINED_SELECTED_OBJECT",
                    "object_id", objectId, "actual_selection_ref", actualSelection.wire(), "original_object_ref", source.object().wire(),
                    "original_format_ref", source.format().wire(), "original_source_map_ref", source.sourceMap().wire(), "staged_object_ref", object.wire(),
                    "independent_observation_ref", observation.wire(), "section_rewrites", mutation.sections(), "symbol_rewrites", mutation.symbols(),
                    "relocation_rewrites", mutation.relocations(), "native_section_indices", nativeResult == null ? null : indices(nativeResult.encoded().sectionIndices()),
                    "native_symbol_indices", nativeResult == null ? null : indices(nativeResult.encoded().symbolIndices()),
                    "native_relocation_records", nativeResult == null ? null : nativeResult.encoded().nativeRelocations()), check);
            actualObjects.add(Json.obj("object_id", objectId, "original_object_ref", source.object().wire(), "state", mutation.changed() ? "REEMITTED" : "RETAINED",
                    "staged_object_ref", object.wire(), "provenance_ref", proof.wire(), "observation_ref", observation.wire()));
            sectionMaps.add(Json.obj("object_id", objectId, "staged_object_ref", object.wire(), "provenance_ref", proof.wire(), "sections", mutation.sections()));
            symbolMaps.add(Json.obj("object_id", objectId, "staged_object_ref", object.wire(), "provenance_ref", proof.wire(), "symbols", mutation.symbols()));
            relocationMaps.add(Json.obj("object_id", objectId, "staged_object_ref", object.wire(), "provenance_ref", proof.wire(), "relocations", mutation.relocations()));
            result.add(new Staged(objectId, source.object(), object, observation, proof, plan));
        }
        require(!result.isEmpty(), "Actual complete-input selection retired every native object");
        ContentRef group = evidence(store, budget, prefix + "-group-selection", Json.obj("kind", "NATIVE_GROUP_SELECTION_RECORD", "actual_selection_ref", actualSelection.wire(),
                "actual_group_decisions", selection.groups().stream().map(GroupDecision::wire).toList(), "actual_objects", actualObjects), check);
        ContentRef orders = evidence(store, budget, prefix + "-orders-symbols", Json.obj("kind", "SELECTED_NATIVE_OBJECT_ORDER_AND_SYMBOLS", "actual_group_selection_ref", group.wire(),
                "actual_staged_object_order", result.stream().map(o -> Json.obj("object_id", o.objectId(), "object_ref", o.object().wire(), "original_ref", o.original().wire())).toList(),
                "symbol_bindings", symbolMaps, "original_internal_resolution", selection.symbols().stream().map(SymbolBinding::wire).toList()), check);
        ContentRef sections = evidence(store, budget, prefix + "-sections", Json.obj("kind", "SELECTED_NATIVE_SECTION_PLAN", "actual_group_selection_ref", group.wire(), "selected_sections", sectionMaps), check);
        ContentRef relocations = evidence(store, budget, prefix + "-relocations", Json.obj("kind", "SELECTED_NATIVE_RELOCATION_PLAN", "actual_group_selection_ref", group.wire(), "selected_relocations", relocationMaps), check);
        List<Obligation> pending = selection.adapterObligations().stream().filter(o -> !Set.of("NATIVE_GROUP_RESERIALIZATION_REQUIRED", "NATIVE_METADATA_RESERIALIZATION_REQUIRED").contains(o.kind())).toList();
        return new Result(result, actualSelection, group, orders, sections, relocations, pending);
    }

    private static Mutation rewrite(R8StaticLinker.Result selection, SelectedObject source, Map<String,SelectedObject> selected,
                                     Set<SectionId> discarded, Map<SymbolId,SymbolBinding> bindings, Checkpoint check) {
        String objectId = source.object().id(); Plan original = source.object().plan();
        Map<String, Symbol> originalSymbols = new LinkedHashMap<>();
        Map<String, SectionRewrite> sectionMap = new LinkedHashMap<>();
        Map<String, List<Map<String,Object>>> retiredRanges = new LinkedHashMap<>();
        Set<String> retiredFunctions = new HashSet<>(), retiredGlobals = new HashSet<>();
        for (Symbol symbol : original.symbols()) {
            require(originalSymbols.putIfAbsent(symbol.id(), symbol) == null, "Duplicate original native staged symbol identity");
            if (symbol.sectionId() != null && discarded.contains(new SectionId(objectId, symbol.sectionId()))) {
                if (symbol.attributes().get("function_id") instanceof String fn) retiredFunctions.add(fn);
                if (symbol.attributes().get("global_id") instanceof String g) retiredGlobals.add(g);
            }
        }
        for (Obligation obligation : selection.adapterObligations()) if (obligation.objectId().equals(objectId) && obligation.kind().equals("NATIVE_METADATA_RESERIALIZATION_REQUIRED")) {
            List<Map<String,Object>> actual = retiredRanges.computeIfAbsent(obligation.sourceId(), ignored -> new ArrayList<>());
            for (Object raw : Json.array(obligation.binding().get("retired_ranges"))) {
                Map<String,Object> range = Json.object(raw); if (!actual.contains(range)) actual.add(range);
            }
        }
        boolean changed = false;
        for (Section section : original.sections()) {
            check.check(); SectionId id = new SectionId(objectId, section.id()); SectionRewrite rewrite;
            if (discarded.contains(id)) {
                rewrite = new SectionRewrite(section, null, List.of(), List.of(Json.obj("offset", "0", "length", n(section.logicalSize()), "reason", "SELECTED_GROUP_RETIRED")), false);
            } else {
                List<Map<String,Object>> declared = retiredRanges.getOrDefault(section.id(), List.of());
                List<Map<String,Object>> ranges = actualRanges(section);
                for (Map<String,Object> range : declared) require(ranges.contains(range), "Native metadata retirement does not refer to actual retained producer range");
                Set<Map<String,Object>> remove = new LinkedHashSet<>(declared);
                if (metadataSection(section)) for (Map<String,Object> range : ranges) {
                    if (Json.array(range.get("source_ids")).stream().anyMatch(sourceId -> retiredFunctions.contains(sourceId) || retiredGlobals.contains(sourceId))) remove.add(range);
                    for (Symbol symbol : original.symbols()) if (section.id().equals(symbol.sectionId()) && "TLS_DESCRIPTOR".equals(symbol.attributes().get("native_metadata_role"))
                            && retiredGlobals.contains(symbol.attributes().get("global_id"))) {
                        long start = number(range.get("offset")), length = number(range.get("length"));
                        if (symbol.offset() == start && symbol.size() == length) remove.add(range);
                    }
                }
                rewrite = remove.isEmpty() ? new SectionRewrite(section, section, List.of(), List.of(), false) : repack(section, ranges, remove, check);
            }
            require(sectionMap.putIfAbsent(section.id(), rewrite) == null, "Duplicate original staged section identity");
            changed |= rewrite.removed() || rewrite.repacked();
        }
        require(sectionMap.keySet().containsAll(retiredRanges.keySet()), "Native metadata retirement refers to missing selected object section");

        Map<String, Symbol> stagedSymbols = new LinkedHashMap<>(); Map<String, Symbol> unavailable = new LinkedHashMap<>();
        List<Map<String,Object>> symbolMaps = new ArrayList<>();
        for (Symbol symbol : original.symbols()) {
            check.check();
            if (!symbol.definition().equals("SECTION")) { stagedSymbols.put(symbol.id(), symbol); continue; }
            SectionRewrite rewrite = sectionMap.get(symbol.sectionId()); require(rewrite != null, "Original symbol section is missing");
            long next = symbol.kind().equals("SECTION") && !rewrite.removed() ? 0 : rewrite.coordinate(symbol.offset(), symbol.size());
            if (next < 0) { unavailable.put(symbol.id(), symbol); changed = true; continue; }
            Symbol actual = next == symbol.offset() ? symbol : new Symbol(symbol.id(), symbol.name(), symbol.binding(), symbol.visibility(), symbol.kind(),
                    symbol.definition(), symbol.sectionId(), next, symbol.size(), symbol.alignment(), symbol.weakFallbackSymbolId(), symbol.weakSearch(), symbol.attributes());
            stagedSymbols.put(actual.id(), actual); changed |= actual != symbol;
        }

        List<Relocation> relocations = new ArrayList<>(); List<Map<String,Object>> relocationMaps = new ArrayList<>();
        Map<String,Integer> originalPairs = new LinkedHashMap<>(), retainedPairs = new LinkedHashMap<>();
        for (Relocation relocation : original.relocations()) {
            check.check(); SectionRewrite rewrite = sectionMap.get(relocation.sectionId()); require(rewrite != null, "Original relocation source section missing");
            long next = rewrite.coordinate(relocation.offset(), relocation.patchSpan());
            if (relocation.pairGroup() != null) originalPairs.merge(relocation.pairGroup(),1,Integer::sum);
            if (next < 0) {
                relocationMaps.add(Json.obj("intent_id", relocation.id(), "state", "RETIRED", "original_intent", relocation.intent())); changed = true; continue;
            }
            if (relocation.pairGroup() != null) retainedPairs.merge(relocation.pairGroup(),1,Integer::sum);
            String targetId = relocation.targetId(); BigInteger addend = relocation.addend();
            if (unavailable.containsKey(targetId)) {
                Symbol lost = unavailable.get(targetId); Symbol rebound = rebindRetiredPublic(objectId, lost, selected, bindings);
                require(stagedSymbols.putIfAbsent(targetId, rebound) == null || stagedSymbols.get(targetId).equals(rebound), "Retired native symbol has inconsistent selected rebinding");
            } else if (originalSymbols.containsKey(targetId)) {
                Symbol target = originalSymbols.get(targetId); Symbol actual = stagedSymbols.get(targetId);
                require(actual != null, "Native selected relocation target symbol is unavailable");
                if (target.sectionId() != null && sectionMap.get(target.sectionId()).repacked() && addend.signum() != 0) {
                    BigInteger coordinate = BigInteger.valueOf(target.offset()).add(addend);
                    require(coordinate.signum() >= 0 && coordinate.bitLength() < 63, "Repacked metadata symbol addend lacks exact source coordinate");
                    long newCoordinate = sectionMap.get(target.sectionId()).coordinate(coordinate.longValueExact(), 0);
                    require(newCoordinate >= 0, "Selected metadata addend refers to retired source contribution"); addend = BigInteger.valueOf(newCoordinate).subtract(BigInteger.valueOf(actual.offset()));
                }
            } else {
                SectionRewrite target = sectionMap.get(targetId); require(target != null && !target.removed(), "Retained native relocation refers to retired private section");
                if (target.repacked()) {
                    require(addend.signum() >= 0 && addend.bitLength() < 63, "Repacked section-reference addend has no actual source coordinate");
                    long coordinate = target.coordinate(addend.longValueExact(), 0);
                    require(coordinate >= 0, "Selected section-reference addend refers to retired source contribution"); addend = BigInteger.valueOf(coordinate);
                }
            }
            Relocation actual = relocation;
            if (next != relocation.offset() || !addend.equals(relocation.addend())) {
                Map<String,Object> intent = new LinkedHashMap<>(relocation.intent()); intent.put("offset", n(next)); intent.put("addend", addend.toString());
                actual = new Relocation(relocation.id(), relocation.sectionId(), next, relocation.kind(), targetId, addend, relocation.width(), relocation.mask(),
                        relocation.pcAnchor(), relocation.pairGroup(), relocation.pairOrder(), relocation.form(), relocation.row(), intent);
                changed = true;
            }
            relocations.add(actual);
            relocationMaps.add(Json.obj("intent_id", relocation.id(), "state", actual == relocation ? "RETAINED" : "REBOUND_COORDINATE", "original_intent", relocation.intent(), "staged_intent", actual.intent()));
        }
        for (Map.Entry<String,Integer> pair : retainedPairs.entrySet()) require(pair.getValue().equals(originalPairs.get(pair.getKey())),
                "Native selected object retirement splits actual relocation pair: " + pair.getKey());
        // Weak auxiliary records also reference original symbol identities even when no explicit patch field does.
        for (Symbol symbol : List.copyOf(stagedSymbols.values())) if (symbol.weakFallbackSymbolId() != null && !stagedSymbols.containsKey(symbol.weakFallbackSymbolId())) {
            Symbol lost = unavailable.get(symbol.weakFallbackSymbolId()); require(lost != null, "Original weak fallback target absent");
            stagedSymbols.put(lost.id(), rebindRetiredPublic(objectId, lost, selected, bindings)); changed = true;
        }
        List<Section> sections = new ArrayList<>(); List<Map<String,Object>> sectionMaps = new ArrayList<>();
        for (SectionRewrite rewrite : sectionMap.values()) {
            check.check(); sectionMaps.add(rewrite.wire()); if (rewrite.removed()) continue;
            Section section = rewrite.staged();
            if (section.group() != null) {
                require(section.group().keySymbolId() == null || stagedSymbols.containsKey(section.group().keySymbolId()), "Selected native group key was retired");
                require(section.group().parentSectionId() == null || !sectionMap.get(section.group().parentSectionId()).removed(), "Selected associated section lost its parent");
            }
            sections.add(section);
        }
        for (Symbol symbol : original.symbols()) {
            Symbol actual = stagedSymbols.get(symbol.id()); SymbolBinding binding = bindings.get(new SymbolId(objectId, symbol.id()));
            symbolMaps.add(Json.obj("symbol_id", symbol.id(), "native_name", symbol.name(), "original_definition", symbolRecord(symbol),
                    "state", actual == null ? "RETIRED" : actual.equals(symbol) ? "RETAINED" : actual.definition().equals("UNDEFINED") ? "REBOUND_TO_SELECTED_PUBLIC" : "REBOUND_COORDINATE",
                    "staged_definition", actual == null ? null : symbolRecord(actual), "actual_selected_binding", binding == null ? null : binding.wire()));
        }
        if (sections.isEmpty()) {
            // A losing complete group can disappear; no placeholder relocatable object is introduced.
            require(relocations.isEmpty() && stagedSymbols.values().stream().noneMatch(s -> !s.definition().equals("UNDEFINED") && !s.kind().equals("FILE")),
                    "Retired native object still contains a required nonsection definition");
            return new Mutation(source, null, true, sectionMaps, symbolMaps, relocationMaps);
        }
        Plan actual = changed ? new Plan(original.target(), original.targetProfile(), sections, List.copyOf(stagedSymbols.values()), relocations,
                original.maximumBytes(), original.sdkVerified(), original.machSubsections(), original.bigObjVerified()) : original;
        return new Mutation(source, actual, changed, sectionMaps, symbolMaps, relocationMaps);
    }

    private static Symbol rebindRetiredPublic(String objectId, Symbol lost, Map<String,SelectedObject> selected, Map<SymbolId,SymbolBinding> bindings) {
        require(!lost.binding().equals("LOCAL") && !lost.kind().equals("SECTION") && !lost.kind().equals("FILE"),
                "Selected retained contribution references retired private symbol: " + lost.id());
        SymbolId original = new SymbolId(objectId, lost.id()); SymbolBinding binding = bindings.get(original);
        require(binding != null && binding.definition() != null && !binding.definition().equals(original), "Retired public native symbol lacks exact selected replacement: " + lost.id());
        SelectedObject provider = selected.get(binding.definition().objectId());
        require(provider != null, "Rebound native symbol provider is not actual selected input");
        Symbol winner = provider.object().plan().symbols().stream().filter(s -> s.id().equals(binding.definition().symbolId())).findFirst()
                .orElseThrow(() -> invalid("Actual selected replacement native symbol does not exist"));
        require(!winner.definition().equals("UNDEFINED") && !winner.binding().equals("LOCAL") && winner.name().equals(lost.name())
                        && winner.kind().equals(lost.kind()) && winner.visibility().equals(lost.visibility()),
                "Actual selected public native replacement changes required name/type/visibility");
        SymbolBinding winnerBinding = bindings.get(binding.definition());
        require(winnerBinding != null && Objects.equals(binding.key(), winnerBinding.key()) && Objects.equals(winnerBinding.definition(), binding.definition()),
                "Retired native definition lacks exact compatible selected public-symbol contract");
        Map<String,Object> attributes = new LinkedHashMap<>(lost.attributes());
        for (String definedOnly : List.of("function_id", "frame_plan_id", "placed_mir_ref", "native_export_wrapper", "native_metadata_role",
                "template_symbol_id", "weak_fallback_symbol_id", "weak_search")) attributes.remove(definedOnly);
        attributes.put("retired_definition", original.wire()); attributes.put("actual_selected_definition", binding.definition().wire());
        attributes.put("actual_linkage_contract", binding.key().wire());
        // A retained reference now requires the exact selected definition. COFF WEAK externals would require a different, unapproved fallback contract.
        return new Symbol(lost.id(), lost.name(), "GLOBAL", lost.visibility(), lost.kind(), "UNDEFINED", null, 0, 0,
                lost.alignment(), null, null, attributes);
    }

    private static boolean metadataSection(Section section) {
        return Set.of("UNWIND", "EXCEPTION", "INIT_ARRAY", "FINI_ARRAY", "METADATA").contains(section.kind())
                || Set.of("__thread_vars", "__thread_init").contains(section.name());
    }
    private static List<Map<String,Object>> actualRanges(Section section) {
        Object raw = section.attributes().get("ranges"); if (raw == null) return List.of();
        List<Map<String,Object>> ranges = new ArrayList<>(); long end = 0;
        for (Object item : Json.array(raw)) {
            Map<String,Object> range = Json.object(item); long offset = number(range.get("offset")), size = number(range.get("length"));
            require(offset == end && size > 0 && size <= section.logicalSize() - offset, "Original producer range partition has a gap, overlap or exterior span");
            require(Set.of("INSTRUCTION_BYTES", "OTHER_DATA", "LITERAL_DATA", "PADDING").contains(Json.text(range.get("kind"))), "Unknown original producer range kind");
            Json.array(range.get("source_ids")); ranges.add(range); end += size;
        }
        require(end == section.logicalSize(), "Actual source range population differs from original logical section extent");
        return List.copyOf(ranges);
    }

    private static SectionRewrite repack(Section section, List<Map<String,Object>> ranges, Set<Map<String,Object>> remove, Checkpoint check) {
        require(metadataSection(section) && !section.zeroFill() && !ranges.isEmpty(), "Partial selected-section rewrite is only admitted for actual typed materialized metadata");
        // Each supported producer contribution below has self-contained native record geometry. No instruction bytes are moved within a code section.
        int recordAlignment;
        String name = section.name();
        if (name.equals("__eh_frame") || name.equals("__gcc_except_tab") || name.equals("__compact_unwind")
                || name.equals("__thread_vars") || name.equals("__thread_init") || name.equals("__mod_init_func") || name.equals("__mod_term_func")
                || name.equals(".eh_frame") || name.startsWith(".eh_frame.") || name.equals(".gcc_except_table") || name.startsWith(".gcc_except_table.")
                || name.equals(".init_array") || name.startsWith(".init_array.") || name.equals(".fini_array") || name.startsWith(".fini_array.")) recordAlignment = 8;
        else if (name.equals(".pdata") || name.startsWith(".pdata$") || name.equals(".xdata") || name.startsWith(".xdata$")) recordAlignment = 4;
        else if (name.startsWith(".CRT$")) recordAlignment = 8;
        else throw invalid("Native metadata contribution does not have an admitted partial-rewrite record format: " + name);
        byte[] original = section.raw(); ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        List<Span> spans = new ArrayList<>(); List<Map<String,Object>> stagedRanges = new ArrayList<>(), retired = new ArrayList<>();
        Set<String> retiredIds = new HashSet<>();
        for (Map<String,Object> range : ranges) {
            check.check(); long offset = number(range.get("offset")), length = number(range.get("length"));
            String kind = Json.text(range.get("kind")); List<String> sources = Json.array(range.get("source_ids")).stream().map(Json::text).toList();
            if (kind.equals("PADDING")) {
                for (long i = offset; i < offset + length; i++) require(original[(int) i] == 0, "Actual metadata alignment padding is nonzero");
                retired.add(Json.obj("offset", n(offset), "length", n(length), "reason", "REBUILT_ALIGNMENT_PADDING")); continue;
            }
            require(kind.equals("OTHER_DATA") && offset % recordAlignment == 0 && !sources.isEmpty(), "Native metadata contribution lacks exact self-contained typed source range");
            if (remove.contains(range)) {
                retired.add(Json.obj("offset", n(offset), "length", n(length), "source_ids", sources, "reason", "SELECTED_METADATA_RETIRED")); retiredIds.addAll(sources); continue;
            }
            long aligned = (bytes.size() + (long) recordAlignment - 1) & -recordAlignment;
            int padding = Math.toIntExact(aligned - bytes.size());
            if (padding != 0) {
                stagedRanges.add(range("PADDING", bytes.size(), padding, List.of())); bytes.writeBytes(new byte[padding]);
            }
            require(aligned <= original.length - length, "Staged native metadata would exceed original materialized extent");
            bytes.write(original, (int) offset, (int) length);
            spans.add(new Span(offset, length, aligned, kind, sources)); stagedRanges.add(range(kind, aligned, length, sources));
        }
        if (spans.isEmpty()) return new SectionRewrite(section, null, spans, retired, true);
        Map<String,Object> attributes = new LinkedHashMap<>(section.attributes()); attributes.put("ranges", stagedRanges);
        Object entityOrder = attributes.get("entity_order");
        if (entityOrder != null) attributes.put("entity_order", Json.array(entityOrder).stream().filter(item -> !retiredIds.contains(Json.text(item))).toList());
        Object atoms = attributes.get("atoms");
        if (atoms != null) {
            List<Map<String,Object>> next = new ArrayList<>();
            for (Object raw : Json.array(atoms)) {
                Map<String,Object> atom = Json.object(raw); long old = number(atom.get("offset")), size = number(atom.get("size"));
                Span span = spans.stream().filter(part -> old >= part.oldOffset() && old < part.oldEnd()).findFirst().orElse(null);
                if (span == null) continue;
                require(size <= span.oldEnd() - old, "Native metadata atom crosses removed or rebuilt contribution boundary");
                Map<String,Object> replacement = new LinkedHashMap<>(atom); replacement.put("offset", n(span.newOffset() + old - span.oldOffset())); next.add(replacement);
            }
            attributes.put("atoms", next);
        }
        Section replacement = new Section(section.id(), section.name(), section.segment(), section.kind(), section.alignment(), bytes.size(), bytes.toByteArray(),
                section.permissions(), section.group(), attributes);
        return new SectionRewrite(section, replacement, spans, retired, true);
    }

    private static Map<String,Object> range(String kind, long offset, long length, List<String> sources) {
        return Json.obj("kind", kind, "offset", n(offset), "length", n(length), "source_ids", sources);
    }

    private static NativeResult emit(Plan plan, Checkpoint check, R8Budget.Profile budget) {
        Written encoded = switch (plan.target()) {
            case T_LX, T_LA, T_LR -> R8Elf64Object.write(plan, check);
            case T_WX, T_WA -> R8CoffObject.write(plan, check);
            case T_MX, T_MA -> R8MachO64Object.write(plan, check);
        };
        Map<String,Object> observation = R8ObjectWriter.read(plan.target(), encoded.bytes(), plan.maximumBytes(), check);
        require(Arrays.equals(canonical(observation, budget, check), canonical(encoded.expectedObservation(), budget, check)),
                "Re-emitted selected native object differs from independent actual structural observation");
        require(encoded.sectionIndices().keySet().equals(plan.sections().stream().map(Section::id).collect(java.util.stream.Collectors.toSet())),
                "Re-emitted selected native section population differs");
        return new NativeResult(encoded, observation);
    }

    private static void verifyOriginal(R8EvidenceStore store, R8StaticLinker.Result selection, SelectedObject selected, Source source,
                                       R8Budget.Profile budget, Checkpoint check) {
        require(source != null && source.objectId().equals(selected.object().id()), "Original staged object evidence has wrong scoped identity");
        for(ContentRef ref:List.of(source.object(), source.format(), source.sourceMap()))store.verifyPresent(ref);
        byte[] raw = store.readVerified(source.object());
        require(source.object().sha256().equals(selected.objectSha256()) && Arrays.equals(raw, selected.object().object()), "Selected object bytes differ from actual retained original object");
        Map<String,Object> format = store.readJson(source.format());
        String schema = "AIC.FormatRecord/3".equals(format.get("schema")) ? R8ObjectWriter.SCHEMA : "DP14_FinalFormatRecords.schema.json";
        R8Schema.ofAsset(schema).validate("FormatRecord",format);
        require(source.object().wire().equals(format.get("output_artifact_ref")) && selected.object().plan().targetProfile().equals(format.get("target_profile"))
                        && selected.object().plan().target() == selection.target(), "Original native format record does not bind exact selected object/profile");
        Map<String,Object> sourceMap = store.readJson(source.sourceMap());
        require(source.object().wire().equals(sourceMap.get("object_ref")) && source.format().wire().equals(sourceMap.get("format_record_ref")),
                "Original selected object source map refers to another object/format record");
        ContentRef observation = ContentRef.read(format.get("validation_record_ref")); store.verifyPresent(observation);
        Map<String,Object> actual = store.readJson(observation);
        require(source.object().wire().equals(actual.get("object_ref")) && Boolean.TRUE.equals(actual.get("structural_match")), "Original selected object lacks actual independent structural readback");
        Map<String,Object> read = R8ObjectWriter.read(selection.target(), raw, selected.object().plan().maximumBytes(), check);
        require(Arrays.equals(canonical(read, budget, check), canonical(actual.get("actual_observation"), budget, check)), "Original object independent readback has changed");
    }

    private static Map<String,Object> symbolRecord(Symbol symbol) {
        return Json.obj("binding", symbol.binding(), "visibility", symbol.visibility(), "kind", symbol.kind(), "definition", symbol.definition(),
                "section_id", symbol.sectionId(), "offset", Long.toUnsignedString(symbol.offset()), "size", n(symbol.size()), "alignment", n(symbol.alignment()),
                "weak_fallback_symbol_id", symbol.weakFallbackSymbolId(), "weak_search", symbol.weakSearch(), "attributes", symbol.attributes());
    }
    private static List<Map<String,Object>> indices(Map<String,Integer> values) { return values.entrySet().stream().map(e -> Json.obj("id", e.getKey(), "index", Integer.toUnsignedString(e.getValue()))).toList(); }
    private static byte[] canonical(Object value, R8Budget.Profile budget, Checkpoint check) { return Json.canonicalBytes(value,budget.cap("per_file_bytes"),Math.toIntExact(budget.cap("parse_depth")),check::check); }
    private static ContentRef evidence(R8EvidenceStore store,R8Budget.Profile budget,String id,Object value,Checkpoint check) { check.check(); return store.putBytes(id,"application/json",canonical(value,budget,check)); }
    private static String n(long value) { return Long.toString(value); }
    private static long number(Object raw) { return new BigInteger(Objects.requireNonNull(raw).toString()).longValueExact(); }
    private static void identity(String value) { require(value!=null&&!value.isBlank()&&!value.contains("\u0000"),"Missing exact native staging identity"); }
    private static void require(boolean condition,String reason) { if(!condition)throw invalid(reason); }
    private static AicException invalid(String reason) { return new AicException("E_LINK",reason); }
}
