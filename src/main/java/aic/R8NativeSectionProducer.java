package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8MachineIR.Fixup;
import aic.R8NativeSelector.FunctionBody;
import aic.R8ObjectModel.Group;
import aic.R8ObjectModel.Symbol;
import aic.R8Product.Target;
import aic.R8TypedCore.Decl;
import aic.R8TypedCore.Function;
import aic.R8TypedCore.Graph;
import aic.R8LogicalValue.SymbolKind;
import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/** Actual DI15 section, relocated static-template, symbol and frame-demand producer. */
final class R8NativeSectionProducer implements R8ConstantData.RelocationResolver {
    private static final String MEDIA="application/octet-stream",REGISTRY="DP13_FinalRelocationRegistry.jsonl";
    private static final String ORDINARY="ORDINARY",MACH_TLV_DESCRIPTOR="MACH_TLV_DESCRIPTOR",MACH_TLS_INIT="MACH_TLS_INIT",MACH_WEAK_TLS_TEMPLATE="MACH_WEAK_TLS_TEMPLATE";
    private static final ContentRef NONE=ContentRef.notCreated("No applicable native dependency or signature");
    record SymbolSpec(String id,String name,String binding,String visibility,String kind,ContentRef source,ContentRef dependency,
                      ContentRef signature,boolean required,Map<String,Object> attributes,Map<String,Object> abiProfile){
        SymbolSpec{
            R8NativeSectionProducer.id(id);R8ObjectModel.name(name);require(R8ObjectModel.BINDINGS.contains(binding)&&R8ObjectModel.VISIBILITIES.contains(visibility)&&R8ObjectModel.SYMBOL_KINDS.contains(kind),"Invalid exact native symbol declaration");
            Objects.requireNonNull(source);Objects.requireNonNull(dependency);Objects.requireNonNull(signature);
            attributes=R8ObjectModel.freezeMap(attributes);abiProfile=abiProfile==null?null:Map.copyOf(abiProfile);
        }
        SymbolSpec(String id,String name,String binding,String visibility,String kind,ContentRef source,ContentRef dependency,ContentRef signature,boolean required,Map<String,Object> attributes){
            this(id,name,binding,visibility,kind,source,dependency,signature,required,attributes,null);
        }
    }
    record FrameAuthority(ContentRef entryProof,ContentRef cleanup,ContentRef continuation,long entryModulus,long entryResidue,
                          long stackBound,long pageBytes,long outgoingBytes,long outgoingAlignment,R8NativeFrameLowering.ProbeBinding probe,boolean framePointer){
        FrameAuthority{
            Objects.requireNonNull(entryProof);Objects.requireNonNull(cleanup);Objects.requireNonNull(continuation);
            require(power(entryModulus)&&entryResidue>=0&&entryResidue<entryModulus&&stackBound>=0&&power(pageBytes)&&outgoingBytes>=0&&outgoingBytes%8==0&&power(outgoingAlignment),"Invalid actual frame authority geometry");
        }
    }
    record DataEntity(SymbolSpec symbol,long offset,long size,long alignment){
        DataEntity{Objects.requireNonNull(symbol);require(offset>=0&&size>=0&&power(alignment),"Invalid registered data entity extent");}
    }
    record DataSpec(String sectionId,String kind,String variant,long alignment,long logicalSize,ContentRef payload,Group group,ContentRef source,
                    List<DataEntity> entities,List<R8DirectEncoder.Range> ranges,Map<String,R8BranchPlacement.DataField> fields,
                    Map<String,R8BranchPlacement.DataLabel> labels,List<Fixup> fixups){
        DataSpec{
            id(sectionId);id(kind);id(variant);Objects.requireNonNull(source);require(power(alignment)&&logicalSize>=0,"Invalid registered data contribution extent");
            require((payload==null)==Set.of("BSS","TLS_BSS").contains(kind),"Registered data payload does not match zero-fill kind");
            entities=List.copyOf(entities);ranges=List.copyOf(ranges);fields=Map.copyOf(fields);labels=Map.copyOf(labels);fixups=List.copyOf(fixups);
        }
    }
    record ExportBinding(R8ModuleResolver.ModuleKey declarationModule,String declarationId,String symbolId,String nativeName,
                         String nativeArtifactFormat,String forwarderProviderName,String forwarderDependencyId,ContentRef proof){
        ExportBinding(R8ModuleResolver.ModuleKey declarationModule,String declarationId,String symbolId,String nativeName,ContentRef proof){
            this(declarationModule,declarationId,symbolId,nativeName,null,null,null,proof);
        }
        ExportBinding{
            Objects.requireNonNull(declarationModule);id(declarationId);id(symbolId);R8ObjectModel.name(nativeName);Objects.requireNonNull(proof);
            require((nativeArtifactFormat==null)==(forwarderProviderName==null)&&(forwarderProviderName==null)==(forwarderDependencyId==null),"Native artifact re-export provider identity is partial");
            require(nativeArtifactFormat==null||Set.of("PE_FORWARDER","MACHO_REEXPORT").contains(nativeArtifactFormat),"Native artifact re-export target format is unsupported");
            if(forwarderProviderName!=null){R8ObjectModel.name(forwarderProviderName);id(forwarderDependencyId);}
        }
        boolean nativeArtifactReexport(){return nativeArtifactFormat!=null;}
        boolean peForwarder(){return "PE_FORWARDER".equals(nativeArtifactFormat);}
        boolean machReexport(){return "MACHO_REEXPORT".equals(nativeArtifactFormat);}
    }
    private record ForeignDataExport(R8ModuleResolver.ModuleKey module,Decl declaration,String importId,String globalId,
                                     String symbolId,ContentRef proof){}
    private record FunctionReexport(R8ModuleResolver.ModuleKey module,Decl declaration,String importId,String functionId,
                                    String ownerExportId,ContentRef proof,String name,String binding,String visibility){}
    private record ForeignFunctionExport(R8ModuleResolver.ModuleKey module,Decl declaration,String importId,String functionId,
                                         String wrapperBodyId,String symbolId,ContentRef proof){}
    private record NativeArtifactReexport(Decl declaration,String importId,String symbolId,String exportName,
                                          String providerName,String dependencyId,String providerKind,ContentRef proof){}
    private record Body(String logicalId,String bodyId,SymbolSpec symbol,FrameAuthority frame,Group group){}
    private record Export(String declaration,String actualSymbol,ContentRef proof){}
    private record AddressKey(SymbolKind kind,String logicalId){}
    private record AddressTarget(String symbol,ContentRef proof){}
    private record BoundSymbol(SymbolSpec spec,String section,long offset,long size,long alignment){}
    private record NativeName(String name,String segment,Set<String> permissions){}
    private final R8EvidenceStore store;private final R8SemanticValidation.Accepted accepted;private final Graph graph;private final R8Budget.Profile budget;
    private final Map<String,Object> abi;private final String prefix;private final R8SymbolJson.Checkpoint check;private final Target target;
    private final Map<String,Body> bodies=new LinkedHashMap<>(),logicalBodies=new LinkedHashMap<>();
    private final Map<String,SymbolSpec> globals=new LinkedHashMap<>(),imports=new LinkedHashMap<>(),externals=new LinkedHashMap<>(),labelSymbols=new LinkedHashMap<>();
    private final Map<String,SymbolSpec> importAddressSlots=new LinkedHashMap<>();
    private final Map<String,Group> globalGroups=new LinkedHashMap<>();
    private final Map<String,ContentRef> globalGroupProofs=new LinkedHashMap<>();
    private ContentRef nativeGlobalLinkPlan,nativeStaticPlan;
    private R8ModuleResolver.Module nativeModule;
    private final Map<String,ContentRef> serviceImports=new LinkedHashMap<>(),exceptionRefs=new LinkedHashMap<>();
    private final Map<String,R8ModuleResolver.Import> moduleImports=new LinkedHashMap<>();
    private final Map<String,R8ModuleResolver.Import> nativeImportResolutions=new LinkedHashMap<>();
    private final Map<String,Export> exports=new LinkedHashMap<>();
    private final Map<String,ContentRef> delegatedDataExports=new LinkedHashMap<>();
    private final List<ForeignDataExport> foreignDataExports=new ArrayList<>();
    private final Map<String,ContentRef> delegatedFunctionExports=new LinkedHashMap<>();
    private final List<NativeArtifactReexport> nativeArtifactReexports=new ArrayList<>();
    private final List<FunctionReexport> pendingFunctionExports=new ArrayList<>();
    private final Map<String,List<SymbolSpec>> functionAliases=new LinkedHashMap<>();
    private final List<ForeignFunctionExport> foreignFunctionExports=new ArrayList<>();
    private final Map<AddressKey,AddressTarget> addressTargets=new LinkedHashMap<>();
    private final List<DataSpec> data=new ArrayList<>();private final Map<String,Buffer> sections=new LinkedHashMap<>();
    private final Map<String,BoundSymbol> materialized=new LinkedHashMap<>();private final Map<String,R8BranchPlacement.DataField> fields=new LinkedHashMap<>();
    private final Map<String,R8BranchPlacement.DataLabel> labels=new LinkedHashMap<>();private final List<Fixup> fixups=new ArrayList<>();
    private final Map<String,Map<String,Object>> relocationRows=new LinkedHashMap<>();
    private final Map<String,R8ConstantData.NativeRelocationBinding> relocationProfiles=new LinkedHashMap<>();
    private final Map<String,ContentRef> globalProofs=new LinkedHashMap<>();private final List<ContentRef> globalRefs=new ArrayList<>(),importRefs=new ArrayList<>();
    private final Map<String,R8ConstantData.GlobalImage> staticImages=new LinkedHashMap<>();
    private final Map<String,ContentRef> runtimeInitializerBindings=new LinkedHashMap<>();
    private final Map<String,List<SymbolSpec>> globalAliases=new LinkedHashMap<>();
    private final Map<String,String> machWeakSectionNames=new LinkedHashMap<>();
    private boolean globalsPrepared;
    private final Map<R8ConstantData.Relocation,R8NativeStaticImportInitialization.Entry> deferredStaticImports=new IdentityHashMap<>();
    private R8NativeStaticImportInitialization.Plan staticImportPlan;
    private boolean staticImportLoaderRequired;private String staticImportLoaderBody;
    private R8NativeSymbolAddress.Binding staticImportState;
    private final List<ExportBinding> exportBindings=new ArrayList<>();
    private String tlvBootstrap;private long ordinal,totalLogical,totalPhysical;private R8Lowering.Sections produced;private List<R8ObjectWriter.SymbolInput> finalSymbols;
    R8NativeSectionProducer(R8EvidenceStore store,R8SemanticValidation.Accepted accepted,R8Budget.Profile budget,Map<String,Object> abiProfile,String prefix,R8SymbolJson.Checkpoint check){
        this.store=Objects.requireNonNull(store);this.accepted=Objects.requireNonNull(accepted);graph=accepted.graph();this.budget=Objects.requireNonNull(budget);abi=Map.copyOf(abiProfile);this.prefix=prefix;this.check=Objects.requireNonNull(check);target=graph.target();
        store.verifyPresent(accepted.typedRef());profile(abi);
        for(var row:R8Product.current().linesAsset(REGISTRY))if(target.id.equals(row.get("target")))require(relocationRows.putIfAbsent(Json.text(row.get("name")),row)==null,"Duplicate adopted target relocation row");
    }
    private static void id(String value){R8ObjectModel.id(value);}
    private static boolean power(long a){return a>0&&(a&(a-1))==0;}
    private static void require(boolean b,String reason){if(!b)throw new AicException("E_LOWERING",reason);}
    private static AicException unavailable(String reason){return new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
    private static AicException limit(String reason){return new AicException("E_LIMIT",reason);}
    private static long add(long a,long b){try{return Math.addExact(a,b);}catch(ArithmeticException e){throw limit("Native section extent overflow");}}
    private static long align(long n,long a){return add(n,a-1)&-a;}
    private static String digest(String s){return Archive.sha256(s.getBytes(StandardCharsets.UTF_8));}
    private String next(String kind){return prefix+"-"+kind+"-"+ordinal++;}
    private void mutable(){require(produced==null,"Actual native section registry is already frozen");}
    private void proof(ContentRef ref){if(ref==null||!ref.present())throw unavailable("Actual native declaration/provider proof unavailable");store.verifyPresent(ref);}
    private Map<String,Object> profile(Map<String,Object> p){R8Schema.ofAsset("DP02_FinalRequestEnvelope.schema.json").validate("ProfileRef",p);return p;}
    private Map<String,Object> symbolAbi(SymbolSpec s){return s.abiProfile()==null?abi:profile(s.abiProfile());}
    private void registered(SymbolSpec s){proof(s.source());if(s.signature().present())proof(s.signature());if(s.dependency().present())proof(s.dependency());symbolAbi(s);}
    ContentRef evidence(String part,Object value){check.check();return store.putBytes(next(part),"application/json",Json.canonicalBytes(value,budget.cap("per_file_bytes"),Math.toIntExact(budget.cap("parse_depth")),check::check));}
    Map<String,Object> nativeAbi(){return abi;}
    private boolean mach(){return target==Target.T_MX||target==Target.T_MA;}
    private boolean windows(){return target==Target.T_WX||target==Target.T_WA;}
    private long codeAlignment(){return target==Target.T_LX||target==Target.T_MX||target==Target.T_WX?1:4;}
    String sectionId(String kind,String variant){id(kind);id(variant);return "native-"+digest(target.id+"/"+graph.moduleId()+"/"+kind+"/"+variant);}
    String codeSection(SymbolSpec symbol){
        return mach()&&symbol.binding().equals("WEAK")?"native-weak-code-"+digest(target.id+"/"+symbol.id()):sectionId("CODE",ORDINARY);
    }
    String staticBackingSymbolId(String globalId,int ordinal){return "static-backing-"+digest(graph.moduleId()+"/"+globalId+"/"+ordinal);}
    String tlsTemplateSymbolId(String globalId){return "static-tls-template-"+digest(graph.moduleId()+"/"+globalId);}
    void registerBody(String logicalFunctionId,String bodyId,SymbolSpec symbol,FrameAuthority frame){registerBody(logicalFunctionId,bodyId,symbol,frame,null);}
    void registerBody(String logicalFunctionId,String bodyId,SymbolSpec symbol,FrameAuthority frame,Group group){
        mutable();check.check();id(bodyId);registered(symbol);require(symbol.kind().equals("FUNCTION")&&!symbol.binding().equals("IMPORT")&&symbol.signature().present(),"Actual generated body requires defined function symbol/signature");
        if(logicalFunctionId!=null)require(graph.functions().containsKey(logicalFunctionId),"Body has unknown accepted logical function ID");
        Objects.requireNonNull(frame);proof(frame.entryProof());proof(frame.cleanup());proof(frame.continuation());
        if(mach()&&symbol.binding().equals("WEAK")){
            require(group==null&&symbol.visibility().equals("DEFAULT")&&Boolean.TRUE.equals(symbol.attributes().get("native_export_wrapper")),
                    "Mach-O weak function requires one public ABI wrapper atom");
            String key="mach-weak-code-"+digest(target.id+"/"+symbol.id());
            group=new Group(key,"COALESCED",symbol.id(),null);
            require(machWeakSectionNames.putIfAbsent(key,"__aicf"+digest(symbol.name()).substring(0,10))==null,"Duplicate Mach-O weak function atom");
        }
        Body actual=new Body(logicalFunctionId,bodyId,symbol,frame,group);require(bodies.putIfAbsent(bodyId,actual)==null,"Duplicate actual machine body registration");
        if(logicalFunctionId!=null)require(logicalBodies.putIfAbsent(logicalFunctionId,actual)==null,"Duplicate actual private logical function body");
    }
    void registerGlobal(String globalId,SymbolSpec symbol){registerGlobal(globalId,symbol,null);}
    void registerGlobal(String globalId,SymbolSpec symbol,Group group){
        mutable();registered(symbol);Decl global=graph.globals().get(globalId);require(global!=null&&!symbol.binding().equals("IMPORT")&&symbol.kind().equals(R8TypedCore.text(global.syntax(),"storage").equals("TLS")?"TLS":"OBJECT"),"Actual global native symbol kind differs");
        require(globals.putIfAbsent(globalId,symbol)==null,"Duplicate native global declaration");
        if(group!=null)globalGroups.put(globalId,group);
    }
    void registerImport(String importId,SymbolSpec symbol){
        mutable();registered(symbol);Decl imported=graph.imports().get(importId);require(imported!=null&&!R8TypedCore.text(imported.syntax(),"kind").equals("SERVICE"),"Logical service import does not directly declare an ordinary native symbol");
        require(symbol.kind().equals(imported.signature()==null?"OBJECT":"FUNCTION")&&Set.of("IMPORT","GLOBAL","WEAK").contains(symbol.binding())&&symbol.dependency().present()&&symbol.signature().present(),"Actual import lacks target dependency and typed symbol contract");
        require(imports.putIfAbsent(importId,symbol)==null,"Duplicate actual native import occurrence");
    }
    void registerImport(R8ModuleResolver.Import resolution,SymbolSpec symbol){
        require(resolution.owner()==graph&&resolution.declaration()==graph.imports().get(resolution.declaration().id()),"Native import is not from the actual resolved declaration graph");
        proof(resolution.evidence());proof(resolution.dependency().proof());
        if(resolution.nativeSymbol()!=null){
            if(Boolean.TRUE.equals(symbol.attributes().get("native_import_pointer_slot"))){
                require(windows()&&"DATA".equals(R8TypedCore.text(resolution.declaration().syntax(),"kind"))
                        &&symbol.name().equals("__imp_"+resolution.nativeSymbol().nativeName()),"Actual Windows data import slot spelling differs");
                ContentRef slot=ContentRef.read(symbol.attributes().get("native_import_slot_ref"));proof(slot);
                Map<String,Object> plan=store.readJson(slot);require("NATIVE_COFF_IMPORT_POINTER_SLOT".equals(plan.get("kind"))
                        &&target.id.equals(plan.get("target"))&&symbol.id().equals(plan.get("symbol_id"))&&symbol.name().equals(plan.get("slot_name"))
                        &&symbol.source().wire().equals(plan.get("import_resolution_ref"))&&resolution.dependency().proof().wire().equals(plan.get("dependency_ref")),"Actual Windows data import slot plan differs");
            }else {
                require(resolution.nativeSymbol().nativeName().equals(symbol.name()),"Actual resolved native import ABI spelling differs");
                if(Boolean.TRUE.equals(symbol.attributes().get("native_import_static"))){
                    ContentRef ref=ContentRef.read(symbol.attributes().get("native_import_static_ref"));proof(ref);
                    Map<String,Object> plan=store.readJson(ref);
                    require((windows()||!mach()&&Set.of("HIDDEN","PROTECTED").contains(resolution.nativeSymbol().visibility()))
                            &&"STATIC".equals(R8TypedCore.text(resolution.dependency().declaration().syntax(),"kind"))
                            &&"NATIVE_STATIC_IMPORT_ADDRESS_PLAN".equals(plan.get("kind"))
                            &&resolution.nativeSymbol().visibility().equals(plan.get("native_visibility"))
                            &&target.id.equals(plan.get("target"))&&symbol.id().equals(plan.get("symbol_id"))
                            &&symbol.name().equals(plan.get("native_symbol_name"))&&symbol.source().wire().equals(plan.get("import_resolution_ref"))
                            &&resolution.dependency().proof().wire().equals(plan.get("dependency_ref"))
                            &&resolution.nativeSymbol().declaration().wire().equals(plan.get("native_declaration_ref")),
                            "Actual static import address plan differs");
                }
                if(Boolean.TRUE.equals(symbol.attributes().get("native_import_got"))){
                    ContentRef got=ContentRef.read(symbol.attributes().get("native_import_got_ref"));proof(got);Map<String,Object> plan=store.readJson(got);
                    require(!windows()&&Set.of("DATA","FUNCTION").contains(R8TypedCore.text(resolution.declaration().syntax(),"kind"))&&"DEFAULT".equals(symbol.visibility())
                            &&"NATIVE_IMPORT_GOT_PLAN".equals(plan.get("kind"))&&target.id.equals(plan.get("target"))&&symbol.id().equals(plan.get("symbol_id"))
                            &&symbol.name().equals(plan.get("native_symbol_name"))&&symbol.source().wire().equals(plan.get("import_resolution_ref"))
                            &&resolution.dependency().proof().wire().equals(plan.get("dependency_ref")),"Actual native data import GOT plan differs");
                }
            }
        }
        require(symbol.source().equals(resolution.evidence())||symbol.dependency().equals(resolution.dependency().proof()),"Actual symbol does not retain its verified import resolution");
        registerImport(resolution.declaration().id(),symbol);
    }
    void registerServiceImport(String importId,ContentRef resolution){
        mutable();proof(resolution);Decl actual=graph.imports().get(importId);require(actual!=null&&R8TypedCore.text(actual.syntax(),"kind").equals("SERVICE")&&serviceImports.putIfAbsent(importId,resolution)==null,"Invalid or duplicate actual service import resolution");
    }
    /** Retain the D10 import population without inventing native symbols for logical services or AIC bodies. */
    void prepareImports(R8ModuleResolver.ResolvedGraph resolved){
        mutable();require(globalsPrepared,"Actual global declarations must precede native import preparation");proof(resolved.graphRef());
        List<Map<String,Object>> rows=Json.array(store.readJson(resolved.graphRef()).get("symbol_table")).stream().map(Json::object).toList();
        Set<String> seen=new LinkedHashSet<>();
        for(R8ModuleResolver.Import item:resolved.resolution().imports()){
            if(item.owner()!=graph)continue;check.check();String id=item.declaration().id();
            require(graph.imports().get(id)==item.declaration()&&seen.add(id),"Actual D10 native import identity is duplicated or differs");
            proof(item.evidence());proof(item.dependency().proof());Map<String,Object> evidence=store.readJson(item.evidence());
            require("ResolvedImport".equals(evidence.get("kind"))&&id.equals(evidence.get("import_id"))&&graph.moduleId().equals(evidence.get("owner_module"))
                    &&item.dependency().proof().wire().equals(evidence.get("dependency_resolution")),"Actual native import resolution evidence differs");
            String kind=R8TypedCore.text(item.declaration().syntax(),"kind"),dependency=item.dependency().identityKind();
            List<Map<String,Object>> matches=rows.stream().filter(r->id.equals(r.get("internal_id"))&&graph.moduleId().equals(r.get("module_id"))
                    &&item.evidence().wire().equals(known(r.get("definition")))&&"IMPORT".equals(r.get("linkage"))).toList();
            require(matches.size()==1,"Actual D10 native import symbol row is absent or ambiguous: "+id);Map<String,Object> row=matches.get(0);
            if(kind.equals("SERVICE")){
                require(dependency.equals("OS_SERVICE")&&item.nativeSymbol()!=null&&item.module()==null,"Actual logical service import lacks its D10 service resolution");
                registerServiceImport(id,item.evidence());
            }else if(dependency.equals("AIC_MODULE")){
                require(item.module()!=null&&item.nativeSymbol()==null&&(item.function()!=null) != (item.data()!=null)
                        &&item.module().graph().target()==target,"Actual AIC import lacks its unique resolved body");
                require(moduleImports.putIfAbsent(id,item)==null,"Duplicate actual AIC module import");
            }else{
                require(dependency.equals("NATIVE_ARTIFACT")&&item.nativeSymbol()!=null&&item.module()==null,"Actual native import lacks its locked provider");
                R8ModuleResolver.NativeSymbol provider=item.nativeSymbol();proof(provider.declaration());
                require(Set.of("FUNCTION","DATA").contains(kind)&&provider.visibility().equals(row.get("visibility"))
                        &&provider.name().equals(known(row.get("external_name")))&&provider.name().equals(item.expected().get("name")),"Actual native import spelling, visibility or kind differs from D10");
                boolean slot=windows()&&kind.equals("DATA")&&R8TypedCore.text(item.dependency().declaration().syntax(),"kind").equals("SHARED");
                boolean got=!windows()&&Set.of("DATA","FUNCTION").contains(kind)&&provider.visibility().equals("DEFAULT");
                String key=digest(target.id+"/"+graph.moduleId()+"/"+id+"/"+item.evidence().sha256()),symbolId="native-import-"+key;
                String nativeName=slot?"__imp_"+provider.nativeName():provider.nativeName();Map<String,Object> attributes;
                if(slot){
                    ContentRef slotPlan=evidence("coff-import-pointer-slot",Json.obj("kind","NATIVE_COFF_IMPORT_POINTER_SLOT","state","COMPILE_PLAN",
                            "target",target.id,"symbol_id",symbolId,"slot_name",nativeName,"native_export_name",provider.nativeName(),
                            "native_declaration_ref",provider.declaration().wire(),"import_resolution_ref",item.evidence().wire(),"dependency_ref",item.dependency().proof().wire()));
                    attributes=Json.obj("import_id",id,"native_declaration_ref",provider.declaration().wire(),"native_import_pointer_slot",true,
                            "native_import_slot_ref",slotPlan.wire(),"native_export_name",provider.nativeName());
                }else if(got){
                    ContentRef gotPlan=evidence("import-got-plan",Json.obj("kind","NATIVE_IMPORT_GOT_PLAN","state","COMPILE_PLAN","target",target.id,
                            "symbol_id",symbolId,"native_symbol_name",nativeName,"native_declaration_ref",provider.declaration().wire(),
                            "import_resolution_ref",item.evidence().wire(),"dependency_ref",item.dependency().proof().wire()));
                    attributes=Json.obj("import_id",id,"native_declaration_ref",provider.declaration().wire(),"native_import_got",true,"native_import_got_ref",gotPlan.wire());
                }else if((windows()||!mach()&&Set.of("HIDDEN","PROTECTED").contains(provider.visibility()))
                        &&"STATIC".equals(R8TypedCore.text(item.dependency().declaration().syntax(),"kind"))){
                    ContentRef staticPlan=evidence("static-import-address",Json.obj("kind","NATIVE_STATIC_IMPORT_ADDRESS_PLAN",
                            "state","COMPILE_PLAN","target",target.id,"symbol_id",symbolId,"native_symbol_name",nativeName,
                            "import_kind",kind,"native_visibility",provider.visibility(),"native_declaration_ref",provider.declaration().wire(),
                            "import_resolution_ref",item.evidence().wire(),"dependency_ref",item.dependency().proof().wire()));
                    attributes=Json.obj("import_id",id,"native_declaration_ref",provider.declaration().wire(),
                            "native_import_static",true,"native_import_static_ref",staticPlan.wire());
                }else attributes=Json.obj("import_id",id,"native_declaration_ref",provider.declaration().wire());
                SymbolSpec symbol=new SymbolSpec(symbolId,nativeName,"IMPORT",provider.visibility(),kind.equals("DATA")?"OBJECT":"FUNCTION",
                        item.evidence(),item.dependency().proof(),declarationType(resolved,row),true,attributes,Json.object(row.get("abi")));
                R8ModuleResolver.Import prior=nativeImportResolutions.values().stream().filter(i->i.nativeSymbol().nativeName().equals(provider.nativeName())).findFirst().orElse(null);
                if(prior!=null){
                    SymbolSpec shared=imports.get(prior.declaration().id());require(prior.dependency()==item.dependency()&&prior.expected().equals(item.expected())
                            &&prior.nativeSymbol().equals(provider)&&shared.kind().equals(symbol.kind())&&shared.signature().sha256().equals(symbol.signature().sha256())
                            &&shared.abiProfile().equals(symbol.abiProfile()),"Conflicting native import declarations use the same symbol: "+provider.nativeName());symbol=shared;
                }
                registerImport(item,symbol);
                nativeImportResolutions.put(id,item);
                if(windows()&&kind.equals("FUNCTION")&&R8TypedCore.text(item.dependency().declaration().syntax(),"kind").equals("SHARED")){
                    SymbolSpec slotSpec;
                    if(prior!=null)slotSpec=Objects.requireNonNull(importAddressSlots.get(prior.declaration().id()));
                    else{
                        String slotId=symbol.id()+"-iat",slotName="__imp_"+provider.nativeName();
                        ContentRef slotPlan=evidence("coff-function-import-slot",Json.obj("kind","NATIVE_COFF_IMPORT_POINTER_SLOT","state","COMPILE_PLAN",
                                "target",target.id,"symbol_id",slotId,"slot_name",slotName,"native_export_name",provider.nativeName(),"import_kind","FUNCTION",
                                "native_declaration_ref",provider.declaration().wire(),"import_resolution_ref",item.evidence().wire(),"dependency_ref",item.dependency().proof().wire()));
                        slotSpec=new SymbolSpec(slotId,slotName,"IMPORT",provider.visibility(),"OBJECT",symbol.source(),symbol.dependency(),symbol.signature(),true,
                                Json.obj("import_id",id,"native_declaration_ref",provider.declaration().wire(),"native_import_pointer_slot",true,
                                        "native_import_slot_kind","FUNCTION","native_import_slot_ref",slotPlan.wire(),"native_export_name",provider.nativeName()),symbol.abiProfile());
                        registerExternal(slotSpec);
                    }
                    require(importAddressSlots.putIfAbsent(id,slotSpec)==null,"Duplicate actual native function import slot");
                }
            }
        }
        require(seen.equals(graph.imports().keySet()),"Actual resolved native import population differs from the accepted module");
    }
    void registerExternal(SymbolSpec symbol){
        mutable();registered(symbol);require(Set.of("IMPORT","GLOBAL","WEAK").contains(symbol.binding())&&symbol.dependency().present()&&symbol.signature().present(),"Actual external native symbol lacks typed dependency/signature");require(externals.putIfAbsent(symbol.id(),symbol)==null,"Duplicate native external symbol");
    }
    void registerPrivateInternalReference(SymbolSpec symbol){
        require(symbol.binding().equals("GLOBAL")&&symbol.visibility().equals("DEFAULT")&&Set.of("FUNCTION","OBJECT").contains(symbol.kind())&&Boolean.TRUE.equals(symbol.attributes().get("native_private_internal_reference")),"Exact generated private cross-object reference required");Map<String,Object> actual=store.readJson(symbol.source());require("NATIVE_PRIVATE_INTERNAL_REFERENCE".equals(actual.get("kind"))&&symbol.id().equals(actual.get("symbol_id"))&&symbol.name().equals(actual.get("native_name"))&&symbol.signature().wire().equals(actual.get("actual_signature_ref"))&&symbol.dependency().wire().equals(actual.get("actual_dependency_ref")),"Actual private cross-object reference symbol plan differs");registerExternal(symbol);
    }
    void registerLabel(String labelId,SymbolSpec symbol){
        mutable();id(labelId);registered(symbol);require(symbol.id().equals(labelId)&&symbol.binding().equals("LOCAL")&&symbol.kind().equals("NOTYPE")&&labelSymbols.putIfAbsent(labelId,symbol)==null,"Native placement label must bind its actual retained local symbol");
    }
    void registerExport(String exportId,String actualSymbolId,ContentRef proof){
        mutable();proof(proof);require(graph.exports().containsKey(exportId)&&exports.putIfAbsent(exportId,new Export(exportId,actualSymbolId,proof))==null,"Invalid or duplicate actual export binding");
    }
    private static Object known(Object value){Map<String,Object> option=Json.object(value);return "KNOWN".equals(option.get("kind"))?option.get("value"):null;}
    private String nativeSpelling(String name){return mach()?"_"+name:name;}
    private Map<String,Object> globalDeclaration(List<Map<String,Object>> rows,R8ModuleResolver.Module module,String id,boolean export){
        List<Map<String,Object>> found=rows.stream().filter(r->id.equals(r.get("internal_id"))&&module.key().moduleId().equals(r.get("module_id"))
                &&module.canonical().wire().equals(known(r.get("definition")))&&(export?known(r.get("section"))==null:known(r.get("section"))!=null)).toList();
        require(found.size()==1,"Actual D10 native global/export declaration is absent or ambiguous: "+id);return found.get(0);
    }
    private ContentRef declarationType(R8ModuleResolver.ResolvedGraph resolved,Map<String,Object> row){
        String sha=Json.text(Json.object(row.get("type_or_signature")).get("sha256"));
        ContentRef ref=resolved.evidence().stream().filter(r->r.present()&&sha.equals(r.sha256())&&MEDIA_TYPE_JSON.equals(r.mediaType())).findFirst().orElse(null);
        if(ref==null)throw unavailable("Actual retained D10 global type declaration unavailable");proof(ref);return ref;
    }
    private static final String MEDIA_TYPE_JSON="application/json";
    private void nativeGlobalLinkage(String binding){
        require(Set.of("LOCAL","GLOBAL","WEAK").contains(binding),"Unrecognized D10 global linkage");
    }
    /** Register actual D10 global declarations before any symbolic constant or static relocation is selected. */
    void prepareGlobals(R8ModuleResolver.ResolvedGraph resolved,R8AggregateDomain.StaticData actual,boolean executableLifecycleAvailable){
        mutable();check.check();require(!globalsPrepared&&actual.plan().graph()==graph,"Actual native static preparation is repeated or belongs to another graph");
        List<R8ModuleResolver.Module> modules=resolved.resolution().modules().stream().filter(m->m.graph()==graph).toList();
        require(modules.size()==1,"Actual resolved native global owner is absent or ambiguous");R8ModuleResolver.Module module=modules.get(0);nativeModule=module;
        proof(resolved.graphRef());proof(resolved.nativeLinkPlan());proof(actual.evidence());nativeGlobalLinkPlan=resolved.nativeLinkPlan();nativeStaticPlan=actual.evidence();
        List<Map<String,Object>> rows=Json.array(store.readJson(resolved.graphRef()).get("symbol_table")).stream().map(Json::object).toList();
        Map<String,SymbolSpec> named=new LinkedHashMap<>();
        for(R8ConstantData.GlobalImage image:actual.plan().globals()){
            check.check();String id=image.global().id();
            boolean activeRegistration=executableLifecycleAvailable&&!windows()&&!mach()&&image.runtimeInitializer()==null&&image.relocations().isEmpty()&&R8LinuxGlobalStorage.supportsDeclaration(graph,image.global());
            if(!image.fixups().isEmpty()||!image.activeMembers().isEmpty()&&!activeRegistration)
                throw unavailable("Actual protected initialization and active-member custody are not bound for native global: "+id);
            require(graph.globals().get(id)==image.global()&&staticImages.putIfAbsent(id,image)==null,"Actual static image identity differs");
            Map<String,Object> row=globalDeclaration(rows,module,id,false);require(image.storage().equals(known(row.get("section"))),"Actual global storage differs from D10");
            String binding=Json.text(row.get("linkage")),visibility=Json.text(row.get("visibility"));Object external=known(row.get("external_name"));
            boolean privateName=external==null||binding.equals("LOCAL");if(privateName){binding="LOCAL";visibility="DEFAULT";}nativeGlobalLinkage(binding);
            String key=digest(target.id+"/"+module.key().sourceSha256()+"/"+module.key().moduleVersion()+"/"+id);
            String name=privateName?nativeSpelling("aic_data_"+key):nativeSpelling(Json.text(external));
            ContentRef type=declarationType(resolved,row),source=evidence("native-global-declaration",Json.obj("kind","NATIVE_GLOBAL_DECLARATION","resolved_graph_ref",resolved.graphRef().wire(),"module",module.key().wire(),"module_content_ref",module.canonical().wire(),"static_plan_ref",actual.evidence().wire(),"d10_symbol",row));
            SymbolSpec symbol=new SymbolSpec("native-data-"+key,name,binding,visibility,image.storage().equals("TLS")?"TLS":"OBJECT",source,NONE,type,true,Json.obj("global_id",id),Json.object(row.get("abi")));
            if(image.runtimeInitializer()!=null)bindRuntimeGlobalInitializer(resolved,actual,image,symbol,executableLifecycleAvailable);
            registerGlobal(id,symbol);require(named.putIfAbsent(name,symbol)==null,"Duplicate actual native global spelling");
        }
        require(globals.keySet().equals(graph.globals().keySet()),"Actual native global population differs from accepted graph");
        for(Decl export:graph.exports().values()){
            check.check();var targetSymbol=R8TypedCore.record(export.syntax().field("symbol"));if(!R8TypedCore.text(targetSymbol,"kind").equals("GLOBAL"))continue;
            String id=R8TypedCore.text(targetSymbol,"id"),name=nativeSpelling(R8TypedCore.text(export.syntax(),"name"));SymbolSpec storage=globals.get(id);require(storage!=null,"Actual exported global storage is absent");
            Map<String,Object> row=globalDeclaration(rows,module,export.id(),true);String binding=Json.text(row.get("linkage")),visibility=Json.text(row.get("visibility"));nativeGlobalLinkage(binding);
            require(name.equals(nativeSpelling(Json.text(known(row.get("external_name")))))&&visibility.equals(R8TypedCore.text(export.syntax(),"visibility")),"Actual global export name or visibility differs from D10");
            ContentRef source=evidence("native-global-export-declaration",Json.obj("kind","NATIVE_GLOBAL_EXPORT_DECLARATION","resolved_graph_ref",resolved.graphRef().wire(),"module",module.key().wire(),"d10_symbol",row,"storage_declaration_ref",storage.source().wire()));
            SymbolSpec symbol=named.get(name);
            if(symbol==null){String key=digest(target.id+"/"+module.key().sourceSha256()+"/export/"+export.id());symbol=new SymbolSpec("native-data-export-"+key,name,binding,visibility,storage.kind(),source,NONE,declarationType(resolved,row),true,Json.obj("global_id",id),Json.object(row.get("abi")));
                named.put(name,symbol);globalAliases.computeIfAbsent(id,k->new ArrayList<>()).add(symbol);
            }else require(id.equals(symbol.attributes().get("global_id"))&&symbol.binding().equals(binding)&&symbol.visibility().equals(visibility),"Conflicting actual native global export spelling");
            registerExport(export.id(),symbol.id(),source);
        }
        globalsPrepared=true;
    }

    /** Bind the runtime-owned initializer function to one exact guarded executable lifecycle occurrence. */
    private void bindRuntimeGlobalInitializer(R8ModuleResolver.ResolvedGraph resolved,R8AggregateDomain.StaticData actual,
                                              R8ConstantData.GlobalImage image,SymbolSpec symbol,boolean executableLifecycleAvailable){
        String id=image.global().id();
        if(!executableLifecycleAvailable)throw unavailable("Actual guarded runtime global initialization requires an executable lifecycle: "+id);
        if(!Set.of("DATA","BSS").contains(image.storage())||!image.mutability().equals("mutable")||!symbol.binding().equals("LOCAL")
                ||!image.relocations().isEmpty()||!image.fixups().isEmpty()||!image.activeMembers().isEmpty())
            throw unavailable("Runtime global initializer requires private mutable ordinary storage without relocations or protected members: "+id);
        List<R8ModuleLifecycle.Entry> matches=resolved.lifecycle().init().stream().filter(entry->entry.module().graph()==graph
                &&entry.function().id().equals(image.runtimeInitializer())).toList();
        if(matches.size()!=1)throw unavailable("Runtime global initializer must bind one exact accepted module.init occurrence: "+id);
        R8ModuleLifecycle.Entry entry=matches.get(0);Function initializer=graph.functions().get(image.runtimeInitializer());
        if(initializer==null||entry.phase()!=R8ModuleLifecycle.Phase.INIT||entry.function()!=initializer
                ||!entry.function().signature().abi().equals("DP09-PRIVATE-CALL"))
            throw unavailable("Runtime global initializer does not bind the exact private lifecycle function: "+id);
        ContentRef binding=evidence("runtime-global-initializer-binding",Json.obj("kind","NATIVE_RUNTIME_GLOBAL_INITIALIZER_BINDING","state","COMPILE_PLAN",
                "target",target.id,"global_id",id,"symbol_id",symbol.id(),"static_plan_ref",actual.evidence().wire(),"resolved_graph_ref",resolved.graphRef().wire(),
                "module_lifecycle_plan_ref",resolved.initPlan().wire(),"initializer_function_id",image.runtimeInitializer(),"lifecycle_occurrence_ref",entry.wire(),
                "executable_startup_lifecycle_required",true,"storage",image.storage(),"mutability",image.mutability(),"protected_fixups",0,"active_members",0,"relocations",0));
        require(runtimeInitializerBindings.putIfAbsent(id,binding)==null,"Duplicate actual runtime global initializer binding");
    }

    /** Publish an imported AIC data export as an alias of the actual owning storage, never a copied value. */
    void bindDataReexports(R8ModuleResolver.ResolvedGraph resolved,Map<Graph,R8NativeSectionProducer> owners){
        mutable();require(globalsPrepared&&nativeModule!=null,"Native global declarations must precede data re-exports");
        List<Map<String,Object>> rows=Json.array(store.readJson(resolved.graphRef()).get("symbol_table")).stream().map(Json::object).toList();
        for(Decl export:graph.exports().values()){
            check.check();var reference=R8TypedCore.record(export.syntax().field("symbol"));
            if(!R8TypedCore.text(reference,"kind").equals("IMPORT"))continue;
            String importId=R8TypedCore.text(reference,"id");var imported=moduleImports.get(importId);
            if(imported==null||imported.data()==null)continue;
            StaticDataImport bound=staticDataImport(resolved,owners,imported,false);
            R8NativeSectionProducer owner=bound.owner();String global=imported.data().id();
            SymbolSpec storage=owner.globals.get(global);require(storage!=null,"Actual re-exported AIC storage is absent");
            var candidates=rows.stream().filter(r->nativeModule.key().moduleId().equals(r.get("module_id"))
                    &&export.id().equals(r.get("internal_id"))&&imported.evidence().wire().equals(known(r.get("definition")))
                    &&known(r.get("section"))==null).toList();
            require(candidates.size()==1,"Actual data re-export D10 declaration is absent or ambiguous");
            Map<String,Object> row=candidates.get(0);String name=nativeSpelling(R8TypedCore.text(export.syntax(),"name"));
            String binding=Json.text(row.get("linkage")),visibility=Json.text(row.get("visibility"));owner.nativeGlobalLinkage(binding);
            require(name.equals(nativeSpelling(Json.text(known(row.get("external_name")))))
                    &&visibility.equals(R8TypedCore.text(export.syntax(),"visibility")),"Actual data re-export name or visibility differs");
            ContentRef source=evidence("native-data-reexport",Json.obj("kind","NATIVE_GLOBAL_REEXPORT_DECLARATION",
                    "resolved_graph_ref",resolved.graphRef().wire(),"declared_module",nativeModule.key().wire(),
                    "declared_export_id",export.id(),"declared_import_id",importId,"actual_import_resolution_ref",imported.evidence().wire(),
                    "owner_module",owner.nativeModule.key().wire(),"owner_global_id",global,
                    "owner_storage_ref",storage.source().wire(),"d10_symbol",row));
            List<SymbolSpec> existing=new ArrayList<>(owner.globals.values());
            owner.globalAliases.values().forEach(existing::addAll);
            var matches=existing.stream().filter(s->s.name().equals(name)).toList();
            require(matches.size()<=1,"Ambiguous native data re-export spelling");
            SymbolSpec symbol;
            if(matches.isEmpty()){
                String key=digest(target.id+"/"+nativeModule.key().sourceSha256()+"/"+nativeModule.key().moduleVersion()+"/reexport/"+export.id());
                symbol=new SymbolSpec("native-data-reexport-"+key,name,binding,visibility,storage.kind(),source,NONE,
                        declarationType(resolved,row),true,Json.obj("global_id",global),Json.object(row.get("abi")));
                owner.globalAliases.computeIfAbsent(global,k->new ArrayList<>()).add(symbol);
            }else{
                symbol=matches.get(0);
                require(global.equals(symbol.attributes().get("global_id"))&&symbol.binding().equals(binding)
                        &&symbol.visibility().equals(visibility)&&symbol.signature().sha256().equals(declarationType(resolved,row).sha256())
                        &&symbol.abiProfile().equals(Json.object(row.get("abi"))),"Conflicting native data re-export alias");
            }
            require(delegatedDataExports.putIfAbsent(export.id(),source)==null,"Duplicate delegated native data export");
            owner.foreignDataExports.add(new ForeignDataExport(nativeModule.key(),export,importId,global,symbol.id(),source));
        }
    }

    /** Resolve public AIC function re-exports to the exact owning public ABI entry, selected later. */
    void bindFunctionReexports(R8ModuleResolver.ResolvedGraph resolved,Map<Graph,R8NativeSectionProducer> owners){
        mutable();require(nativeModule!=null,"Native declarations must precede function re-exports");
        List<Map<String,Object>> rows=Json.array(store.readJson(resolved.graphRef()).get("symbol_table")).stream().map(Json::object).toList();
        for(Decl export:graph.exports().values()){
            check.check();var reference=R8TypedCore.record(export.syntax().field("symbol"));
            if(!R8TypedCore.text(reference,"kind").equals("IMPORT"))continue;
            String importId=R8TypedCore.text(reference,"id");var initial=moduleImports.get(importId);
            if(initial==null||initial.function()==null)continue;
            Set<R8ModuleResolver.Import> seen=Collections.newSetFromMap(new IdentityHashMap<>());
            R8ModuleResolver.Import current=initial;Decl terminal;R8NativeSectionProducer owner;
            while(true){
                check.check();require(seen.add(current),"Circular actual AIC function re-export");
                var via=current.dependency().module();require(via!=null,"Actual AIC callable re-export has no module dependency");
                String name=Json.text(current.expected().get("name"));
                var matches=via.graph().exports().values().stream().filter(e->name.equals(R8TypedCore.text(e.syntax(),"name"))).toList();
                require(matches.size()==1,"Actual AIC callable export is absent or ambiguous");
                terminal=matches.get(0);var symbol=R8TypedCore.record(terminal.syntax().field("symbol"));
                String kind=R8TypedCore.text(symbol,"kind"),id=R8TypedCore.text(symbol,"id");
                if(kind.equals("IMPORT")){
                    var previous=current;
                    var next=resolved.resolution().imports().stream().filter(i->i.owner()==via.graph()&&i.declaration().id().equals(id)).toList();
                    require(next.size()==1&&next.get(0).function()==previous.function(),"Actual AIC callable re-export resolution differs");
                    current=next.get(0);continue;
                }
                require(kind.equals("FUNCTION")&&via==initial.module()&&via.graph().functions().get(id)==initial.function(),
                        "Actual AIC callable export does not own the resolved function");
                owner=owners.get(via.graph());require(owner!=null&&owner.nativeModule==via&&owner.target==target,
                        "Actual AIC callable owner differs");break;
            }
            var candidates=rows.stream().filter(r->nativeModule.key().moduleId().equals(r.get("module_id"))
                    &&export.id().equals(r.get("internal_id"))&&initial.evidence().wire().equals(known(r.get("definition")))
                    &&known(r.get("section"))==null).toList();
            require(candidates.size()==1,"Actual callable re-export D10 declaration is absent or ambiguous");
            var row=candidates.get(0);String name=nativeSpelling(R8TypedCore.text(export.syntax(),"name"));
            String binding=Json.text(row.get("linkage")),visibility=Json.text(row.get("visibility"));
            require(Set.of("GLOBAL","WEAK").contains(binding)&&name.equals(nativeSpelling(Json.text(known(row.get("external_name")))))
                    &&visibility.equals(R8TypedCore.text(export.syntax(),"visibility")),"Actual callable re-export name, linkage or visibility differs");
            if(binding.equals("WEAK")&&mach())throw unavailable("Actual weak callable re-export requires a target-specific coalesced atom plan");
            ContentRef source=evidence("native-function-reexport",Json.obj("kind","NATIVE_FUNCTION_REEXPORT_DECLARATION",
                    "resolved_graph_ref",resolved.graphRef().wire(),"declared_module",nativeModule.key().wire(),
                    "declared_export_id",export.id(),"declared_import_id",importId,"actual_import_resolution_ref",initial.evidence().wire(),
                    "owner_module",owner.nativeModule.key().wire(),"owner_function_id",initial.function().id(),
                    "owner_export_id",terminal.id(),"d10_symbol",row));
            require(delegatedFunctionExports.putIfAbsent(export.id(),source)==null,"Duplicate delegated native callable export");
            owner.pendingFunctionExports.add(new FunctionReexport(nativeModule.key(),export,importId,initial.function().id(),
                    terminal.id(),source,name,binding,visibility));
        }
    }
    /** Bind native shared-artifact re-exports to the exact D10 import and locked provider export. */
    void bindNativeArtifactReexports(R8ModuleResolver.ResolvedGraph resolved){
        mutable();require(nativeModule!=null,"Native declarations must precede native-artifact re-exports");
        List<Map<String,Object>> rows=Json.array(store.readJson(resolved.graphRef()).get("symbol_table")).stream().map(Json::object).toList();
        for(Decl export:graph.exports().values()){
            check.check();var reference=R8TypedCore.record(export.syntax().field("symbol"));
            if(!R8TypedCore.text(reference,"kind").equals("IMPORT"))continue;
            String importId=R8TypedCore.text(reference,"id");R8ModuleResolver.Import imported=nativeImportResolutions.get(importId);
            if(imported==null||!imported.dependency().identityKind().equals("NATIVE_ARTIFACT"))continue;
            boolean pe=windows(),mach=mach();
            if((!pe&&!mach)||!R8TypedCore.text(imported.dependency().declaration().syntax(),"kind").equals("SHARED"))
                throw unavailable("External native re-export requires a target-specific admitted forwarding implementation");
            R8ModuleResolver.NativeSymbol provider=imported.nativeSymbol();SymbolSpec actualImport=imports.get(importId);
            require(provider!=null&&actualImport!=null&&imported.module()==null,"Actual native re-export lacks its exact native import symbol");
            String providerKind=R8TypedCore.text(imported.declaration().syntax(),"kind");
            require(Set.of("FUNCTION","DATA").contains(providerKind)&&Set.of("GLOBAL","WEAK").contains(provider.linkage())
                    &&provider.name().equals(imported.expected().get("name")),"Actual native re-export provider kind or native name differs from D10");
            String exportName=nativeSpelling(R8TypedCore.text(export.syntax(),"name"));
            List<Map<String,Object>> declared=rows.stream().filter(row->nativeModule.key().moduleId().equals(row.get("module_id"))
                    &&export.id().equals(row.get("internal_id"))).toList();
            require(declared.size()==1,"Actual native re-export has no unique retained D10 export declaration");Map<String,Object> row=declared.get(0);
            Map<String,Object> definition=Json.object(row.get("definition"));
            require(exportName.equals(known(row.get("external_name")))&&R8TypedCore.text(export.syntax(),"visibility").equals(row.get("visibility"))
                    &&"KNOWN".equals(definition.get("kind"))&&imported.evidence().wire().equals(definition.get("value")),
                    "Actual native re-export name, visibility or imported D10 declaration differs");
            String dependencyId=R8NativeLinkBindings.dependencyId(imported.dependency());
            ContentRef actual=evidence(pe?"pe-native-artifact-reexport":"mach-native-artifact-reexport",Json.obj("kind",pe?"NATIVE_PE_FORWARDER_REEXPORT_DECLARATION":"NATIVE_MACHO_EXTERNAL_ARTIFACT_REEXPORT_DECLARATION",
                    "target",target.id,"resolved_graph_ref",resolved.graphRef().wire(),"declared_module",nativeModule.key().wire(),
                    "declared_export_id",export.id(),"declared_import_id",importId,"actual_import_resolution_ref",imported.evidence().wire(),
                    "provider_dependency_id",dependencyId,"provider_dependency_resolution_ref",imported.dependency().proof().wire(),
                    "provider_artifact_ref",imported.dependency().artifact().wire(),"provider_native_declaration_ref",provider.declaration().wire(),
                    "provider_native_name",provider.nativeName(),"provider_kind",providerKind,"export_name",exportName,"d10_export_symbol",row));
            nativeArtifactReexports.add(new NativeArtifactReexport(export,importId,actualImport.id(),exportName,provider.nativeName(),dependencyId,providerKind,actual));
        }
    }
    /** Attach aliases to the actual selected wrapper body once all native public entries have been selected. */
    private void prepareFunctionExportAliases(){
        for(FunctionReexport pending:pendingFunctionExports){
            check.check();proof(pending.proof());Export targetExport=exports.get(pending.ownerExportId());
            require(targetExport!=null,"Actual owning native public function wrapper was not selected");
            Body wrapper=bodies.values().stream().filter(b->b.symbol().id().equals(targetExport.actualSymbol())).findFirst().orElse(null);
            require(wrapper!=null&&wrapper.logicalId()==null&&Boolean.TRUE.equals(wrapper.symbol().attributes().get("native_export_wrapper"))
                    &&pending.functionId().equals(wrapper.symbol().attributes().get("logical_function_id")),
                    "Actual re-export target is not its owning native ABI wrapper");
            List<SymbolSpec> existing=new ArrayList<>(bodies.values().stream().map(Body::symbol).toList());
            functionAliases.values().forEach(existing::addAll);existing.addAll(globals.values());
            globalAliases.values().forEach(existing::addAll);
            var matches=existing.stream().filter(s->s.name().equals(pending.name())).toList();
            require(matches.size()<=1,"Ambiguous actual callable re-export spelling");SymbolSpec symbol;
            if(matches.isEmpty()){
                String key=digest(target.id+"/"+pending.module().sourceSha256()+"/"+pending.module().moduleVersion()+"/reexport/"+pending.declaration().id());
                symbol=new SymbolSpec("native-function-reexport-"+key,pending.name(),pending.binding(),pending.visibility(),"FUNCTION",
                        pending.proof(),NONE,wrapper.symbol().signature(),true,
                        Json.obj("native_export_wrapper",true,"logical_function_id",pending.functionId()),symbolAbi(wrapper.symbol()));
                functionAliases.computeIfAbsent(wrapper.bodyId(),k->new ArrayList<>()).add(symbol);
            }else{
                symbol=matches.get(0);boolean same=symbol.id().equals(wrapper.symbol().id())
                        ||functionAliases.getOrDefault(wrapper.bodyId(),List.of()).stream().anyMatch(s->s.id().equals(symbol.id()));
                require(same&&symbol.binding().equals(pending.binding())&&symbol.visibility().equals(pending.visibility())
                        &&symbol.signature().equals(wrapper.symbol().signature())&&symbolAbi(symbol).equals(symbolAbi(wrapper.symbol())),
                        "Conflicting actual native callable re-export alias");
            }
            foreignFunctionExports.add(new ForeignFunctionExport(pending.module(),pending.declaration(),pending.importId(),
                    pending.functionId(),wrapper.bodyId(),symbol.id(),pending.proof()));
        }
    }

    /** Freeze target-specific global groups after all module re-export aliases have been registered. */
    void prepareGlobalGroups(R8ModuleResolver.ResolvedGraph resolved){
        mutable();require(globalsPrepared&&nativeModule!=null,"Actual native global owner is not prepared");
        for(var entry:runtimeInitializerBindings.entrySet()){
            check.check();SymbolSpec owner=globals.get(entry.getKey());require(owner!=null,"Runtime-initialized global declaration is absent");
            List<SymbolSpec> symbols=new ArrayList<>();symbols.add(owner);symbols.addAll(globalAliases.getOrDefault(entry.getKey(),List.of()));
            if(symbols.size()!=1||!owner.binding().equals("LOCAL"))
                throw unavailable("Runtime-initialized private global cannot have exported, aliased, or coalesced storage: "+entry.getKey());
            proof(entry.getValue());
        }
        if(windows()||mach())for(var entry:globals.entrySet()){
            check.check();String id=entry.getKey();List<SymbolSpec> symbols=new ArrayList<>();symbols.add(entry.getValue());symbols.addAll(globalAliases.getOrDefault(id,List.of()));
            List<SymbolSpec> weak=symbols.stream().filter(s->s.binding().equals("WEAK")).toList();if(weak.isEmpty())continue;
            if(weak.size()!=1||symbols.stream().anyMatch(s->!s.binding().equals("LOCAL")&&!s.binding().equals("WEAK")))
                throw unavailable("Independent public weak aliases require distinct native coalescing keys: "+id);
            SymbolSpec key=weak.get(0);
            if(mach()&&!key.visibility().equals("DEFAULT"))
                throw unavailable("Mach-O weak data requires a public coalesced atom: "+id);
            String format=mach()?"MACH":"COFF";
            String groupId=format.toLowerCase(Locale.ROOT)+"-weak-data-"+digest(target.id+"/"+nativeModule.key().sourceSha256()+"/"+id);
            Group group=new Group(groupId,mach()?"COALESCED":"ANY",key.id(),null);require(globalGroups.putIfAbsent(id,group)==null,"Duplicate actual native global group");
            if(mach())require(machWeakSectionNames.putIfAbsent(group.id(),(staticImages.get(id).storage().equals("TLS")?"__aict":"__aicw")+digest(key.name()).substring(0,10))==null,"Duplicate Mach-O weak atom identity");
            ContentRef plan=evidence("weak-global-group",Json.obj("kind","NATIVE_"+format+"_WEAK_GLOBAL_GROUP","target",target.id,"global_id",id,
                    "group_id",group.id(),"selection",group.selection(),"key_symbol_id",key.id(),"native_name",key.name(),
                    "key_declaration_ref",key.source().wire(),"resolved_graph_ref",resolved.graphRef().wire(),"native_link_plan_ref",resolved.nativeLinkPlan().wire(),
                    "static_plan_ref",nativeStaticPlan.wire(),"member_symbol_ids",symbols.stream().map(SymbolSpec::id).toList()));
            globalGroupProofs.put(id,plan);
        }
    }
    void registerAddressTarget(SymbolKind kind,String logicalId,String actualSymbolId,ContentRef proof){
        mutable();proof(proof);id(actualSymbolId);require(declared(kind,logicalId),"Native address target does not bind accepted declared symbol");
        require(addressTargets.putIfAbsent(new AddressKey(kind,logicalId),new AddressTarget(actualSymbolId,proof))==null,"Duplicate actual native symbolic target override");
    }

    private record FunctionAddressImport(R8ModuleResolver.Import resolution,R8NativeSectionProducer owner,Body body){}
    /** Register actual private code definitions for address-valued AIC imports after owning body preparation. */
    void bindResolvedFunctionImports(R8ModuleResolver.ResolvedGraph resolved,Map<Graph,R8NativeSectionProducer> owners){
        mutable();Set<String> used=new LinkedHashSet<>(constantDataImports);
        for(var image:staticImages.values())for(var relocation:image.relocations()){
            check.check();var address=relocation.address();
            if(address.symbolKind()==SymbolKind.IMPORT&&moduleImports.containsKey(address.symbolId()))used.add(address.symbolId());
        }
        Map<Body,List<FunctionAddressImport>> groups=new LinkedHashMap<>();
        for(String id:used){
            check.check();var item=moduleImports.get(id);if(item.function()==null)continue;
            var owner=owners.get(item.module().graph());require(owner!=null&&owner.target==target,"Actual AIC code owner differs");
            var function=item.function();require(function==owner.graph.functions().get(function.id())
                    &&function.signature().abi().equals("DP09-PRIVATE-CALL"),"Actual AIC code import lacks its private function contract");
            Body body=owner.logicalBodies.get(function.id());require(body!=null&&body.symbol().kind().equals("FUNCTION"),
                    "Actual AIC code import has no prepared owning body");
            groups.computeIfAbsent(body,ignored->new ArrayList<>()).add(new FunctionAddressImport(item,owner,body));
        }
        for(var group:groups.entrySet()){
            check.check();Body body=group.getKey();List<FunctionAddressImport> members=group.getValue();
            R8NativeSectionProducer owner=members.get(0).owner();boolean local=owner==this;
            SymbolSpec definition=body.symbol();owner.registered(definition);
            require(members.stream().allMatch(m->m.owner()==owner),"Actual AIC code definition has inconsistent ownership");
            if(!local)require(definition.binding().equals("GLOBAL")&&definition.visibility().equals("HIDDEN")
                    &&Boolean.TRUE.equals(definition.attributes().get("native_private_internal")),
                    "Actual cross-object AIC code lacks a nonpreemptible owning definition");
            var ownerModule=resolved.resolution().modules().stream().filter(m->m.graph()==owner.graph).findFirst().orElseThrow();
            var callerModule=resolved.resolution().modules().stream().filter(m->m.graph()==graph).findFirst().orElseThrow();
            String refId=local?definition.id():"native-aic-code-ref-"+digest(callerModule.key().sourceSha256()+"/"+definition.id());
            List<Map<String,Object>> importsProof=new ArrayList<>();
            for(var member:members){
                var item=member.resolution();proof(item.evidence());proof(item.dependency().proof());
                importsProof.add(Json.obj("import_id",item.declaration().id(),"resolution_ref",item.evidence().wire(),
                    "dependency_ref",item.dependency().proof().wire(),"function_id",item.function().id()));
            }
            ContentRef binding=evidence("resolved-function-reference",Json.obj("kind","NATIVE_RESOLVED_AIC_FUNCTION_REFERENCE",
                "state","COMPILE_PLAN","target",target.id,"resolved_graph_ref",resolved.graphRef().wire(),
                "caller_module",callerModule.key().wire(),"owner_module",ownerModule.key().wire(),"same_object",local,
                "symbol_id",refId,"native_name",definition.name(),"owner_symbol_id",definition.id(),
                "owner_definition_ref",definition.source().wire(),"owner_signature_ref",definition.signature().wire(),
                "owner_function_id",body.logicalId(),"actual_imports",importsProof));
            if(!local){
                var first=members.get(0).resolution();
                registerExternal(new SymbolSpec(refId,definition.name(),"GLOBAL","DEFAULT","FUNCTION",binding,
                    first.dependency().proof(),definition.signature(),true,Json.obj("native_aic_function_reference",true),definition.abiProfile()));
            }
            for(var member:members)registerAddressTarget(SymbolKind.IMPORT,member.resolution().declaration().id(),refId,binding);
        }
    }

    private record StaticDataImport(R8ModuleResolver.Import resolution,R8NativeSectionProducer owner,
                                    Export exported,SymbolSpec definition){}
    private final Set<String> constantDataImports=new LinkedHashSet<>();
    /** Retain only active raw-address leaves of actual source constant uses. */
    void prepareConstantImports(R8ConstantData.ConstantPool constants){
        mutable();require(globalsPrepared&&constants.graph()==graph,"Actual native constant pool belongs to another graph");
        constants.requireComplete();
        for(var function:graph.functions().values())for(var node:function.nodes().values()){
            check.check();if(!node.opId().equals("const.value"))continue;
            require(node.operands().size()==1,"Actual native constant use has invalid operands");
            var ref=R8TypedCore.record(node.operands().get(0));var value=constants.value(R8TypedCore.text(ref,"id"));
            java.util.ArrayDeque<R8LogicalValue.Value> pending=new java.util.ArrayDeque<>();pending.add(value);
            while(!pending.isEmpty()){
                check.check();var part=pending.removeFirst();
                if(part instanceof R8LogicalValue.SymbolicAddress address){
                    if(address.type().kind()==R8TypedCore.TypeKind.RAW_PTR&&address.symbolKind()==SymbolKind.IMPORT
                            &&moduleImports.containsKey(address.symbolId()))constantDataImports.add(address.symbolId());
                }else if(part instanceof R8LogicalValue.Sequence sequence)pending.addAll(sequence.values());
                else if(part instanceof R8LogicalValue.Union union)pending.add(union.payload());
                else if(part instanceof R8LogicalValue.Variant variant&&variant.payload()!=null)pending.add(variant.payload());
            }
        }
    }
    /** Bind AIC data imports used by physical static relocations or source constant values. */
    void bindResolvedDataImports(R8ModuleResolver.ResolvedGraph resolved,Map<Graph,R8NativeSectionProducer> owners){
        mutable();require(globalsPrepared,"Actual native global preparation must precede static import binding");
        Set<String> used=new LinkedHashSet<>(constantDataImports),staticUses=new LinkedHashSet<>();
        for(var image:staticImages.values())for(var relocation:image.relocations()){
            check.check();var address=relocation.address();
            if(address.symbolKind()==SymbolKind.IMPORT&&moduleImports.containsKey(address.symbolId())){used.add(address.symbolId());staticUses.add(address.symbolId());}
        }
        Map<SymbolSpec,List<StaticDataImport>> groups=new LinkedHashMap<>();
        for(String id:used){
            check.check();var item=moduleImports.get(id);
            if(item.data()==null)continue;
            if(R8TypedCore.text(item.data().syntax(),"storage").equals("TLS")){
                if(staticUses.contains(id))throw unavailable("Static AIC import address requires a thread-relative TLS initialization plan: "+id);
                continue;
            }
            StaticDataImport bound=staticDataImport(resolved,owners,item);
            groups.computeIfAbsent(bound.definition(),ignored->new ArrayList<>()).add(bound);
        }
        for(var group:groups.entrySet()){
            check.check();SymbolSpec definition=group.getKey();List<StaticDataImport> members=group.getValue();
            R8NativeSectionProducer owner=members.get(0).owner();boolean local=owner==this;
            require(members.stream().allMatch(m->m.owner()==owner),"Actual static data definition has inconsistent ownership");
            var ownerModule=resolved.resolution().modules().stream().filter(m->m.graph()==owner.graph).findFirst().orElseThrow();
            var callerModule=resolved.resolution().modules().stream().filter(m->m.graph()==graph).findFirst().orElseThrow();
            String refId=local?definition.id():"native-aic-data-ref-"+digest(callerModule.key().sourceSha256()+"/"+definition.id());
            List<Map<String,Object>> importsProof=new ArrayList<>();
            for(StaticDataImport member:members){
                var item=member.resolution();proof(item.evidence());proof(item.dependency().proof());proof(member.exported().proof());
                importsProof.add(Json.obj("import_id",item.declaration().id(),"resolution_ref",item.evidence().wire(),
                    "dependency_ref",item.dependency().proof().wire(),"owner_export_id",member.exported().declaration(),
                    "owner_export_declaration_ref",member.exported().proof().wire()));
            }
            ContentRef binding=evidence("resolved-data-reference",Json.obj("kind","NATIVE_RESOLVED_AIC_DATA_REFERENCE",
                "state","COMPILE_PLAN","target",target.id,"resolved_graph_ref",resolved.graphRef().wire(),"caller_module",callerModule.key().wire(),
                "owner_module",ownerModule.key().wire(),"same_object",local,"symbol_id",refId,
                "native_name",definition.name(),"owner_symbol_id",definition.id(),"owner_definition_ref",definition.source().wire(),
                "owner_signature_ref",definition.signature().wire(),"actual_imports",importsProof));
            if(!local){
                var first=members.get(0).resolution();
                SymbolSpec reference=new SymbolSpec(refId,definition.name(),"GLOBAL","DEFAULT","OBJECT",binding,
                    first.dependency().proof(),definition.signature(),true,Json.obj("native_aic_data_reference",true),definition.abiProfile());
                registerExternal(reference);
            }
            for(StaticDataImport member:members)registerAddressTarget(SymbolKind.IMPORT,member.resolution().declaration().id(),refId,binding);
        }
    }
    private StaticDataImport staticDataImport(R8ModuleResolver.ResolvedGraph resolved,Map<Graph,R8NativeSectionProducer> owners,
                                              R8ModuleResolver.Import initial){
        return staticDataImport(resolved,owners,initial,true);
    }
    private StaticDataImport staticDataImport(R8ModuleResolver.ResolvedGraph resolved,Map<Graph,R8NativeSectionProducer> owners,
                                              R8ModuleResolver.Import initial,boolean requireAddress){
        Set<R8ModuleResolver.Import> seen=java.util.Collections.newSetFromMap(new java.util.IdentityHashMap<>());
        R8ModuleResolver.Import current=initial;
        while(true){
            check.check();require(seen.add(current),"Circular actual AIC data re-export");
            var via=current.dependency().module();require(via!=null,"Actual AIC data import has no module dependency");
            String name=Json.text(current.expected().get("name"));
            var candidates=via.graph().exports().values().stream().filter(e->name.equals(R8TypedCore.text(e.syntax(),"name"))).toList();
            require(candidates.size()==1,"Actual AIC data export is absent or ambiguous");
            Decl export=candidates.get(0);var symbol=R8TypedCore.record(export.syntax().field("symbol"));
            String kind=R8TypedCore.text(symbol,"kind"),id=R8TypedCore.text(symbol,"id");
            if(kind.equals("IMPORT")){
                var previous=current;
                var next=resolved.resolution().imports().stream().filter(i->i.owner()==via.graph()&&i.declaration().id().equals(id)).toList();
                require(next.size()==1&&next.get(0).data()==previous.data(),"Actual AIC data re-export resolution differs");
                current=next.get(0);continue;
            }
            require(kind.equals("GLOBAL")&&via==initial.module()&&initial.data()!=null&&via.graph().globals().get(id)==initial.data(),
                "Actual AIC data export does not own the resolved global");
            var owner=owners.get(via.graph());require(owner!=null&&owner.globalsPrepared&&owner.target==target,"Actual AIC data owner is not prepared for this target");
            Export binding=owner.exports.get(export.id());require(binding!=null,"Actual native AIC data export binding is absent");
            List<SymbolSpec> symbols=new ArrayList<>();symbols.add(owner.globals.get(id));symbols.addAll(owner.globalAliases.getOrDefault(id,List.of()));
            var matches=symbols.stream().filter(Objects::nonNull).filter(s->s.id().equals(binding.actualSymbol())).toList();
            require(matches.size()==1,"Actual native AIC data export symbol differs");
            var image=owner.staticImages.get(id);require(image!=null,"Actual AIC data storage image is absent");
            if(requireAddress&&(!image.fixups().isEmpty()||!image.activeMembers().isEmpty()||image.runtimeInitializer()!=null&&image.storage().equals("RODATA")))
                throw unavailable("Actual AIC data address requires a distinct initialized region: "+id);
            SymbolSpec definition=matches.get(0);owner.registered(definition);
            require(Set.of("OBJECT","TLS").contains(definition.kind())&&Set.of("GLOBAL","WEAK").contains(definition.binding())
                &&definition.name().equals(nativeSpelling(name))&&id.equals(definition.attributes().get("global_id")),
                "Actual native AIC data export has no matching object definition");
            return new StaticDataImport(initial,owner,binding,definition);
        }
    }

    void registerExceptionFrame(String bodyId,ContentRef proof){
        mutable();proof(proof);Map<String,Object> row=store.readJson(proof);
        require(bodyId.equals(row.get("function_id"))&&ContentRef.read(row.get("language_plan_ref")).present()&&exceptionRefs.putIfAbsent(bodyId,proof)==null,"Actual native exception frame source differs");
    }
    void registerData(DataSpec section){
        mutable();proof(section.source());if(section.payload()!=null){proof(section.payload());require(section.payload().sizeBytes()==section.logicalSize()&&MEDIA.equals(section.payload().mediaType()),"Actual native data payload extent/media differs");}
        for(DataEntity entity:section.entities())registered(entity.symbol());data.add(section);
    }
    void bindMachTlvBootstrap(String actualSymbolId){
        mutable();require(mach()&&tlvBootstrap==null,"Unexpected or repeated native Mach TLS bootstrap");id(actualSymbolId);tlvBootstrap=actualSymbolId;
    }
    void registerRuntimeRootDependency(SymbolSpec symbol,boolean machBootstrap){
        mutable();SymbolSpec prior=externals.get(symbol.id());if(prior==null)prior=imports.values().stream().filter(item->item.id().equals(symbol.id())).findFirst().orElse(null);
        if(prior==null)registerExternal(symbol);else require(prior.equals(symbol),"Actual root lookup dependency differs from registered native identity");
        if(machBootstrap){if(tlvBootstrap==null)bindMachTlvBootstrap(symbol.id());else require(tlvBootstrap.equals(symbol.id()),"Actual root lookup and module TLS share different Mach bootstrap symbols");}
    }
    record RuntimeTlsStorage(String addressSymbol,String templateSymbol,String sectionOffsetSymbol,ContentRef source){}
    /** Actual internal native TLS cell holds a worker-local pointer, never a process-global mutable root pointer. */
    RuntimeTlsStorage runtimeRootTls(String symbolId,ContentRef source){
        mutable();id(symbolId);proof(source);String ordinary=sectionId("TLS_DATA",ORDINARY),template=mach()?symbolId+"-template":symbolId;
        Map<String,Object> attributes=Json.obj("native_metadata_role","TLS_TEMPLATE","runtime_root_tls",true);
        SymbolSpec slot=internalData(template,"TLS",source,attributes);
        registerData(new DataSpec(ordinary,"TLS_DATA",ORDINARY,8,8,zeroTemplate(8,"runtime-root-tls"),null,source,List.of(new DataEntity(slot,0,8,8)),List.of(),Map.of(),Map.of(),List.of()));
        if(mach()){
            SymbolSpec logical=internalData(symbolId,"TLS",source,Json.obj("runtime_root_tls",true));
            machDescriptor(logical,template,source,Json.obj("runtime_root_tls",true));
        }
        String offsetSymbol=null;
        if(windows()){
            // The exact u32 SECREL metadata relocation yields the same TLS offset consumed by both selected Windows recipes.
            String section=sectionId("RODATA",ORDINARY),field=next("runtime-root-tls-offset-field");offsetSymbol=symbolId+"-secrel";
            String relocation=target==Target.T_WX?"IMAGE_REL_AMD64_SECREL":"IMAGE_REL_ARM64_SECREL";
            Fixup fixup=new Fixup(next("native-tls-offset-relocation"),Json.obj("kind","DATA","section_id",section,"data_field_id",field,"field_role","WINDOWS_TLS_SECTION_OFFSET"),relocation,symbolId,BigInteger.ZERO,"SECTION_BASE",null,false);
            SymbolSpec literal=internalData(offsetSymbol,"OBJECT",source,Json.obj("native_metadata_role","TLS_SECTION_OFFSET","runtime_root_tls",true));
            registerData(new DataSpec(section,"RODATA",ORDINARY,4,4,zeroTemplate(4,"runtime-root-tls-offset"),null,source,List.of(new DataEntity(literal,0,4,4)),List.of(),Map.of(field,new R8BranchPlacement.DataField(section,0,32,4,"UNSIGNED")),Map.of(),List.of(fixup)));
        }
        return new RuntimeTlsStorage(symbolId,template,offsetSymbol,source);
    }
    /** Read-only image anchor. The guarded loader may publish it once while payload is stopped.
     * A direct object contains zero bytes and cannot confer execution admission. */
    SymbolSpec runtimeLoaderAdmission(String symbolId,ContentRef source,ContentRef runtime,ContentRef loader,int bytes){
        mutable();id(symbolId);proof(source);proof(runtime);proof(loader);
        String section=sectionId("RODATA","ROOT_ADMISSION_"+digest(symbolId));
        SymbolSpec anchor=internalData(symbolId,"OBJECT",source,Json.obj("native_metadata_role","RUNTIME_LOADER_ADMISSION","runtime_loader_admission",true,"root_contract_ref",source.wire(),"runtime_profile_ref",runtime.wire(),"loader_contract_ref",loader.wire()));
        registerData(new DataSpec(section,"RODATA",ORDINARY,8,bytes,zeroTemplate(bytes,"runtime-loader-admission"),null,source,List.of(new DataEntity(anchor,0,bytes,8)),List.of(),Map.of(),Map.of(),List.of()));
        return anchor;
    }
    private boolean declared(SymbolKind kind,String logical){return switch(kind){case FUNCTION->graph.functions().containsKey(logical);case GLOBAL->graph.globals().containsKey(logical);case IMPORT->graph.imports().containsKey(logical);};}
    private SymbolSpec sourceSpec(SymbolKind kind,String logical){
        return switch(kind){case FUNCTION->{Body b=logicalBodies.get(logical);yield b==null?null:b.symbol();}case GLOBAL->globals.get(logical);case IMPORT->imports.get(logical);};
    }
    /** Bind an address of an actual private definition before section placement. */
    boolean supportsPrivateFunctionAddress(R8LogicalValue.SymbolicAddress address){
        if(address.type().kind()!=R8TypedCore.TypeKind.RAW_PTR||address.symbolKind()!=SymbolKind.FUNCTION
                ||!address.moduleId().equals(graph.moduleId())||addressTargets.containsKey(new AddressKey(address.symbolKind(),address.symbolId())))return false;
        Function function=graph.functions().get(address.symbolId());
        return function!=null&&function.signature().abi().equals("DP09-PRIVATE-CALL");
    }
    private SymbolSpec globalAddressSymbol(String id){
        SymbolSpec declared=globals.get(id);Group group=globalGroups.get(id);if(group==null)return declared;
        List<SymbolSpec> symbols=new ArrayList<>();symbols.add(declared);symbols.addAll(globalAliases.getOrDefault(id,List.of()));
        return symbols.stream().filter(s->s.id().equals(group.keySymbolId())).findFirst().orElseThrow(()->unavailable("Actual native global coalescing key is unavailable"));
    }
    boolean supportsDefinedAddress(R8LogicalValue.SymbolicAddress address){
        if(address.symbolKind()==SymbolKind.FUNCTION)return supportsPrivateFunctionAddress(address);
        if(address.symbolKind()==SymbolKind.IMPORT){
            if(addressTargets.containsKey(new AddressKey(SymbolKind.IMPORT,address.symbolId()))){
                var imported=moduleImports.get(address.symbolId());return address.type().kind()==R8TypedCore.TypeKind.RAW_PTR
                    &&address.moduleId().equals(graph.moduleId())&&imported!=null&&(imported.data()!=null||imported.function()!=null);
            }
            SymbolSpec symbol=importAddressSlots.getOrDefault(address.symbolId(),imports.get(address.symbolId()));return address.type().kind()==R8TypedCore.TypeKind.RAW_PTR&&address.moduleId().equals(graph.moduleId())
                    &&!addressTargets.containsKey(new AddressKey(address.symbolKind(),address.symbolId()))&&symbol!=null
                    &&(symbol.kind().equals("OBJECT")&&Boolean.TRUE.equals(symbol.attributes().get("native_import_pointer_slot"))
                    ||Set.of("OBJECT","FUNCTION").contains(symbol.kind())&&(Boolean.TRUE.equals(symbol.attributes().get("native_import_got"))
                        ||Boolean.TRUE.equals(symbol.attributes().get("native_import_static"))));
        }
        if(address.symbolKind()!=SymbolKind.GLOBAL||address.type().kind()!=R8TypedCore.TypeKind.RAW_PTR
                ||!address.moduleId().equals(graph.moduleId())||addressTargets.containsKey(new AddressKey(address.symbolKind(),address.symbolId())))return false;
        R8ConstantData.GlobalImage image=staticImages.get(address.symbolId());SymbolSpec symbol=globalAddressSymbol(address.symbolId());
        boolean publicBinding=symbol!=null&&(symbol.binding().equals("GLOBAL")||symbol.binding().equals("WEAK"));
        boolean visibility=symbol!=null&&(symbol.visibility().equals("DEFAULT")||!windows()&&symbol.visibility().equals("HIDDEN")
                ||!windows()&&!mach()&&Set.of("INTERNAL","PROTECTED").contains(symbol.visibility()));
        boolean bound=symbol!=null&&(symbol.binding().equals("LOCAL")||publicBinding&&visibility
                &&(!windows()||symbol.binding().equals("GLOBAL")||globalGroupProofs.containsKey(address.symbolId())));
        boolean initializerBound=image!=null&&(image.runtimeInitializer()==null||runtimeInitializerBindings.containsKey(address.symbolId()));
        return image!=null&&bound&&!image.storage().equals("TLS")&&initializerBound&&image.fixups().isEmpty()&&image.activeMembers().isEmpty();
    }
    /** Compiler-owned lookup of one registered static object. This address is
     * used to correlate protected storage, never to issue a user raw pointer. */
    R8NativeSymbolAddress.Binding registeredStaticAddress(R8TypedCore.Decl declaration){
        mutable();check.check();String id=declaration.id();var image=staticImages.get(id);var symbol=globalAddressSymbol(id);
        require(graph.globals().get(id)==declaration&&R8LinuxGlobalStorage.supportsDeclaration(graph,declaration)&&image!=null&&symbol!=null&&!symbol.binding().equals("WEAK")&&globalGroups.get(id)==null&&globalAliases.getOrDefault(id,List.of()).isEmpty()&&image.runtimeInitializer()==null&&image.relocations().isEmpty()&&image.fixups().isEmpty(),"Actual installed ordinary static global source differs");
        return globalAddressBinding(id,BigInteger.ZERO);
    }
    private R8NativeSymbolAddress.Binding globalAddressBinding(String id,BigInteger addend){
        SymbolSpec symbol=globalAddressSymbol(id);registered(symbol);
        boolean local=symbol.binding().equals("LOCAL"),got=!local&&!windows()&&symbol.visibility().equals("DEFAULT");ContentRef groupProof=globalGroupProofs.get(id);if(groupProof!=null)proof(groupProof);
        if(got)proof(nativeGlobalLinkPlan);
        var route=got?R8NativeSymbolAddress.Route.GOT_DEFINITION:R8NativeSymbolAddress.Route.DIRECT_LOCAL;
        var request=new R8NativeSymbolAddress.Request(target,graph.moduleId(),id,symbol.id(),route,"STATIC",addend);
        ContentRef initializer=runtimeInitializerBindings.get(id);if(initializer!=null)proof(initializer);
        ContentRef plan=evidence("global-address-plan",Json.obj("kind","NATIVE_GLOBAL_ADDRESS_PLAN","state","COMPILE_PLAN",
                "target",target.id,"route",route.name(),"symbol_id",symbol.id(),"native_name",symbol.name(),"binding",symbol.binding(),"visibility",symbol.visibility(),"typed_ir_ref",accepted.typedRef().wire(),"declaration_ref",symbol.source().wire(),"type_ref",symbol.signature().wire(),"coff_group_ref",groupProof==null?null:groupProof.wire(),"runtime_initializer_binding_ref",initializer==null?null:initializer.wire(),"resolution",local?"LOCAL_DEFINITION":got?"LINKER_GOT_DEFINITION":"NONPREEMPTIBLE_DEFINITION"));
        ContentRef binding=evidence("global-address-binding",Json.obj("kind","NativeSymbolAddressBinding","request",request.wire(),"resolution",local?"LOCAL_DEFINITION":got?"LINKER_GOT_DEFINITION":"NONPREEMPTIBLE_DEFINITION","declaration_ref",symbol.source().wire(),"symbol_plan_ref",plan.wire(),"linkage_authority_ref",got?nativeGlobalLinkPlan.wire():plan.wire()));
        return R8NativeSymbolAddress.bind(store,request,ignored->binding);
    }
    R8NativeSymbolAddress.Binding definedAddress(R8LogicalValue.SymbolicAddress address){
        if(address.symbolKind()==SymbolKind.IMPORT){
            mutable();check.check();require(supportsDefinedAddress(address),"Exact native import slot required");
            AddressTarget selected=addressTargets.get(new AddressKey(SymbolKind.IMPORT,address.symbolId()));
            if(selected!=null){
                var resolution=Objects.requireNonNull(moduleImports.get(address.symbolId()));proof(selected.proof());proof(nativeGlobalLinkPlan);
                boolean function=resolution.function()!=null;
                var route=function?R8NativeSymbolAddress.Route.RESOLVED_MODULE_FUNCTION:
                    windows()?R8NativeSymbolAddress.Route.RESOLVED_MODULE_DIRECT:R8NativeSymbolAddress.Route.RESOLVED_MODULE_GOT;
                var request=new R8NativeSymbolAddress.Request(target,graph.moduleId(),address.symbolId(),selected.symbol(),route,function?"CODE":"STATIC",address.addend());
                ContentRef binding=evidence("resolved-module-address",Json.obj("kind","NativeSymbolAddressBinding","request",request.wire(),
                    "resolution",function?"RESOLVED_AIC_FUNCTION_DEFINITION":"RESOLVED_AIC_DATA_DEFINITION","declaration_ref",resolution.evidence().wire(),
                    "symbol_plan_ref",selected.proof().wire(),"linkage_authority_ref",nativeGlobalLinkPlan.wire()));
                return R8NativeSymbolAddress.bind(store,request,ignored->binding);
            }
            SymbolSpec symbol=importAddressSlots.getOrDefault(address.symbolId(),imports.get(address.symbolId()));
            R8ModuleResolver.Import resolution=Objects.requireNonNull(nativeImportResolutions.get(address.symbolId()));boolean got=Boolean.TRUE.equals(symbol.attributes().get("native_import_got"));
            boolean direct=Boolean.TRUE.equals(symbol.attributes().get("native_import_static"));
            ContentRef slot=ContentRef.read(symbol.attributes().get(direct?"native_import_static_ref":got?"native_import_got_ref":"native_import_slot_ref"));proof(slot);
            var request=new R8NativeSymbolAddress.Request(target,graph.moduleId(),address.symbolId(),symbol.id(),
                    direct?R8NativeSymbolAddress.Route.IMPORT_DIRECT:R8NativeSymbolAddress.Route.IMPORT_INDIRECT,
                    imports.get(address.symbolId()).kind().equals("FUNCTION")?"CODE":"STATIC",address.addend());
            ContentRef binding=evidence("native-data-import-address",Json.obj("kind","NativeSymbolAddressBinding","request",request.wire(),
                    "resolution",direct?"STATIC_NATIVE_DEFINITION":got?"LINKER_IMPORT_GOT":"REGISTERED_IMPORT_POINTER_SLOT",
                    "relocation_symbol_id",symbol.id(),"declaration_ref",symbol.source().wire(),"logical_import_resolution_ref",resolution.evidence().wire(),
                    "symbol_plan_ref",slot.wire(),"linkage_authority_ref",resolution.dependency().proof().wire(),"import_slot_ref",slot.wire()));
            return R8NativeSymbolAddress.bind(store,request,ignored->binding);
        }
        if(address.symbolKind()==SymbolKind.GLOBAL){
            mutable();check.check();require(supportsDefinedAddress(address),"Exact native global address required");return globalAddressBinding(address.symbolId(),address.addend());
        }
        mutable();check.check();require(supportsPrivateFunctionAddress(address),"Exact private function address required");
        Function function=graph.functions().get(address.symbolId());
        Body body=logicalBodies.get(function.id());
        if(body==null)throw unavailable("Actual private function definition has not been registered");
        SymbolSpec symbol=body.symbol();
        require(symbol.kind().equals("FUNCTION")&&(symbol.binding().equals("LOCAL")
                ||symbol.binding().equals("GLOBAL")&&symbol.visibility().equals("HIDDEN")
                &&Boolean.TRUE.equals(symbol.attributes().get("native_private_internal"))),"Private function address lacks a nonpreemptible definition");
        registered(symbol);proof(body.frame().entryProof());
        var request=new R8NativeSymbolAddress.Request(target,graph.moduleId(),function.id(),symbol.id(),
                R8NativeSymbolAddress.Route.DIRECT_LOCAL,"CODE",address.addend());
        ContentRef plan=evidence("private-function-address-plan",Json.obj("kind","NATIVE_PRIVATE_FUNCTION_ADDRESS_PLAN",
                "state","COMPILE_PLAN","symbol_id",symbol.id(),"native_name",symbol.name(),"binding",symbol.binding(),
                "visibility",symbol.visibility(),"body_id",body.bodyId(),"typed_ir_ref",accepted.typedRef().wire(),"declaration_ref",symbol.source().wire(),
                "signature_ref",symbol.signature().wire(),"frame_entry_ref",body.frame().entryProof().wire()));
        ContentRef binding=evidence("private-function-address-binding",Json.obj("kind","NativeSymbolAddressBinding",
                "request",request.wire(),"resolution","LOCAL_DEFINITION","declaration_ref",symbol.source().wire(),
                "symbol_plan_ref",plan.wire(),"linkage_authority_ref",plan.wire()));
        return R8NativeSymbolAddress.bind(store,request,ignored->binding);
    }
    private String addressId(R8LogicalValue.SymbolicAddress address){
        AddressTarget actual=addressTargets.get(new AddressKey(address.symbolKind(),address.symbolId()));
        if(actual!=null)return actual.symbol();
        SymbolSpec source=sourceSpec(address.symbolKind(),address.symbolId());
        if(source==null)throw unavailable("Actual native symbol identity unavailable: "+address.symbolId());
        if(address.symbolKind()==SymbolKind.IMPORT&&importAddressSlots.containsKey(address.symbolId()))throw unavailable("Static data initializer cannot relocate a function IAT slot as the imported function address");
        if(Boolean.TRUE.equals(source.attributes().get("native_import_pointer_slot")))throw unavailable("Static data initializer cannot relocate an IAT slot as the imported data address");
        if(address.symbolKind()==SymbolKind.FUNCTION&&!graph.functions().get(address.symbolId()).signature().abi().equals("DP09-PRIVATE-CALL"))throw unavailable("Native-address function requires actual public ABI wrapper symbol");
        if(address.symbolKind()==SymbolKind.GLOBAL){
            R8ConstantData.GlobalImage image=staticImages.get(address.symbolId());
            require(image!=null,"Actual target static storage image is absent");
            if(image.runtimeInitializer()!=null&&image.storage().equals("RODATA")||!image.fixups().isEmpty()||!image.activeMembers().isEmpty())throw unavailable("Native raw address requires actual initialized region symbol distinct from a protected template");
        }
        return (address.symbolKind()==SymbolKind.GLOBAL?globalAddressSymbol(address.symbolId()):source).id();
    }
    /** Bind Windows DLL import addresses that cannot be represented by a static relocation to an IAT slot. */
    List<R8NativeStaticImportInitialization.Entry> prepareStaticImportInitialization(R8ModuleResolver.ResolvedGraph resolved){
        mutable();require(globalsPrepared&&staticImportPlan==null&&deferredStaticImports.isEmpty(),"Actual static import initialization preparation differs");
        if(!windows())return List.of();
        List<R8NativeStaticImportInitialization.Entry> result=new ArrayList<>();
        for(var image:staticImages.values())for(var relocation:image.relocations()){
            check.check();var address=relocation.address();
            if(address.symbolKind()!=SymbolKind.IMPORT)continue;
            String imported=address.symbolId();var resolution=nativeImportResolutions.get(imported);
            SymbolSpec slot=importAddressSlots.getOrDefault(imported,imports.get(imported));
            if(resolution==null||slot==null||!Boolean.TRUE.equals(slot.attributes().get("native_import_pointer_slot")))continue;
            String id=image.global().id();SymbolSpec destination=globals.get(id);
            // Public, read-only and TLS storage need distinct loader or thread initialization contracts.
            if(!image.storage().equals("DATA")||!image.mutability().equals("mutable")
                    ||destination==null||!Set.of("LOCAL","GLOBAL").contains(destination.binding())||globalGroups.containsKey(id)
                    ||image.alignment().compareTo(BigInteger.valueOf(8))<0)
                throw unavailable("Windows static import address requires aligned mutable non-group process data: "+id);
            long offset=relocation.offset().longValueExact(),size=image.layout().size().longValueExact();
            require(relocation.width()==8&&offset>=0&&offset%8==0&&size>=8&&offset<=size-8,"Actual Windows static import pointer extent differs");
            ContentRef slotPlan=ContentRef.read(slot.attributes().get("native_import_slot_ref"));proof(slotPlan);
            Map<String,Object> row=store.readJson(slotPlan);
            require("NATIVE_COFF_IMPORT_POINTER_SLOT".equals(row.get("kind"))&&target.id.equals(row.get("target"))
                    &&slot.id().equals(row.get("symbol_id"))&&slot.source().wire().equals(row.get("import_resolution_ref"))
                    &&resolution.dependency().proof().wire().equals(row.get("dependency_ref")),"Actual Windows static import slot differs");
            var zeroAddress=new R8LogicalValue.SymbolicAddress(address.type(),address.moduleId(),address.symbolKind(),address.symbolId(),BigInteger.ZERO);
            var source=definedAddress(zeroAddress);
            var request=new R8NativeSymbolAddress.Request(target,graph.moduleId(),id,destination.id(),
                    R8NativeSymbolAddress.Route.DIRECT_LOCAL,"STATIC",BigInteger.valueOf(offset));
            String placement=destination.binding().equals("LOCAL")?"LOCAL_DEFINITION":"NONPREEMPTIBLE_DEFINITION";
            ContentRef destinationPlan=evidence("static-import-destination",Json.obj("kind","NATIVE_GLOBAL_ADDRESS_PLAN",
                    "state","COMPILE_PLAN","target",target.id,"route","DIRECT_LOCAL","symbol_id",destination.id(),
                    "native_name",destination.name(),"binding",destination.binding(),"visibility",destination.visibility(),
                    "typed_ir_ref",accepted.typedRef().wire(),"declaration_ref",destination.source().wire(),
                    "type_ref",destination.signature().wire(),"coff_group_ref",null,"resolution",placement));
            ContentRef destinationBinding=evidence("static-import-destination-binding",Json.obj("kind","NativeSymbolAddressBinding",
                    "request",request.wire(),"resolution",placement,"declaration_ref",destination.source().wire(),
                    "symbol_plan_ref",destinationPlan.wire(),"linkage_authority_ref",destinationPlan.wire()));
            var targetBinding=R8NativeSymbolAddress.bind(store,request,ignored->destinationBinding);
            var entry=new R8NativeStaticImportInitialization.Entry(graph,id,destination.id(),offset,address.addend(),imported,
                    source,targetBinding,nativeStaticPlan,slotPlan,resolution.evidence(),resolution.dependency().proof());
            require(deferredStaticImports.putIfAbsent(relocation,entry)==null,"Duplicate actual Windows static import relocation");
            result.add(entry);
        }
        if(!result.isEmpty()){
            staticImportLoaderRequired=requiresLoaderInitialization(result);
            String stateId="native-static-import-state-"+digest(target.id+"/"+graph.moduleId()+"/"+nativeStaticPlan.sha256());
            ContentRef stateProof=evidence("static-import-state",Json.obj("kind","NATIVE_STATIC_IMPORT_STATE",
                    "target",target.id,"resolved_graph_ref",resolved.graphRef().wire(),"module",nativeModule.key().wire(),
                    "static_data_ref",nativeStaticPlan.wire(),"symbol_id",stateId,"size_bytes","8","alignment_bytes","8","initial_state","0"));
            SymbolSpec state=internalData(stateId,"OBJECT",stateProof,Json.obj("native_static_import_state",true));
            registerData(new DataSpec(sectionId("DATA",ORDINARY),"DATA",ORDINARY,8,8,zeroTemplate(8,"static-import-state-zero"),
                    null,stateProof,List.of(new DataEntity(state,0,8,8)),List.of(),Map.of(),Map.of(),List.of()));
            var request=new R8NativeSymbolAddress.Request(target,graph.moduleId(),stateId,state.id(),
                    R8NativeSymbolAddress.Route.DIRECT_LOCAL,"STATIC",BigInteger.ZERO);
            ContentRef binding=evidence("static-import-state-binding",Json.obj("kind","NativeSymbolAddressBinding","request",request.wire(),
                    "resolution","LOCAL_DEFINITION","declaration_ref",stateProof.wire(),"symbol_plan_ref",stateProof.wire(),
                    "linkage_authority_ref",nativeGlobalLinkPlan.wire()));
            staticImportState=R8NativeSymbolAddress.bind(store,request,ignored->binding);
        }
        return List.copyOf(result);
    }
    /** A native data consumer can read exported storage without entering a generated function. */
    private boolean requiresLoaderInitialization(List<R8NativeStaticImportInitialization.Entry> entries){
        Set<String> deferred=new LinkedHashSet<>();for(var entry:entries){check.check();deferred.add(entry.globalId());}
        List<String> pending=new ArrayList<>();Set<String> visited=new LinkedHashSet<>();
        for(var global:globals.entrySet()){
            check.check();String id=global.getKey();
            if(!global.getValue().binding().equals("LOCAL")||globalAliases.getOrDefault(id,List.of()).stream().anyMatch(a->!a.binding().equals("LOCAL")))
                pending.add(id);
        }
        for(int index=0;index<pending.size();index++){
            check.check();String id=pending.get(index);if(!visited.add(id))continue;
            if(deferred.contains(id))return true;
            var image=staticImages.get(id);if(image==null)continue;
            for(var relocation:image.relocations())enqueueLocalGlobal(relocation.address(),pending);
            for(var fixup:image.fixups()){
                check.check();enqueueLocalGlobal(fixup.address(),pending);
                List<R8LogicalValue.Value> values=new ArrayList<>();if(fixup.backing()!=null)values.add(fixup.backing());
                for(int i=0;i<values.size();i++){
                    check.check();var value=values.get(i);
                    if(value instanceof R8LogicalValue.SymbolicAddress address)enqueueLocalGlobal(address,pending);
                    else if(value instanceof R8LogicalValue.Sequence sequence)values.addAll(sequence.values());
                    else if(value instanceof R8LogicalValue.Union union)values.add(union.payload());
                    else if(value instanceof R8LogicalValue.Variant variant&&variant.payload()!=null)values.add(variant.payload());
                }
            }
        }
        return false;
    }
    private void enqueueLocalGlobal(R8LogicalValue.SymbolicAddress address,List<String> pending){
        if(address!=null&&address.symbolKind()==SymbolKind.GLOBAL&&address.moduleId().equals(graph.moduleId()))pending.add(address.symbolId());
    }
    boolean staticImportLoaderRequired(){return staticImportLoaderRequired;}
    R8NativeSymbolAddress.Binding staticImportState(){return staticImportState;}
    void installStaticImportInitialization(R8NativeStaticImportInitialization.Plan plan){
        mutable();require(staticImportPlan==null&&plan.owner()==graph,
                "Actual static import initialization plan belongs to another module");
        staticImportPlan=plan;
    }
    R8NativeStaticImportInitialization.Plan staticImportInitialization(){
        if(staticImportPlan==null)throw unavailable("Actual static import initialization plan is not bound");
        return staticImportPlan;
    }
    private String absoluteRelocation(){return switch(target){case T_LX->"R_X86_64_64";case T_LA->"R_AARCH64_ABS64";case T_LR->"R_RISCV_64";case T_WX->"IMAGE_REL_AMD64_ADDR64";case T_WA->"IMAGE_REL_ARM64_ADDR64";case T_MX->"X86_64_RELOC_UNSIGNED";case T_MA->"ARM64_RELOC_UNSIGNED";};}
    @Override public R8ConstantData.NativeRelocationBinding resolve(Graph actual,R8ConstantData.GlobalImage global,R8ConstantData.Relocation relocation,R8SymbolJson.Checkpoint checkpoint){
        checkpoint.check();require(actual==graph&&graph.globals().get(global.global().id())==global.global()&&relocation.width()==8&&relocation.address().moduleId().equals(graph.moduleId())&&declared(relocation.address().symbolKind(),relocation.address().symbolId()),"Actual static relocation origin differs");
        if(relocation.address().symbolKind()==SymbolKind.GLOBAL&&R8TypedCore.text(graph.globals().get(relocation.address().symbolId()).syntax(),"storage").equals("TLS"))throw unavailable("Static native address of TLS instance requires actual thread-relative initializer binding");
        return relocationProfile(absoluteRelocation());
    }
    private R8ConstantData.NativeRelocationBinding relocationProfile(String kind){
        Map<String,Object> row=relocationRows.get(kind);require(row!=null&&!Json.array(row.get("metadata_producer_binding")).isEmpty(),"No adopted native data relocation row for "+kind);
        return relocationProfiles.computeIfAbsent(kind,k->{
            byte[] bytes=R8Product.current().exactRowAsset(REGISTRY,"name",kind);
            require(bytes.length<=budget.cap("per_file_bytes"),"Actual native relocation registry row exceeds admitted evidence extent");
            ContentRef ref=store.putBytes(next("native-relocation-profile"),"application/json",bytes);Map<String,Object> profile=R8ModuleResolver.profileRef(kind,"1",ref);
            return new R8ConstantData.NativeRelocationBinding(profile,ref);
        });
    }
    private final class Buffer {
        final String id,kind,variant;final NativeName nativeName;final Group group;final boolean zero;
        final ByteArrayOutputStream raw;final long maximum;final List<R8DirectEncoder.Range> ranges=new ArrayList<>();final List<String> entityOrder=new ArrayList<>();
        final List<ContentRef> sources=new ArrayList<>();long size,alignment;
        Buffer(String id,String kind,String variant,long alignment,Group group){
            this.id=id;this.kind=kind;this.variant=variant;this.alignment=alignment;this.group=group;
            if(mach()&&group!=null){
                require(Set.of("CODE","DATA","RODATA","TLS_DATA").contains(kind)&&group.selection().equals("COALESCED"),
                        "Mach-O coalescing requires one code, data or TLV descriptor atom");
                String name=machWeakSectionNames.get(group.id());require(name!=null,"Mach-O weak atom lacks its public key spelling");
                require(!kind.equals("TLS_DATA")||variant.equals(MACH_TLV_DESCRIPTOR),"Mach-O weak TLS group must root its descriptor");
                nativeName=new NativeName(name,Set.of("CODE","RODATA").contains(kind)?"__TEXT":"__DATA",kind.equals("TLS_DATA")?Set.of("READ"):permissions(kind,false));
            }else nativeName=nativeName(id,kind,variant);
            zero=Set.of("BSS","TLS_BSS").contains(kind);raw=zero?null:new ByteArrayOutputStream();
            maximum=zero?budget.cap("artifact_bytes"):store.payloadCapacity(payloadId(id),MEDIA);
        }
        long append(long length,long align,ContentRef payload,List<R8DirectEncoder.Range> declared,ContentRef source,List<String> order){
            check.check();long start=align(size,align),end=add(start,length),delta=end-size;
            if(end>maximum||delta>budget.cap("artifact_bytes")-totalLogical)throw limit("Native section aggregate extent exceeds admitted limit");
            if(!zero&&(delta>budget.cap("compile_peak_memory")-totalPhysical||delta>budget.cap("total_artifact_bytes")-totalPhysical))throw limit("Actual materialized data exceeds compiler/aggregate byte bound");
            alignment=Math.max(alignment,align);if(start>size){
                ranges.add(new R8DirectEncoder.Range("PADDING",size,start-size,List.of()));
                if(!zero)raw.writeBytes(new byte[Math.toIntExact(start-size)]);
            }
            List<R8DirectEncoder.Range> actual=declared;
            if(length>0&&actual.isEmpty())actual=List.of(new R8DirectEncoder.Range("OTHER_DATA",0,length,List.of(source.artifactId())));
            long cursor=0;for(var range:actual){
                check.check();require(!range.kind().equals("INSTRUCTION_BYTES")&&range.offset()==cursor&&range.length()<=length-cursor,"Native initial contribution contains invalid source range");
                ranges.add(new R8DirectEncoder.Range(range.kind(),add(start,range.offset()),range.length(),range.sourceIds()));cursor=add(cursor,range.length());
            }
            require(cursor==length,"Actual native initial ranges do not cover contribution");
            if(!zero){proof(payload);byte[] bytes=store.readVerified(payload);require(bytes.length==length,"Actual native data extent changed");raw.writeBytes(bytes);totalPhysical=add(totalPhysical,delta);}
            else require(payload==null,"Native zero-fill contribution carries bytes");
            size=end;totalLogical=add(totalLogical,delta);sources.add(source);entityOrder.addAll(order);return start;
        }
    }
    private String payloadId(String section){return prefix+"-initial-"+digest(section);}
    private NativeName nativeName(String section,String kind,String variant){
        String name,segment=null;Set<String> permissions;
        if(mach()){
            if(variant.equals(MACH_WEAK_TLS_TEMPLATE)){require(kind.equals("TLS_DATA")&&section.startsWith("native-weak-tls-template-"),"Invalid Mach weak TLS template");name="__aicv"+digest(section).substring(0,10);segment="__DATA";permissions=permissions(kind,false);}
            else if(variant.equals(MACH_TLV_DESCRIPTOR)){require(kind.equals("TLS_DATA"),"Invalid Mach TLS descriptor kind");name="__thread_vars";segment="__DATA";permissions=Set.of("READ");}
            else if(variant.equals(MACH_TLS_INIT)){require(kind.equals("INIT_ARRAY"),"Invalid Mach TLS initializer kind");name="__thread_init";segment="__DATA";permissions=Set.of("READ");}
            else{
                require(variant.equals(ORDINARY),"Unadmitted Mach-O native section variant");
                name=switch(kind){case "CODE"->"__text";case "RODATA"->"__const";case "DATA"->"__data";case "BSS"->"__bss";case "TLS_DATA"->"__thread_data";case "TLS_BSS"->"__thread_bss";case "INIT_ARRAY"->"__mod_init_func";case "FINI_ARRAY"->"__mod_term_func";default->throw unavailable("Actual Mach-O section kind is outside admitted static layout: "+kind);};
                segment=Set.of("CODE","RODATA").contains(kind)?"__TEXT":"__DATA";permissions=permissions(kind,false);
            }
        }else if(windows()){
            if(variant.equals(ORDINARY)){
                name=switch(kind){case "CODE"->".text";case "RODATA"->".rdata";case "DATA"->".data";case "BSS"->".bss";case "TLS_DATA"->".tls$AIC";default->throw unavailable("Actual Windows section kind requires exact initialized template or callback plan: "+kind);};
                if(kind.equals("TLS_DATA"))name+=digest(section).substring(0,12);
                else if(!section.equals(sectionId(kind,variant)))name+="$AIC"+digest(section).substring(0,12);
            }else {
                require(variant.matches("CRT_X[A-Z]{1,4}")&&Set.of("INIT_ARRAY","FINI_ARRAY").contains(kind),"Unadmitted actual Windows loader callback section variant");
                name=".CRT$"+variant.substring(4);
            }
            permissions=permissions(kind,false);
        }else {
            require(variant.equals(ORDINARY),"Unadmitted actual ELF section variant");
            name=switch(kind){case "CODE"->".text";case "RODATA"->".rodata";case "DATA"->".data";case "BSS"->".bss";case "TLS_DATA"->".tdata";case "TLS_BSS"->".tbss";case "INIT_ARRAY"->".init_array";case "FINI_ARRAY"->".fini_array";default->throw unavailable("Actual ELF section kind outside adopted static table: "+kind);};
            if(!section.equals(sectionId(kind,variant)))name+=".aic."+digest(section).substring(0,12);
            permissions=permissions(kind,true);
        }
        return new NativeName(name,segment,permissions);
    }
    private Set<String> permissions(String kind,boolean elf){
        if(kind.equals("CODE"))return Set.of("READ","EXECUTE");
        if(Set.of("DATA","BSS","TLS_DATA","TLS_BSS").contains(kind)||elf&&Set.of("INIT_ARRAY","FINI_ARRAY").contains(kind))return Set.of("READ","WRITE");
        return Set.of("READ");
    }
    private Buffer buffer(String section,String kind,String variant,long alignment,Group group){
        if(mach()&&group==null&&!kind.equals("CODE")&&!variant.equals(MACH_WEAK_TLS_TEMPLATE))require(section.equals(sectionId(kind,variant)),"Mach ordinary data section ID must identify canonical coalesced native section");
        Buffer prior=sections.get(section);if(prior!=null){require(prior.kind.equals(kind)&&prior.variant.equals(variant)&&Objects.equals(prior.group,group),"Actual contributions to native section have incompatible type/group");prior.alignment=Math.max(prior.alignment,alignment);return prior;}
        Buffer actual=new Buffer(section,kind,variant,alignment,group);
        for(Buffer existing:sections.values())require(!actual.nativeName.name().equals(existing.nativeName.name())||!Objects.equals(actual.nativeName.segment(),existing.nativeName.segment()),"Native section name collision requires actual coalesced plan");
        sections.put(section,actual);return actual;
    }
    private void bind(SymbolSpec symbol,String section,long offset,long size,long alignment){
        require(offset>=0&&size>=0&&power(alignment)&&offset%alignment==0&&materialized.putIfAbsent(symbol.id(),new BoundSymbol(symbol,section,offset,size,alignment))==null,"Duplicate or invalid actual defined data symbol");
    }
    private void contribute(DataSpec spec){
        Buffer buffer=buffer(spec.sectionId(),spec.kind(),spec.variant(),spec.alignment(),spec.group());List<String> order=spec.entities().stream().map(e->e.symbol().id()).toList();
        long start=buffer.append(spec.logicalSize(),spec.alignment(),spec.payload(),spec.ranges(),spec.source(),order);
        for(DataEntity e:spec.entities()){
            check.check();require(e.offset()<=spec.logicalSize()&&e.size()<=spec.logicalSize()-e.offset()&&e.alignment()<=spec.alignment(),"Registered actual data symbol escapes typed contribution");
            bind(e.symbol(),spec.sectionId(),add(start,e.offset()),e.size(),e.alignment());
        }
        for(var item:spec.fields().entrySet()){
            check.check();R8BranchPlacement.DataField field=item.getValue();long width=(field.widthBits()+7L)/8;
            require(!buffer.zero&&field.sectionId().equals(spec.sectionId())&&field.offset()<=spec.logicalSize()-width&&field.offset()%field.alignmentBytes()==0&&field.alignmentBytes()<=spec.alignment(),"Actual typed data field escapes native contribution");
            R8BranchPlacement.DataField rebased=new R8BranchPlacement.DataField(spec.sectionId(),add(start,field.offset()),field.widthBits(),field.alignmentBytes(),field.signedness());
            require(fields.putIfAbsent(item.getKey(),rebased)==null,"Duplicate actual data field identity");
        }
        for(var item:spec.labels().entrySet()){
            check.check();var label=item.getValue();var field=spec.fields().get(label.dataFieldId());
            require(field!=null&&label.sectionId().equals(spec.sectionId())&&label.offset()==field.offset(),"Native data label has no actual typed initial field");
            require(labels.putIfAbsent(item.getKey(),new R8BranchPlacement.DataLabel(spec.sectionId(),add(start,label.offset()),label.dataFieldId()))==null,"Duplicate actual data label identity");
        }
        for(Fixup fix:spec.fixups()){
            check.check();Map<String,Object> origin=fix.origin(),row=relocationRows.get(fix.kind());String field=Json.text(origin.get("data_field_id"));
            require(origin.keySet().equals(Set.of("kind","section_id","data_field_id","field_role"))&&"DATA".equals(origin.get("kind"))&&spec.sectionId().equals(origin.get("section_id"))&&spec.fields().containsKey(field)&&row!=null&&!Json.array(row.get("metadata_producer_binding")).isEmpty()&&!fix.relaxationAllowed(),"Actual native data relocation lacks adopted typed field origin");
            fixups.add(fix);
        }
        if(Set.of("INIT_ARRAY","FINI_ARRAY").contains(spec.kind())){
            require(spec.logicalSize()%8==0&&spec.alignment()>=8&&spec.fixups().size()==spec.logicalSize()/8,"Native loader callback contribution requires exact pointer fields for every registered callback");
            Set<Long> callbacks=new LinkedHashSet<>();for(Fixup fix:spec.fixups()){
                R8BranchPlacement.DataField field=spec.fields().get(Json.text(fix.origin().get("data_field_id")));
                require(field!=null&&field.widthBits()==64&&field.offset()%8==0&&field.alignmentBytes()>=8&&fix.kind().equals(absoluteRelocation())&&fix.logicalAddend().signum()==0&&fix.pcAnchorKind().equals("ABSOLUTE")&&callbacks.add(field.offset()),"Native loader callback pointer must target exact registered function address");
            }
        }
    }
    /** Publish one exact MSVC C-initializer contribution for externally reachable process data. */
    void registerStaticImportLoader(String bodyId,SymbolSpec symbol,FrameAuthority frame){
        mutable();require(windows()&&staticImportLoaderRequired&&staticImportLoaderBody==null&&staticImportPlan!=null&&staticImportPlan.loaderRequired()
                &&symbol.signature().present()&&symbol.source().equals(staticImportPlan.evidence())
                &&Boolean.TRUE.equals(symbol.attributes().get("native_windows_crt_initializer")),"Actual Windows static import loader binding differs");
        registerBody(null,bodyId,symbol,frame);staticImportLoaderBody=bodyId;
        String section=sectionId("INIT_ARRAY","CRT_XIU"),field=next("static-import-crt-field");
        SymbolSpec slot=internalData("static-import-crt-slot-"+staticImportPlan.evidence().sha256(),"OBJECT",staticImportPlan.evidence(),
                Json.obj("native_windows_crt_initializer_slot",true));
        registerData(new DataSpec(section,"INIT_ARRAY","CRT_XIU",8,8,zeroTemplate(8,"static-import-crt-zero"),null,staticImportPlan.evidence(),
                List.of(new DataEntity(slot,0,8,8)),List.of(),Map.of(field,new R8BranchPlacement.DataField(section,0,64,8,"UNSIGNED")),Map.of(),
                List.of(pointer(section,field,symbol.id(),BigInteger.ZERO,"WINDOWS_CRT_INIT"))));
    }
    private ContentRef zeroTemplate(long size,String role){
        if(size>Integer.MAX_VALUE||size>budget.cap("compile_peak_memory")-totalPhysical)throw limit("Native zero template exceeds compiler bound");
        String id=next(role);store.requirePayloadCapacity(id,MEDIA,size);return store.putBytes(id,MEDIA,new byte[Math.toIntExact(size)]);
    }
    private SymbolSpec internalData(String id,String kind,ContentRef source,Map<String,Object> attrs){
        return new SymbolSpec(id,"aic_"+digest(id),"LOCAL","DEFAULT",kind,source,NONE,NONE,true,attrs);
    }
    private Fixup pointer(String section,String field,String targetSymbol,BigInteger addend,String role){
        return new Fixup(next("native-data-relocation"),Json.obj("kind","DATA","section_id",section,"data_field_id",field,"field_role",role),absoluteRelocation(),targetSymbol,addend,"ABSOLUTE",null,false);
    }
    private void staticGlobals(R8AggregateDomain.StaticData actual){
        require(globalsPrepared&&actual.plan().graph()==graph,"Static data plan was not prepared for this accepted typed graph");proof(actual.evidence());Map<String,Object> document=store.readJson(actual.evidence());
        require(document.get("validated_ir").equals(accepted.typedRef().wire()),"Actual static data evidence belongs to another accepted IR");
        Map<String,Map<String,Object>> retained=new LinkedHashMap<>();for(Object item:Json.array(document.get("globals"))){Map<String,Object> row=Json.object(item);require(retained.putIfAbsent(Json.text(row.get("global_id")),row)==null,"Duplicate actual retained static global");}
        require(retained.keySet().equals(graph.globals().keySet())&&globals.keySet().equals(graph.globals().keySet()),"Native global producer does not cover actual static declaration population");
        for(R8ConstantData.GlobalImage image:actual.plan().globals())require(staticImages.get(image.global().id())==image,"Actual global storage image changed after native declaration");
        for(R8ConstantData.GlobalImage image:actual.plan().globals()){
            check.check();String id=image.global().id();Map<String,Object> row=retained.remove(id);require(row!=null&&image.storage().equals(row.get("storage"))&&image.mutability().equals(row.get("mutability"))&&image.initialization().name().equals(row.get("initialization")),"Actual retained static storage/initializer differs");
            long size=R8Budget.unsigned(row.get("logical_size_bytes")),alignment=R8Budget.unsigned(row.get("alignment_bytes"));
            require(image.layout().size().equals(BigInteger.valueOf(size))&&image.alignment().equals(BigInteger.valueOf(alignment))&&power(alignment),"Actual static template size or alignment differs");
            ContentRef backing=ContentRef.read(row.get("physical_backing_ref"));boolean initialized=backing.present();require(initialized==image.hasBacking(),"Actual static backing disposition differs");
            if(initialized){proof(backing);require(backing.sizeBytes()==size&&MEDIA.equals(backing.mediaType()),"Actual static backing extent differs");}
            List<Object> retainedRelocs=Json.array(row.get("relocations")),protectedFixups=Json.array(row.get("protected_fixups"));
            require(retainedRelocs.size()==image.relocations().size()&&protectedFixups.size()==image.fixups().size()&&Json.array(row.get("active_members")).size()==image.activeMembers().size(),"Actual static field/fixup/active-member population differs");
            Group group=globalGroups.get(id);
            boolean tls=image.storage().equals("TLS"),logicalZero=image.storage().equals("BSS")||tls&&!windows()&&image.initialization()==R8ConstantData.Initialization.TYPED_ZERO&&image.fixups().isEmpty()&&image.activeMembers().isEmpty()&&image.relocations().isEmpty();
            // Mach coalesced atoms must have materialized bytes even for logical BSS.
            boolean zero=logicalZero&&!(mach()&&group!=null);
            String kind=tls?(zero?"TLS_BSS":"TLS_DATA"):mach()&&group!=null&&image.storage().equals("BSS")?"DATA":image.storage();
            if(logicalZero&&initialized)for(byte value:store.readVerified(backing))require(value==0,"Typed zero static backing contains nonzero bytes");
            boolean deferredImports=image.relocations().stream().anyMatch(deferredStaticImports::containsKey);
            boolean runtime=image.runtimeInitializer()!=null||!image.fixups().isEmpty()||!image.activeMembers().isEmpty()||deferredImports;
            ContentRef initializerBinding=runtimeInitializerBindings.get(id);require((image.runtimeInitializer()!=null)==(initializerBinding!=null),"Actual runtime global initializer evidence differs");if(initializerBinding!=null)proof(initializerBinding);
            boolean weakTls=mach()&&tls&&group!=null;
            String section=weakTls?"native-weak-tls-template-"+digest(machWeakSectionNames.get(group.id()))
                    :group==null?sectionId(kind,ORDINARY):"native-group-"+digest(kind+"/"+group.id()+"/"+id);
            SymbolSpec registered=globals.get(id);String storageSymbol=mach()&&tls?tlsTemplateSymbolId(id):registered.id();
            ContentRef groupProof=globalGroupProofs.get(id);if(group!=null&&(windows()||mach()))proof(groupProof);
            // A zero-extent ordinary ELF object needs a physical/linker anchor.
            // The symbol and protected logical allocation retain size zero;
            // the private zero byte is measured as native image storage only.
            boolean elfEmptyAnchor=!mach()&&!windows()&&!tls&&size==0&&group==null&&image.runtimeInitializer()==null&&image.relocations().isEmpty()&&image.fixups().isEmpty()&&R8LinuxGlobalStorage.supportsDeclaration(graph,image.global());
            long physicalSize=(mach()&&group!=null||elfEmptyAnchor)?Math.max(1,size):size;
            ContentRef staticProof=evidence("native-static-source",Json.obj("kind","NATIVE_STATIC_TEMPLATE_SOURCE","static_data_plan_ref",actual.evidence().wire(),"global_id",id,"actual_global",row,"symbol_id",registered.id(),"template_symbol_id",storageSymbol,"section_id",section,"native_group_ref",groupProof==null?null:groupProof.wire(),"runtime_initializer_binding_ref",initializerBinding==null?null:initializerBinding.wire(),"runtime_registration_required",runtime,"native_initialization_state",runtime?"PENDING_TRUSTED_INITIALIZATION":"TYPED_TEMPLATE","physical_storage_bytes",Long.toString(physicalSize),"elf_empty_anchor",elfEmptyAnchor));
            globalProofs.put(id,staticProof);
            ContentRef payload=zero?null:physicalSize!=size?zeroTemplate(physicalSize,elfEmptyAnchor?"empty-static-symbol-anchor":"empty-coalesced-atom")
                    :initialized?backing:zeroTemplate(physicalSize,"static-preinitialization-template");
            Map<String,R8BranchPlacement.DataField> fieldMap=new LinkedHashMap<>();List<Fixup> typedRelocations=new ArrayList<>();
            for(int j=0;j<image.relocations().size();j++){
                check.check();R8ConstantData.Relocation relocation=image.relocations().get(j);Map<String,Object> retainedField=Json.object(retainedRelocs.get(j));
                long offset=relocation.offset().longValueExact();require(!zero&&relocation.width()==8&&offset>=0&&offset<=size-8&&R8Budget.unsigned(retainedField.get("offset_bytes"))==offset&&R8Budget.unsigned(retainedField.get("width_bytes"))==8,"Actual static relocation lies outside native payload");
                var profile=relocationProfile(absoluteRelocation());require(profile.profile().equals(retainedField.get("native_relocation_profile")),"Actual static native relocation profile differs from retained plan");
                Map<String,Object> address=Json.object(retainedField.get("address"));require(address.equals(Json.obj("symbol",Json.obj("kind",relocation.address().symbolKind().name(),"id",relocation.address().symbolId()),"addend",relocation.address().addend().toString(),"type",relocation.address().type().id())),"Actual static symbolic address differs from retained plan");
                if(deferredStaticImports.containsKey(relocation)){
                    require(staticImportInitialization().containsEntry(deferredStaticImports.get(relocation)),
                            "Actual deferred static import is absent from the startup initialization plan");
                    continue;
                }
                String targetId=addressId(relocation.address()),field=next("static-pointer-field");int fieldAlignment=fieldAlignment(alignment,offset,8);
                fieldMap.put(field,new R8BranchPlacement.DataField(section,offset,64,fieldAlignment,"UNSIGNED"));
                typedRelocations.add(pointer(section,field,targetId,relocation.address().addend(),"STATIC_SYMBOL_ADDRESS"));
            }
            SymbolSpec nativeStorage=mach()&&tls?internalData(storageSymbol,"TLS",staticProof,Json.obj("global_id",id,"native_metadata_role","TLS_TEMPLATE")):withAttributes(registered,Json.obj("global_id",id,"static_source_ref",staticProof.wire(),"runtime_initialization_pending",runtime));
            List<DataEntity> entities=new ArrayList<>();entities.add(new DataEntity(nativeStorage,0,size,alignment));
            if(!(mach()&&tls))for(SymbolSpec alias:globalAliases.getOrDefault(id,List.of()))entities.add(new DataEntity(withAttributes(alias,Json.obj("global_id",id,"static_source_ref",staticProof.wire(),"runtime_initialization_pending",runtime)),0,size,alignment));
            contribute(new DataSpec(section,kind,weakTls?MACH_WEAK_TLS_TEMPLATE:ORDINARY,alignment,physicalSize,payload,weakTls?null:group,staticProof,entities,List.of(),fieldMap,Map.of(),typedRelocations));
            List<Map<String,Object>> backingSymbols=new ArrayList<>();
            for(int j=0;j<image.fixups().size();j++){
                check.check();R8ConstantData.Fixup fix=image.fixups().get(j);Map<String,Object> retainedFix=Json.object(protectedFixups.get(j));
                require(id.equals(retainedFix.get("global_id"))&&fix.kind().name().equals(retainedFix.get("kind"))&&fix.type().id().equals(retainedFix.get("type_id")),"Actual protected global fixup identity differs");
                Object retainedBacking=R8ForeignBinding.optional(retainedFix.get("backing_or_symbol"));
                if(fix.backing()!=null){
                    ContentRef immutable=ContentRef.read(retainedBacking);proof(immutable);int length=fix.backing() instanceof R8LogicalValue.Bytes bytes?bytes.byteLength():fix.backing() instanceof R8LogicalValue.Text text?text.byteLength():-1;
                    require(length>=0&&immutable.sizeBytes()==length&&MEDIA.equals(immutable.mediaType()),"Actual descriptor backing bytes differ from plan");
                    String backingId=staticBackingSymbolId(id,j),s=sectionId("RODATA",ORDINARY);
                    SymbolSpec symbol=internalData(backingId,"OBJECT",staticProof,Json.obj("global_id",id,"protected_fixup_ordinal",Integer.toString(j)));
                    contribute(new DataSpec(s,"RODATA",ORDINARY,1,length,immutable,null,staticProof,List.of(new DataEntity(symbol,0,length,1)),List.of(),Map.of(),Map.of(),List.of()));
                    backingSymbols.add(Json.obj("fixup_ordinal",Integer.toString(j),"symbol_id",backingId,"source_ref",immutable.wire()));
                }else require(retainedBacking==null,"Retained protected fixup fabricates native backing bytes");
            }
            if(mach()&&tls)machDescriptor(id,registered,storageSymbol,staticProof);
            globalRefs.add(evidence("native-global",Json.obj("kind","NATIVE_GLOBAL_PLAN","global_id",id,"symbol_id",registered.id(),"template_symbol_id",storageSymbol,"template_section_id",section,"static_source_ref",staticProof.wire(),"backing_symbols",backingSymbols,"static_import_initialization_ref",deferredImports?staticImportInitialization().evidence().wire():null,"runtime_initializer_binding_ref",initializerBinding==null?null:initializerBinding.wire(),"runtime_initialization_pending",runtime,"logical_storage",image.storage(),"mutability",image.mutability(),"logical_size_bytes",Long.toString(size),"alignment_bytes",Long.toString(alignment),"physical_storage_bytes",Long.toString(physicalSize),"elf_empty_anchor",elfEmptyAnchor)));
        }
        require(retained.isEmpty(),"Unaccounted retained static global occurrence");
    }
    private int fieldAlignment(long sectionAlignment,long offset,int width){
        long actual=offset==0?sectionAlignment:Math.min(sectionAlignment,Long.lowestOneBit(offset));return Math.toIntExact(Math.min(width,actual));
    }
    private SymbolSpec withAttributes(SymbolSpec source,Map<String,Object> values){
        Map<String,Object> merged=new LinkedHashMap<>(source.attributes());
        values.forEach((k,v)->{if(merged.containsKey(k))require(Objects.equals(merged.get(k),v),"Actual native symbol attribute conflicts with selected occurrence: "+k);else merged.put(k,v);});
        return new SymbolSpec(source.id(),source.name(),source.binding(),source.visibility(),source.kind(),source.source(),source.dependency(),source.signature(),source.required(),merged,source.abiProfile());
    }
    private void machDescriptor(String globalId,SymbolSpec declared,String template,ContentRef source){
        machDescriptor(declared,template,source,Json.obj("global_id",globalId));
    }
    private void machDescriptor(SymbolSpec declared,String template,ContentRef source,Map<String,Object> identity){
        SymbolSpec helper=externals.get(tlvBootstrap);if(helper==null)helper=imports.values().stream().filter(s->Objects.equals(s.id(),tlvBootstrap)).findFirst().orElse(null);
        if(helper==null||!helper.name().equals("__tlv_bootstrap")||!helper.kind().equals("FUNCTION")||!helper.dependency().present()||!helper.signature().present())throw unavailable("Actual approved Mach SDK __tlv_bootstrap import unavailable");
        Group group=identity.get("global_id") instanceof String global?globalGroups.get(global):null;
        String section=group==null?sectionId("TLS_DATA",MACH_TLV_DESCRIPTOR):"native-weak-tls-descriptor-"+digest(group.id());
        String thunk=next("tlv-thunk"),dataField=next("tlv-template");
        Map<String,R8BranchPlacement.DataField> dataFields=Map.of(thunk,new R8BranchPlacement.DataField(section,0,64,8,"UNSIGNED"),dataField,new R8BranchPlacement.DataField(section,16,64,8,"UNSIGNED"));
        List<Fixup> relocations=List.of(pointer(section,thunk,helper.id(),BigInteger.ZERO,"MACH_TLV_BOOTSTRAP"),pointer(section,dataField,template,BigInteger.ZERO,"MACH_TLV_TEMPLATE"));
        Map<String,Object> attributes=new LinkedHashMap<>(identity);attributes.put("native_metadata_role","TLS_DESCRIPTOR");attributes.put("template_symbol_id",template);
        SymbolSpec actual=withAttributes(declared,attributes);
        if(identity.containsKey("global_id")){
            List<DataEntity> entities=new ArrayList<>();entities.add(new DataEntity(actual,0,24,8));
            for(SymbolSpec alias:globalAliases.getOrDefault(Json.text(identity.get("global_id")),List.of()))entities.add(new DataEntity(withAttributes(alias,attributes),0,24,8));
            contribute(new DataSpec(section,"TLS_DATA",MACH_TLV_DESCRIPTOR,8,24,zeroTemplate(24,"tlv-template"),group,source,entities,List.of(),dataFields,Map.of(),relocations));
        }
        else registerData(new DataSpec(section,"TLS_DATA",MACH_TLV_DESCRIPTOR,8,24,zeroTemplate(24,"tlv-template"),null,source,List.of(new DataEntity(actual,0,24,8)),List.of(),dataFields,Map.of(),relocations));
    }
    private void validateBody(FunctionBody body,Body actual){
        require(body.function().id().equals(actual.bodyId())&&body.function().signatureRef().equals(actual.symbol().signature())&&body.function().abiProfile().equals(symbolAbi(actual.symbol())),"Actual selected machine body signature or ABI differs from registered native plan");
        proof(body.function().frameRef());proof(actual.symbol().source());
        Map<String,Object> signature=store.readJson(body.function().signatureRef());String schema=String.valueOf(signature.get("schema"));
        if(actual.logicalId()!=null){
            require(schema.equals("AIC.PrivateFunctionSignature/1")&&actual.logicalId().equals(signature.get("function_id"))&&accepted.typedRef().wire().equals(signature.get("typed_ir_ref"))&&symbolAbi(actual.symbol()).equals(signature.get("target_abi"))&&!Boolean.TRUE.equals(actual.symbol().attributes().get("native_export_wrapper")),"Actual private function body is not its retained FunctionEntry signature occurrence");
        }else if(schema.equals("AIC.NativeWindowsCrtInitializerSignature/1")){
            require(windows()&&staticImportLoaderRequired&&staticImportPlan!=null&&staticImportPlan.evidence().wire().equals(signature.get("static_import_plan_ref"))
                    &&accepted.typedRef().wire().equals(signature.get("typed_ir_ref"))&&symbolAbi(actual.symbol()).equals(signature.get("target_abi"))
                    &&List.of().equals(signature.get("arguments"))&&"I32".equals(signature.get("result")),"Actual Windows CRT initializer signature differs");
        }else if(schema.equals("AIC.NativeHelperSignature/1"))require(accepted.typedRef().wire().equals(signature.get("accepted_typed_ir"))&&symbolAbi(actual.symbol()).equals(signature.get("target_abi")),"Actual generated helper body signature does not bind accepted typed operation and target ABI");
        long outgoing=Math.max(actual.frame().outgoingBytes(),R8NativePrivateCalls.homeBytes(target));
        long scratchOffset=body.cursorPlan()==null?align(outgoing,16):R8NativeCursorEntry.layout(body.cursorPlan(),outgoing).scratchOffset();
        require(body.scratchOffset()==scratchOffset&&body.scratchBytes()>=0&&body.scratchOffset()<=actual.frame().stackBound()-body.scratchBytes(),"Actual machine scratch/outgoing frame demand differs");
    }
    R8Lowering.FrameRequirements frame(FunctionBody body){
        Body actual=bodies.get(body.function().id());if(actual==null)throw unavailable("Actual native frame authority missing for "+body.function().id());
        validateBody(body,actual);FrameAuthority f=actual.frame();long expectedResidue=codeAlignment()==1?8:0;
        require(f.entryModulus()>=Math.max(16,f.outgoingAlignment())&&f.entryResidue()%16==expectedResidue,"Granted native entry alignment differs from actual selected target ABI");
        proof(f.entryProof());proof(f.cleanup());proof(f.continuation());
        if(exceptionRefs.containsKey(actual.bodyId()))require(f.framePointer(),"Actual protected native exception frame requires stable admitted frame anchor");
        if(f.probe()!=null){
            require(windows(),"Native Windows helper probe applied outside its admitted target");
            SymbolSpec helper=externals.get(f.probe().symbolId());if(helper==null)helper=imports.values().stream().filter(s->s.id().equals(f.probe().symbolId())).findFirst().orElse(null);
            if(helper==null||!helper.name().equals("__chkstk")||!helper.kind().equals("FUNCTION")||!helper.signature().present()||!helper.dependency().present())throw unavailable("Actual typed __chkstk dependency is unavailable");
            require(f.probe().relocationKind().equals(target==Target.T_WX?"IMAGE_REL_AMD64_REL32":"IMAGE_REL_ARM64_BRANCH26"),"Actual native probe relocation differs from target");
        }
        R8AbiFramePlan.EntryAlignment entry=new R8AbiFramePlan.EntryAlignment(f.entryModulus(),f.entryResidue(),f.entryProof().artifactId());
        return new R8Lowering.FrameRequirements(entry,f.stackBound(),f.pageBytes(),f.outgoingBytes(),f.outgoingAlignment(),f.entryProof(),f.cleanup(),f.continuation(),f.probe(),f.framePointer());
    }
    R8Lowering.Sections sections(R8LegalIR.Result legal,R8AggregateDomain.StaticData staticData,List<FunctionBody> functions){
        require(staticImportLoaderRequired==(staticImportLoaderBody!=null),"Actual required Windows CRT initializer body was not registered");
        mutable();require(legal.graph()==graph&&logicalBodies.keySet().equals(graph.functions().keySet()),"Registered native function population does not cover actual legalization");
        Set<String> actualIds=new LinkedHashSet<>();
        for(FunctionBody body:functions){
            check.check();String bodyId=body.function().id();Body declared=bodies.get(bodyId);require(declared!=null&&actualIds.add(bodyId)&&!body.function().blocks().isEmpty(),"Actual selected body lacks unique registered native symbol");
            validateBody(body,declared);String section=body.function().blocks().get(0).sectionId();
            require(body.function().blocks().stream().allMatch(b->b.sectionId().equals(section)),"Actual body requires explicit native discontiguous-frame section plan");
            Buffer code=buffer(section,"CODE",ORDINARY,codeAlignment(),declared.group());
            code.entityOrder.add(declared.symbol().id());code.sources.add(declared.symbol().source());
        }
        require(actualIds.equals(bodies.keySet())&&actualIds.containsAll(exceptionRefs.keySet()),"Native registered body/exception population differs from actual selected MIR");
        staticGlobals(staticData);for(DataSpec contribution:data)contribute(contribution);
        Set<String> expectedImports=new LinkedHashSet<>(imports.keySet());for(String imported:serviceImports.keySet())require(expectedImports.add(imported),"Duplicate logical and native import identity");for(String imported:moduleImports.keySet())require(expectedImports.add(imported),"Duplicate AIC and native import identity");require(expectedImports.equals(graph.imports().keySet()),"Actual resolved ordinary/service import population differs");
        for(Decl declaration:graph.imports().values()){
            check.check();SymbolSpec symbol=imports.get(declaration.id());var nativeImport=nativeImportResolutions.get(declaration.id());var module=moduleImports.get(declaration.id());ContentRef proof=nativeImport!=null?nativeImport.evidence():symbol!=null?symbol.source():module!=null?module.evidence():serviceImports.get(declaration.id());
            List<String> internal=new ArrayList<>();if(module!=null)for(SymbolSpec external:externals.values())if(Boolean.TRUE.equals(external.attributes().get("native_aic_data_reference"))||Boolean.TRUE.equals(external.attributes().get("native_aic_function_reference"))){
                Map<String,Object> source=store.readJson(external.source());
                if(Json.array(source.get("actual_imports")).stream().map(Json::object).anyMatch(r->declaration.id().equals(r.get("import_id"))&&proof.wire().equals(r.get("resolution_ref"))))internal.add(external.id());
            }else if(Boolean.TRUE.equals(external.attributes().get("native_private_internal_reference"))){
                Map<String,Object> source=store.readJson(external.source());if(declaration.id().equals(source.get("actual_import_id"))&&proof.wire().equals(source.get("actual_resolution_ref")))internal.add(external.id());
            }
            importRefs.add(evidence("native-import",Json.obj("kind","NATIVE_IMPORT_PLAN","import_id",declaration.id(),"resolved_source_ref",proof.wire(),"symbol_id",symbol==null?null:symbol.id(),"dependency_ref",symbol==null?NONE.wire():symbol.dependency().wire(),"signature_ref",symbol==null?NONE.wire():symbol.signature().wire(),"actual_internal_reference_ids",internal,"resolution_scope",module!=null?"AIC_MODULE_RESOLUTION":symbol!=null?"NATIVE_SYMBOL":"OS_SERVICE_RESOLUTION")));
        }
        if(sections.isEmpty())buffer(sectionId("CODE",ORDINARY),"CODE",ORDINARY,codeAlignment(),null);
        List<R8DirectEncoder.SectionInput> plans=new ArrayList<>();Map<String,Long> sizes=new LinkedHashMap<>();
        for(Buffer buffer:sections.values()){
            check.check();ContentRef permission=evidence("native-section-permissions",R8ObjectWriter.permissions(buffer.nativeName.permissions()));
            ContentRef payload=null;if(!buffer.zero){
                require(buffer.raw.size()==buffer.size,"Actual native initial section byte extent differs");
                store.requirePayloadCapacity(payloadId(buffer.id),MEDIA,buffer.size);payload=store.putBytes(payloadId(buffer.id),MEDIA,buffer.raw.toByteArray());
            }
            Map<String,Object> attrs=new LinkedHashMap<>(Json.obj("native_source_refs",buffer.sources.stream().map(ContentRef::wire).distinct().toList(),"initial_ranges",buffer.ranges.stream().map(R8DirectEncoder.Range::wire).toList()));
            if(mach()&&buffer.group!=null&&!buffer.kind.equals("CODE")){
                BoundSymbol key=materialized.get(buffer.group.keySymbolId());
                require(key!=null&&key.section().equals(buffer.id)&&key.offset()==0&&buffer.size>0&&key.size()<=buffer.size,
                        "Actual Mach-O weak data key must root one complete materialized atom");
                attrs.put("atoms",List.of(Json.obj("offset","0","size",Long.toString(buffer.size),"symbol_id",key.spec().id())));
            }
            if(mach()&&buffer.variant.equals(MACH_WEAK_TLS_TEMPLATE)){
                require(buffer.entityOrder.size()==1,"Actual Mach-O weak TLS template must have one private root");
                BoundSymbol key=materialized.get(buffer.entityOrder.get(0));
                require(key!=null&&key.section().equals(buffer.id)&&key.offset()==0&&key.spec().binding().equals("LOCAL")
                        &&buffer.size>0&&key.size()<=buffer.size,"Actual Mach-O weak TLS template root differs");
                attrs.put("atoms",List.of(Json.obj("offset","0","size",Long.toString(buffer.size),"symbol_id",key.spec().id())));
            }
            ContentRef plan=evidence("native-section-plan",R8ObjectWriter.sectionPlan(buffer.id,buffer.nativeName.name(),buffer.nativeName.segment(),buffer.kind,buffer.alignment,buffer.size,permission,payload,buffer.group,attrs,List.copyOf(buffer.entityOrder),mach()?"MACH_OBJECT_ADDRESS":"SECTION_RELATIVE"));
            R8DirectEncoder.SectionInput input=new R8DirectEncoder.SectionInput(plan,buffer.id,buffer.kind,buffer.alignment,buffer.size,permission,payload,buffer.zero,List.copyOf(buffer.ranges));
            plans.add(input);sizes.put(buffer.id,buffer.size);
        }
        Set<String> ids=new LinkedHashSet<>();for(Fixup fix:fixups)require(ids.add(fix.id()),"Duplicate actual native initial relocation identity");
        produced=new R8Lowering.Sections(plans.stream().map(R8DirectEncoder.SectionInput::planRef).toList(),globalRefs,importRefs,List.copyOf(exceptionRefs.values()),sizes,fields,labels,fixups,plans);
        return produced;
    }
    private void appendActualSymbol(Map<String,R8ObjectWriter.SymbolInput> output,SymbolSpec spec,String definition,String section,long offset,long size,long alignment,Map<String,Object> attrs){
        SymbolSpec actual=withAttributes(spec,attrs);String fallback=(String)actual.attributes().get("weak_fallback_symbol_id"),search=(String)actual.attributes().get("weak_search");
        Symbol symbol=new Symbol(actual.id(),actual.name(),actual.binding(),actual.visibility(),actual.kind(),definition,section,offset,size,alignment,fallback,search,actual.attributes());
        R8ObjectWriter.SymbolInput prior=output.get(symbol.id());if(prior!=null){
            require(prior.symbol().equals(symbol)&&prior.sourceRef().equals(actual.source())&&prior.signature().equals(actual.signature())&&prior.dependency().equals(actual.dependency())&&prior.abiProfile().equals(symbolAbi(actual))&&prior.required()==actual.required(),"Native symbol ID has conflicting actual source/definition");
            return;
        }
        registered(actual);ContentRef plan=evidence("native-symbol-plan",R8ObjectWriter.symbolPlan(symbol,actual.source(),symbolAbi(actual),actual.dependency(),actual.signature(),actual.required()));
        output.put(symbol.id(),new R8ObjectWriter.SymbolInput(symbol,plan,actual.source(),symbolAbi(actual),actual.dependency(),actual.signature(),actual.required()));
    }
    List<R8ObjectWriter.SymbolInput> symbols(R8Lowering.Result lowering){
        require(produced!=null&&lowering.sections()==produced&&lowering.legal().graph()==graph,"Final native symbol producer does not bind actual selected section/placement");
        if(finalSymbols!=null)return finalSymbols;
        prepareFunctionExportAliases();
        var placement=lowering.machine().placement();Map<String,R8ObjectWriter.SymbolInput> output=new LinkedHashMap<>();
        require(lowering.frames().keySet().equals(bodies.keySet()),"Placed native frame population differs from actual body registrations");
        for(Body actual:bodies.values()){
            check.check();R8AbiFramePlan.Plan frame=lowering.frames().get(actual.bodyId());
            var begin=placement.labelSites().get(frame.request().beginLabel());var end=placement.labelSites().get(frame.request().endLabel());
            require(begin!=null&&end!=null&&begin.sectionId().equals(end.sectionId())&&end.offset()>begin.offset()&&sections.containsKey(begin.sectionId())&&sections.get(begin.sectionId()).kind.equals("CODE"),"Final actual native body range is absent");
            Map<String,Object> attrs=Json.obj("function_id",actual.bodyId(),"frame_plan_id",frame.id(),"placed_mir_ref",lowering.machine().mirRef().wire());
            if(actual.logicalId()!=null)attrs.put("logical_function_id",actual.logicalId());
            appendActualSymbol(output,actual.symbol(),"SECTION",begin.sectionId(),begin.offset(),end.offset()-begin.offset(),codeAlignment(),attrs);
            for(SymbolSpec alias:functionAliases.getOrDefault(actual.bodyId(),List.of()))
                appendActualSymbol(output,alias,"SECTION",begin.sectionId(),begin.offset(),end.offset()-begin.offset(),codeAlignment(),attrs);
        }
        for(BoundSymbol actual:materialized.values()){
            check.check();Long size=placement.sectionBytes().get(actual.section());require(size!=null&&actual.offset()<=size&&actual.size()<=size-actual.offset(),"Actual native defined data extent escapes placed section");
            appendActualSymbol(output,actual.spec(),"SECTION",actual.section(),actual.offset(),actual.size(),actual.alignment(),Map.of());
        }
        for(SymbolSpec actual:new LinkedHashSet<>(imports.values()))appendActualSymbol(output,actual,"UNDEFINED",null,0,0,1,Map.of());
        for(SymbolSpec actual:externals.values())appendActualSymbol(output,actual,"UNDEFINED",null,0,0,1,Map.of());
        for(var entry:labelSymbols.entrySet()){
            var label=placement.labelSites().get(entry.getKey());require(label!=null,"Registered native local label was not actually placed");
            appendActualSymbol(output,entry.getValue(),"SECTION",label.sectionId(),label.offset(),0,1,Map.of());
        }
        // Layout-generated paired-anchor/veneer labels are actual physical placement occurrences, not provider guesses.
        for(Map<String,Object> relocation:placement.relocationIntents()){
            check.check();String id=Json.text(relocation.get("target_symbol_id"));if(output.containsKey(id)||sections.containsKey(id))continue;
            var label=placement.labelSites().get(id);if(label==null)throw unavailable("Unbound actual native relocation target "+id);
            SymbolSpec spec=internalData(id,"NOTYPE",lowering.machine().mirRef(),Json.obj("placement_label_id",id));
            appendActualSymbol(output,spec,"SECTION",label.sectionId(),label.offset(),0,1,Map.of());
        }
        validateExportBindings(output);validateRegisteredPointers(output,placement);
        for(AddressTarget selected:addressTargets.values())require(output.containsKey(selected.symbol()),"Actual native address-target override has no retained symbol");
        for(Buffer section:sections.values())if(section.group!=null){
            Group group=section.group;if(group.keySymbolId()!=null){
                R8ObjectWriter.SymbolInput key=output.get(group.keySymbolId());Buffer owner=key==null?null:sections.get(key.symbol().sectionId());
                require(owner!=null&&(windows()||mach()?section.id.equals(owner.id):owner.group!=null&&group.id().equals(owner.group.id())),"Actual section group lacks its retained key symbol");
            }
            if(group.parentSectionId()!=null)require(sections.containsKey(group.parentSectionId()),"Actual associated native section lacks its parent");
        }
        finalSymbols=List.copyOf(output.values());return finalSymbols;
    }
    private void validateExportBindings(Map<String,R8ObjectWriter.SymbolInput> output){
        Set<String> declared=new LinkedHashSet<>(exports.keySet());
        for(String id:delegatedDataExports.keySet())require(declared.add(id),"Duplicate local or delegated native export");
        for(String id:delegatedFunctionExports.keySet())require(declared.add(id),"Duplicate local or delegated native export");
        for(NativeArtifactReexport export:nativeArtifactReexports)require(declared.add(export.declaration().id()),"Duplicate local, delegated or native-artifact export");
        require(declared.equals(graph.exports().keySet()),"Actual public adapter/export symbol population differs from accepted export declarations");
        for(Export export:exports.values()){
            check.check();Decl declaration=graph.exports().get(export.declaration());var symbol=R8TypedCore.record(declaration.syntax().field("symbol"));String kind=R8TypedCore.text(symbol,"kind"),logical=R8TypedCore.text(symbol,"id");
            R8ObjectWriter.SymbolInput input=output.get(export.actualSymbol());if(input==null)throw unavailable("Actual public native export symbol is unavailable: "+export.declaration());
            String publicName=R8TypedCore.text(declaration.syntax(),"name");String nativeName=mach()?"_"+publicName:publicName;
            require(input.symbol().name().equals(nativeName)&&!input.symbol().binding().equals("LOCAL")&&input.symbol().visibility().equals(R8TypedCore.text(declaration.syntax(),"visibility")),"Actual export native ABI name/linkage/visibility differs from declared export");
            if(kind.equals("FUNCTION")){
                require(input.symbol().kind().equals("FUNCTION")&&input.symbol().definition().equals("SECTION")&&Boolean.TRUE.equals(input.symbol().attributes().get("native_export_wrapper"))&&logical.equals(input.symbol().attributes().get("logical_function_id")),"Public function export lacks actual native ABI wrapper");
                Body wrapper=bodies.get(input.symbol().attributes().get("function_id"));require(wrapper!=null&&wrapper.logicalId()==null,"Public ABI wrapper is not its distinct actual selected machine body");
            }else if(kind.equals("GLOBAL")){
                require(Set.of("OBJECT","TLS").contains(input.symbol().kind())&&logical.equals(input.symbol().attributes().get("global_id")),"Actual public data export differs from native storage binding");
            }else require(kind.equals("IMPORT")&&imports.containsKey(logical)&&imports.get(logical).id().equals(input.symbol().id()),"Actual re-export lacks admitted native imported symbol");
            proof(export.proof());
            ContentRef actual=evidence("native-export-binding",Json.obj("kind","NATIVE_EXPORT_BINDING","declared_module",nativeModule.key().wire(),"declared_export_id",export.declaration(),"declared_symbol_kind",kind,"declared_symbol_id",logical,"resolved_owner_global_id",kind.equals("GLOBAL")?logical:null,"actual_symbol_plan",input.planRef().wire(),"actual_binding_proof",export.proof().wire()));
            exportBindings.add(new ExportBinding(nativeModule.key(),export.declaration(),input.symbol().id(),input.symbol().name(),actual));
        }
        for(ForeignFunctionExport export:foreignFunctionExports){
            check.check();proof(export.proof());Map<String,Object> source=store.readJson(export.proof());
            require("NATIVE_FUNCTION_REEXPORT_DECLARATION".equals(source.get("kind"))
                    &&export.module().wire().equals(source.get("declared_module"))&&nativeModule.key().wire().equals(source.get("owner_module"))
                    &&export.functionId().equals(source.get("owner_function_id")),"Actual native callable re-export provenance differs");
            R8ObjectWriter.SymbolInput input=output.get(export.symbolId());Body wrapper=bodies.get(export.wrapperBodyId());
            require(input!=null&&wrapper!=null&&input.symbol().kind().equals("FUNCTION")&&input.symbol().definition().equals("SECTION")
                    &&Boolean.TRUE.equals(input.symbol().attributes().get("native_export_wrapper"))
                    &&export.functionId().equals(input.symbol().attributes().get("logical_function_id"))
                    &&export.wrapperBodyId().equals(input.symbol().attributes().get("function_id"))
                    &&input.symbol().name().equals(nativeSpelling(R8TypedCore.text(export.declaration().syntax(),"name")))
                    &&input.symbol().visibility().equals(R8TypedCore.text(export.declaration().syntax(),"visibility")),
                    "Actual native callable re-export does not bind its owning ABI wrapper");
            ContentRef actual=evidence("native-export-binding",Json.obj("kind","NATIVE_EXPORT_BINDING",
                    "declared_module",export.module().wire(),"declared_export_id",export.declaration().id(),
                    "declared_symbol_kind","IMPORT","declared_symbol_id",export.importId(),"resolved_owner_global_id",null,
                    "resolved_owner_function_id",export.functionId(),"actual_symbol_plan",input.planRef().wire(),
                    "actual_binding_proof",export.proof().wire()));
            exportBindings.add(new ExportBinding(export.module(),export.declaration().id(),input.symbol().id(),input.symbol().name(),actual));
        }
        for(ForeignDataExport export:foreignDataExports){
            check.check();proof(export.proof());Map<String,Object> source=store.readJson(export.proof());
            require("NATIVE_GLOBAL_REEXPORT_DECLARATION".equals(source.get("kind"))
                    &&export.module().wire().equals(source.get("declared_module"))&&nativeModule.key().wire().equals(source.get("owner_module"))
                    &&export.globalId().equals(source.get("owner_global_id")),"Actual native data re-export provenance differs");
            R8ObjectWriter.SymbolInput input=output.get(export.symbolId());
            require(input!=null&&Set.of("OBJECT","TLS").contains(input.symbol().kind())&&input.symbol().definition().equals("SECTION")
                    &&export.globalId().equals(input.symbol().attributes().get("global_id"))
                    &&input.symbol().name().equals(nativeSpelling(R8TypedCore.text(export.declaration().syntax(),"name")))
                    &&input.symbol().visibility().equals(R8TypedCore.text(export.declaration().syntax(),"visibility")),
                    "Actual native data re-export does not bind its owning storage");
            ContentRef actual=evidence("native-export-binding",Json.obj("kind","NATIVE_EXPORT_BINDING",
                    "declared_module",export.module().wire(),"declared_export_id",export.declaration().id(),
                    "declared_symbol_kind","IMPORT","declared_symbol_id",export.importId(),"resolved_owner_global_id",export.globalId(),
                    "actual_symbol_plan",input.planRef().wire(),"actual_binding_proof",export.proof().wire()));
            exportBindings.add(new ExportBinding(export.module(),export.declaration().id(),input.symbol().id(),input.symbol().name(),actual));
        }
        for(NativeArtifactReexport export:nativeArtifactReexports){
            check.check();proof(export.proof());Map<String,Object> source=store.readJson(export.proof());
            boolean pe=windows(),mach=mach();String expectedKind=pe?"NATIVE_PE_FORWARDER_REEXPORT_DECLARATION":"NATIVE_MACHO_EXTERNAL_ARTIFACT_REEXPORT_DECLARATION";
            require((pe||mach)&&expectedKind.equals(source.get("kind"))
                    &&nativeModule.key().wire().equals(source.get("declared_module"))
                    &&export.declaration().id().equals(source.get("declared_export_id"))
                    &&export.importId().equals(source.get("declared_import_id"))
                    &&export.dependencyId().equals(source.get("provider_dependency_id"))
                    &&export.providerName().equals(source.get("provider_native_name"))
                    &&export.providerKind().equals(source.get("provider_kind"))
                    &&export.exportName().equals(source.get("export_name")),"Actual native artifact re-export provenance differs");
            R8ObjectWriter.SymbolInput input=output.get(export.symbolId());
            require(input!=null&&input.symbol().definition().equals("UNDEFINED")
                    &&input.symbol().name().equals(pe&&export.providerKind().equals("DATA")?"__imp_"+export.providerName():export.providerName()),
                    "Actual native artifact re-export does not bind its selected native import symbol");
            ContentRef actual=evidence("native-export-binding",Json.obj("kind","NATIVE_EXPORT_BINDING",
                    "declared_module",nativeModule.key().wire(),"declared_export_id",export.declaration().id(),
                    "declared_symbol_kind","IMPORT","declared_symbol_id",export.importId(),"resolved_owner_global_id",null,
                    "resolved_owner_function_id",null,"actual_symbol_plan",input.planRef().wire(),
                    "native_artifact_format",pe?"PE_FORWARDER":"MACHO_REEXPORT","native_artifact_provider_name",export.providerName(),"native_artifact_dependency_id",export.dependencyId(),
                    "native_forwarder_provider_name",pe?export.providerName():null,"native_forwarder_dependency_id",pe?export.dependencyId():null,
                    "actual_binding_proof",export.proof().wire()));
            exportBindings.add(new ExportBinding(nativeModule.key(),export.declaration().id(),input.symbol().id(),export.exportName(),
                    pe?"PE_FORWARDER":"MACHO_REEXPORT",export.providerName(),export.dependencyId(),actual));
        }
    }
    List<ExportBinding> exportBindings(){require(finalSymbols!=null,"Actual native export symbol plans have not been finalized");return List.copyOf(exportBindings);}
    Map<String,ContentRef> globalTemplateSources(){require(produced!=null,"Actual native global templates have not been produced");return Map.copyOf(globalProofs);}
    private void validateRegisteredPointers(Map<String,R8ObjectWriter.SymbolInput> output,R8BranchPlacement.Result placement){
        for(Fixup fix:fixups){
            check.check();Buffer source=sections.get(Json.text(fix.origin().get("section_id")));
            var input=output.get(fix.targetSymbolId());if(input==null&&placement.labelSites().containsKey(fix.targetSymbolId()))continue;
            require(source!=null&&(input!=null||sections.containsKey(fix.targetSymbolId())),"Actual static/native metadata data pointer target is missing");
            if(Set.of("INIT_ARRAY","FINI_ARRAY").contains(source.kind)){
                require(input!=null&&input.symbol().kind().equals("FUNCTION")&&input.signature().present()&&("DP09-ABI-"+target.id).equals(input.abiProfile().get("id")),"Native loader callback contribution lacks actual target native function ABI");
                Map<String,Object> signature=store.readJson(input.signature());require(!Set.of("AIC.PrivateFunctionSignature/1","AIC.NativeHelperSignature/1").contains(String.valueOf(signature.get("schema"))),"Native loader callback cannot invoke an AIC private frame entry");
            }
        }
    }
}
