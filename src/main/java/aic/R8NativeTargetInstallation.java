package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8GuardChannel.Ref;
import aic.R8NativeSectionProducer.SymbolSpec;
import aic.R8Product.Target;
import java.math.BigInteger;
import java.nio.file.Path;
import java.util.*;

/** Supervisor-pinned compiler target profiles and independently approved target SDK installation.
 * Registration is compile-time only. The guarded native process must establish actual loader,
 * page, root, worker and resource control before execution. */
final class R8NativeTargetInstallation {
    private static final String ABI="native-target-abi",RUNTIME="native-target-runtime",FORMAT="native-target-object-format",
            PAGE="native-target-page-observation",STACK="native-target-stack-installation",LOADER="native-target-loader-contract",
            ROOT="native-target-root-provider",RECEIPT="native-target-receipt-provider",SDK_PROOF="native-target-sdk-proof";
    private static final String ABI_ROWS="DP09_FinalWireABIBindings.jsonl",RUNTIME_INTERFACE="DP15_RuntimeInterface.jsonl",
            PRIVATE_RECEIPTS="DP15_PrivateCallReceiptSupplement.json",TLS_RECIPES="DP15_NativeTLSAccessRecipes.jsonl";
    private static final long LIVE_CONTEXT_MASK=1L;
    private R8NativeTargetInstallation(){}
    record Selected(R8NativeCompilerMaterial.Installation installation,Map<String,Object> abiProfile,ContentRef abi,
                    ContentRef runtime,Map<String,Object> objectFormatProfile,ContentRef objectFormat,ContentRef sdk){
        Selected{abiProfile=Map.copyOf(abiProfile);objectFormatProfile=Map.copyOf(objectFormatProfile);}
    }
    /** Exact selected compile-time material remains inspectable before a physical runtime authority exists. */
    record Material(R8Policy.Grant grant,R8NativeCompilation.Intent intent,R8ModuleResolver.ResolvedGraph resolved,
                    ContentRef authorization,ContentRef guard,ContentRef target,Map<String,Object> abiProfile,ContentRef abi,
                    ContentRef runtime,Map<String,Object> objectFormatProfile,ContentRef objectFormat,ContentRef sdk,
                    R8NativeStackProfilePublisher.Source stack,ContentRef root,ContentRef loader,ContentRef receipt,
                    SymbolSpec resolver,R8NativeSymbolAddress.Binding tlsIndex){
        Material{abiProfile=Map.copyOf(abiProfile);objectFormatProfile=Map.copyOf(objectFormatProfile);}
        Selected bind(R8NativeRuntimeRoot.Authority actual){
            require(actual!=null,"Actual product-owned native runtime root admission emitter unavailable");
            var rootSource=new R8NativeCompilerMaterial.RootSource(root,loader,resolver,tlsIndex,LIVE_CONTEXT_MASK,actual);
            var installation=new R8NativeCompilerMaterial.Installation(grant,authorization,guard,target,abi,abiProfile,runtime,stack,rootSource,receipt,intent,resolved,null);
            return new Selected(installation,abiProfile,abi,runtime,objectFormatProfile,objectFormat,sdk);
        }
    }
    private record NativeSymbol(String nativeName,String kind,Ref declaration,Ref signature,Ref dependency,boolean staticDefinition){ }
    private static AicException unavailable(String reason){return new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
    private static void require(boolean actual,String reason){if(!actual)throw unavailable(reason);}
    private static void same(Object a,Object b,String why){require(Objects.equals(a,b),why);}
    private static String digest(String asset){return Archive.sha256(R8Product.current().asset(asset));}
    private static String text(Map<String,Object> m,String k){return Json.text(m.get(k));}
    private static String dec(long n){return Long.toString(n);}
    private static boolean windows(Target t){return t==Target.T_WX||t==Target.T_WA;}
    private static boolean darwin(Target t){return t==Target.T_MX||t==Target.T_MA;}
    private static boolean x64(Target t){return t==Target.T_LX||t==Target.T_WX||t==Target.T_MX;}
    private static String resolver(Target t){return switch(t){case T_LX->null;case T_LA,T_LR->"__tls_get_addr";case T_MX,T_MA->"__tlv_bootstrap";case T_WX,T_WA->"_tls_index";};}
    private static String formatContract(Target t){return darwin(t)?"DP14_FinalMachO64Writer.jsonl":windows(t)?"DP14_FinalCOFFWriter.jsonl":"DP14_FinalELF64Writer.jsonl";}
    private static Map<String,Object> profile(String id,String version,Ref ref){return Json.obj("id",id,"version",version,"sha256",ref.sha256());}
    private static Map<String,Object> runtimeDocument(Target t,Map<String,Object> target,Map<String,Object> abi){
        return Json.obj("schema","AIC.NativeCompilerRuntimeProfile/1","target_id",t.id,"target_profile",target,"abi_profile",abi,
                "runtime_context_bytes","112","live_context_mask",dec(LIVE_CONTEXT_MASK),"runtime_interface_sha256",digest(RUNTIME_INTERFACE),
                "native_sidecar_layout_sha256",digest("DP08_FinalNativeSidecarLayout.jsonl"),"native_sidecar_encodings_sha256",digest("DP08_FinalNativeSidecarEncodings.jsonl"),
                "private_receipt_contract_sha256",digest(PRIVATE_RECEIPTS),"state","COMPILE_PLAN","runtime_admission","NOT_RUN");
    }
    private static Map<String,Object> formatDocument(Target t){
        return Json.obj("id","DP14-OBJECT-"+t.id,"version","1","family",R8Product.current().target(t).objectFormat(),
                "target_id",t.id,"writer_contract_sha256",digest(formatContract(t)),"common_writer_contract_sha256",digest("DP14_FinalObjectWriterCommon.jsonl"));
    }
    private static R8HostProviders.PinnedFile pin(Object m){Map<String,Object> row=Json.object(m);
        require(row.keySet().equals(Set.of("path","sha256","size_bytes")),"Exact independently approved SDK file pin required");
        return new R8HostProviders.PinnedFile(Path.of(text(row,"path")),text(row,"sha256"),R8Budget.unsigned(row.get("size_bytes")));
    }
    private static Ref metadata(R8HostProviders.ProviderEvidence out,List<Map<String,Object>> refs,String id,Object value){return keep(refs,out.metadata(id,value));}
    private static Ref exact(R8HostProviders.ProviderEvidence out,List<Map<String,Object>> refs,String id,byte[] bytes){return keep(refs,out.exactJson(id,bytes));}
    private static Ref keep(List<Map<String,Object>> refs,Map<String,Object> raw){Ref r=Ref.read(raw);require(refs.stream().noneMatch(x->r.artifactId().equals(x.get("artifact_id"))),"Duplicate native target source identity");refs.add(r.wire());return r;}
    private static NativeSymbol symbol(R8HostProviders.ProviderEvidence out,List<Map<String,Object>> refs,String label,Object value,String expected,String kind,Target t){
        if(expected==null){require(value==null,"Unexpected native SDK symbol registration");return null;}
        Map<String,Object> spec=Json.object(value);require(spec.keySet().equals(Set.of("declaration","signature","dependency")),"Exact native SDK symbol registration required: "+expected);
        var decl=pin(spec.get("declaration"));var sig=pin(spec.get("signature"));var dep=pin(spec.get("dependency"));
        byte[] declBytes=R8GuardLauncher.readPinnedMetadata(decl),sigBytes=R8GuardLauncher.readPinnedMetadata(sig);
        Map<String,Object> declaration=Json.object(Json.parse(declBytes));same(t.id,declaration.get("target_id"),"Native SDK declaration target differs");
        same(expected,declaration.get("native_name"),"Native SDK symbol name differs");same(kind,declaration.get("kind"),"Native SDK symbol kind differs");
        same(sig.sha256(),declaration.get("signature_sha256"),"Native SDK signature selection differs");same(dep.sha256(),declaration.get("dependency_sha256"),"Native SDK binary selection differs");
        boolean staticDefinition="STATIC_NONPREEMPTIBLE_DEFINITION".equals(declaration.get("linkage"));
        if("_tls_index".equals(expected))require(staticDefinition,"Actual Windows loader-owned TLS index must be a pinned static CRT definition");
        Ref d=exact(out,refs,label+"-declaration",declBytes),s=exact(out,refs,label+"-signature",sigBytes),b=keep(refs,out.pin(dep,label+"-dependency"));
        return new NativeSymbol(expected,kind,d,s,b,staticDefinition);
    }
    private static Map<String,Object> symbolDocument(NativeSymbol actual){return actual==null?null:Json.obj("native_name",actual.nativeName(),"kind",actual.kind(),"declaration_ref",actual.declaration().wire(),"signature_ref",actual.signature().wire(),"dependency_ref",actual.dependency().wire(),"static_nonpreemptible_definition",actual.staticDefinition());}
    /** Exact target-independent product asset publication, then actual selected target installation if present.
     * The independently approved SDK identity file may contain `native_target_installation` with pinned
     * external page/source and binary selections. No target observation is produced from that host's geometry. */
    static List<Map<String,Object>> publish(R8HostProviders.Bound host,Ref actualTarget,R8HostProviders.ProviderEvidence retain){
        Target t=Objects.requireNonNull(host.grant.target());List<Map<String,Object>> refs=new ArrayList<>();
        var target=profile(t.id,R8Product.current().target(t).version(),actualTarget);
        Ref abi=exact(retain,refs,ABI,R8Product.current().exactRowAsset(ABI_ROWS,"id","DP09-ABI-"+t.id));
        var abiProfile=profile("DP09-ABI-"+t.id,"1",abi);
        Ref runtime=metadata(retain,refs,RUNTIME,runtimeDocument(t,target,abiProfile));
        metadata(retain,refs,FORMAT,formatDocument(t));
        var sdkPin=host.prepared.install.proofFiles().get(R8HostProviders.ProofRole.SDK_IDENTITY);
        if(sdkPin==null||sdkPin.sizeBytes()>16_777_216)return List.copyOf(refs);
        byte[] sdkBytes=R8GuardLauncher.readPinnedMetadata(sdkPin);Object parsed;
        try{parsed=Json.parse(sdkBytes);}catch(RuntimeException nonJson){return List.copyOf(refs);}
        if(!(parsed instanceof Map<?,?>))return List.copyOf(refs);
        Object selection=Json.object(parsed).get("native_target_installation");if(selection==null)return List.copyOf(refs);
        Map<String,Object> selected=Json.object(selection);
        Set<String> required=Set.of("target_id","page_observation","stack_bound_bytes","frame_pointer_policy","resolver","stack_probe");
        Set<String> allowed=new LinkedHashSet<>(required);allowed.add("export_conversion_sources");allowed.add("native_link_inputs");
        require(selected.keySet().containsAll(required)&&allowed.containsAll(selected.keySet()),"Malformed actual selected target SDK installation");
        same(t.id,selected.get("target_id"),"Selected SDK installation target differs");
        if(selected.containsKey("export_conversion_sources"))publishExportSources(host,retain,refs,Json.array(selected.get("export_conversion_sources")),target);
        if(host.grant.permittedActions().contains(R8Policy.Action.LINK)&&selected.containsKey("native_link_inputs")){
            refs.addAll(R8InstalledNativeLinkInputs.publish(host,retain,sdkPin,selected.get("native_link_inputs")));
        }
        long bound=R8Budget.unsigned(selected.get("stack_bound_bytes"));require(bound>0&&bound<=host.grant.profile().compilationNativeCap("native_memory"),"Target SDK compile-time stack bound exceeds adopted geometry");
        String frame=text(selected,"frame_pointer_policy");require(Set.of("REQUIRED","WHEN_NEEDED").contains(frame),"Exact target frame-pointer policy unavailable");
        byte[] pageBytes=R8GuardLauncher.readPinnedMetadata(pin(selected.get("page_observation")));
        Map<String,Object> page=Json.object(Json.parse(pageBytes));same("AIC.NativeTargetPageObservation/1",page.get("schema"),"Actual target page observation schema differs");same("OBSERVED",page.get("state"),"Actual target page observation not established");same(target,page.get("target_profile"),"Actual page target profile differs");same(runtime.sha256(),page.get("runtime_profile_sha256"),"Actual page runtime profile differs");
        long pageSize=R8Budget.unsigned(page.get("page_size_bytes"));require(pageSize>0&&(pageSize&(pageSize-1))==0,"Actual page size unavailable");
        Ref pageRef=exact(retain,refs,PAGE,pageBytes);
        NativeSymbol resolver=symbol(retain,refs,"native-target-resolver",selected.get("resolver"),resolver(t),windows(t)?"OBJECT":"FUNCTION",t);
        NativeSymbol probe=symbol(retain,refs,"native-target-stack-probe",selected.get("stack_probe"),windows(t)?"__chkstk":null,"FUNCTION",t);
        Map<String,Object> probePolicy=probe==null?Json.obj("kind","NONE"):Json.obj("kind","NATIVE_HELPER","native_symbol",probe.nativeName(),"dependency_sha256",probe.dependency().sha256(),"signature_sha256",probe.signature().sha256(),"relocation_kind",t==Target.T_WX?"IMAGE_REL_AMD64_REL32":"IMAGE_REL_ARM64_BRANCH26");
        Ref stack=metadata(retain,refs,STACK,Json.obj("schema","AIC.NativeTargetStackInstallation/1","state","APPROVED","target_profile",target,"abi_profile",abiProfile,
                "runtime_profile_sha256",runtime.sha256(),"target_page_evidence_sha256",pageRef.sha256(),"stack_bound_bytes",dec(bound),"page_size_bytes",dec(pageSize),
                "entry_modulus","16","entry_residue",x64(t)?"8":"0","frame_pointer_policy",frame,"stack_probe",probePolicy,"stack_probe_symbol",symbolDocument(probe),"approved_sdk_source_sha256",sdkPin.sha256(),"actual_runtime_reservation","NOT_RUN"));
        Ref loader=metadata(retain,refs,LOADER,Json.obj("kind","NATIVE_TARGET_LOADER_COMPILE_CONTRACT","state","COMPILE_PLAN","target_profile",target,"abi_profile",abiProfile,
                "runtime_profile_ref",runtime.wire(),"target_page_observation_ref",pageRef.wire(),"stack_installation_ref",stack.wire(),"tls_recipes_sha256",digest(TLS_RECIPES),"resolver",symbolDocument(resolver),"approved_sdk_source_sha256",sdkPin.sha256(),"actual_loader_admission","NOT_RUN"));
        Ref root=metadata(retain,refs,ROOT,Json.obj("kind","NATIVE_RUNTIME_ROOT_COMPILER_REGISTRATION","state","COMPILE_PLAN","target_id",t.id,"abi_profile_sha256",abi.sha256(),"runtime_profile_sha256",runtime.sha256(),"loader_contract_sha256",loader.sha256(),"runtime_context_bytes","112","live_mask",dec(LIVE_CONTEXT_MASK),"resolver_native_name",resolver==null?null:resolver.nativeName(),"resolver_signature_sha256",resolver==null?null:resolver.signature().sha256(),"resolver_dependency_sha256",resolver==null?null:resolver.dependency().sha256(),"actual_runtime_root_admission","NOT_RUN"));
        metadata(retain,refs,RECEIPT,Json.obj("kind","NATIVE_PRIVATE_RECEIPT_COMPILER_REGISTRATION","state","COMPILE_PLAN","target_id",t.id,"runtime_profile_sha256",runtime.sha256(),"installed_root_provider_sha256",root.sha256(),"adopted_private_receipt_sha256",digest(PRIVATE_RECEIPTS),"actual_receipt_admission","NOT_RUN"));
        if(darwin(t)&&"15.5".equals(Json.object(parsed).get("sdk_version"))&&"16.4".equals(Json.object(parsed).get("xcode_version"))){
            Ref original=Ref.read(retain.pin(sdkPin,"host-proof-SDK_IDENTITY"));
            Ref observation=metadata(retain,refs,"native-target-sdk-observation",Json.obj("target_profile",target,"sdk_version","15.5","xcode_version","16.4","sdk_identity_ref",original.wire()));
            metadata(retain,refs,SDK_PROOF,Json.obj("kind","SDK_IDENTITY","status","ADMITTED","target_profile",target,"actual_observation_ref",observation.wire()));
        }
        return List.copyOf(refs);
    }
    /** Import only exact conversion/declaration/related evidence pins selected by the independently
     * approved installed target SDK identity. An IR reference never authorizes reading a path. */
    private static void publishExportSources(R8HostProviders.Bound host,R8HostProviders.ProviderEvidence retain,
                                             List<Map<String,Object>> refs,List<Object> selected,Map<String,Object> target){
        var budget=host.grant.profile();
        require(selected.size()<=budget.cap("record_count")&&selected.size()<=budget.cap("total_file_count"),"Actual selected native export source population exceeds the admitted limits");
        Set<String> digests=new HashSet<>();long total=0;
        for(Object value:selected){
            var pinned=pin(value);
            require(digests.add(pinned.sha256()),"Repeated independently selected native export source digest");
            require(pinned.sizeBytes()<=budget.cap("per_file_bytes"),"Actual selected native export source exceeds admitted file limit");
            total=Math.addExact(total,pinned.sizeBytes());
            require(total<=budget.cap("aggregate_input_bytes"),"Actual selected native export sources exceed admitted input bound");
            byte[] exactBytes=R8GuardLauncher.readPinnedMetadata(pinned);Map<String,Object> document=Json.object(Json.parse(exactBytes));
            if("NativeAbiLayoutDeclaration".equals(document.get("kind")))
                same(target,document.get("target_profile"),"Actual approved native export layout target differs");
            Ref actual=exact(retain,refs,"native-target-export-"+pinned.sha256(),exactBytes);
            same(pinned.sha256(),actual.sha256(),"Actual guarded native export evidence digest differs");
            require(pinned.sizeBytes()==actual.sizeBytes(),"Actual guarded native export evidence extent differs");
        }
    }
    private static ContentRef source(R8EvidenceStore store,Map<String,Object> provider,String id,String mediaType,boolean optional){
        List<Ref> selected=Json.array(provider.get("source_evidence_refs")).stream().map(Ref::read).filter(x->id.equals(x.artifactId())).toList();
        if(optional&&selected.isEmpty())return ContentRef.notCreated("Actual selected optional target SDK source unavailable");
        require(selected.size()==1&&selected.get(0).mediaType().equals(mediaType),"Actual guarded target source missing or ambiguous: "+id);
        Ref actual=selected.get(0);
        for(ContentRef prior:store.references())if(prior.artifactId().equals(actual.artifactId())){
            same(actual,store.guardRef(prior),"Actual native target source re-registration differs");
            store.verifyPresent(prior);return prior;
        }
        return store.registerGuarded(actual,mediaType.equals("application/json"),null);
    }
    private static ContentRef selectedRef(R8EvidenceStore store,Map<String,Object> provider,Object actual,String media){
        Ref ref=Ref.read(actual);ContentRef selected=source(store,provider,ref.artifactId(),media,false);same(ref,store.guardRef(selected),"Actual pinned SDK source mismatch");return selected;
    }
    private static SymbolSpec symbol(R8EvidenceStore store,Map<String,Object> provider,Object raw,Target t,Map<String,Object> abi,String id){
        if(raw==null)return null;Map<String,Object> m=Json.object(raw);
        ContentRef declaration=selectedRef(store,provider,m.get("declaration_ref"),"application/json"),signature=selectedRef(store,provider,m.get("signature_ref"),"application/json"),dependency=selectedRef(store,provider,m.get("dependency_ref"),"application/octet-stream");
        Map<String,Object> selected=store.readJson(declaration);same(t.id,selected.get("target_id"),"Worker native SDK target differs");same(m.get("native_name"),selected.get("native_name"),"Worker native SDK symbol differs");same(m.get("kind"),selected.get("kind"),"Worker native SDK symbol kind differs");same(signature.sha256(),selected.get("signature_sha256"),"Worker native SDK signature differs");same(dependency.sha256(),selected.get("dependency_sha256"),"Worker native SDK dependency differs");
        return new SymbolSpec(id,text(m,"native_name"),"GLOBAL","DEFAULT",text(m,"kind"),declaration,dependency,signature,true,Json.obj("runtime_target_loader_symbol",true),abi);
    }
    static Material material(R8EvidenceStore store,R8StageJournal journal,R8SemanticDomains.Validation validation,R8NativeCompilation.Intent intent,
                             ContentRef guard,ContentRef authorization,ContentRef resources,ContentRef providerProfile,ContentRef target,String prefix){
        store.checkpointGuarded();R8Policy.Grant grant=validation.grant();Target t=grant.target();
        require(intent.readyForAuthorization()&&target.equals(validation.target())&&validation.result().accepted().graph().target()==t,"Actual native target selection differs from accepted compile request");
        store.requireGuardedAdmission(guard,authorization,resources);store.requireGuardProviderProfile(providerProfile);
        Map<String,Object> provider=store.readJson(providerProfile);same(grant.host().id,provider.get("host_id"),"Actual guarded host profile differs");
        ContentRef abi=source(store,provider,ABI,"application/json",false),runtime=source(store,provider,RUNTIME,"application/json",false),format=source(store,provider,FORMAT,"application/json",false);
        require(Arrays.equals(store.readVerified(abi),R8Product.current().exactRowAsset(ABI_ROWS,"id","DP09-ABI-"+t.id)),"Actual retained native ABI differs from adopted exact row");
        var abiProfile=R8ModuleResolver.profileRef("DP09-ABI-"+t.id,"1",abi);
        var targetProfile=R8ModuleResolver.profileRef(t.id,R8Product.current().target(t).version(),target);
        same(runtimeDocument(t,targetProfile,abiProfile),store.readJson(runtime),"Actual retained compiler runtime profile differs");same(formatDocument(t),store.readJson(format),"Actual retained object format profile differs");
        ContentRef page=source(store,provider,PAGE,"application/json",false),stack=source(store,provider,STACK,"application/json",false),loader=source(store,provider,LOADER,"application/json",false),root=source(store,provider,ROOT,"application/json",false),receipt=source(store,provider,RECEIPT,"application/json",false);
        Map<String,Object> loaderDocument=store.readJson(loader),stackDocument=store.readJson(stack),rootDocument=store.readJson(root),receiptDocument=store.readJson(receipt);
        same(targetProfile,loaderDocument.get("target_profile"),"Actual loader target profile differs");same(runtime.wire(),loaderDocument.get("runtime_profile_ref"),"Actual loader runtime profile differs");same(stack.wire(),loaderDocument.get("stack_installation_ref"),"Actual loader stack profile differs");same(page.wire(),loaderDocument.get("target_page_observation_ref"),"Actual loader page observation differs");
        same("COMPILE_PLAN",rootDocument.get("state"),"Actual runtime compiler registration state differs");same(loader.sha256(),rootDocument.get("loader_contract_sha256"),"Actual runtime root loader contract differs");same("COMPILE_PLAN",receiptDocument.get("state"),"Actual private receipt compiler registration state differs");same(root.sha256(),receiptDocument.get("installed_root_provider_sha256"),"Actual private receipt root registration differs");
        ContentRef actualApproval=selectedRef(store,provider,provider.get("approved_control_effect_ref"),"application/json");
        Map<String,Object> approved=store.readJson(actualApproval);ContentRef original=selectedRef(store,provider,approved.get("actual_approval_ref"),"application/octet-stream");
        SymbolSpec resolver=symbol(store,provider,loaderDocument.get("resolver"),t,abiProfile,"aic-target-runtime-resolver-"+t.id),probe=symbol(store,provider,stackDocument.get("stack_probe_symbol"),t,abiProfile,"aic-target-stack-probe-"+t.id);
        same(resolver(t),resolver==null?null:resolver.name(),"Actual target runtime resolver differs");
        R8NativeSymbolAddress.Binding tlsIndex=null;
        if(windows(t)){
            require(Boolean.TRUE.equals(Json.object(loaderDocument.get("resolver")).get("static_nonpreemptible_definition")),"Actual loader-owned TLS index definition unavailable");
            var request=new R8NativeSymbolAddress.Request(t,validation.result().accepted().graph().moduleId(),"runtime-tls-index",resolver.id(),R8NativeSymbolAddress.Route.DIRECT_LOCAL,"STATIC",BigInteger.ZERO);
            ContentRef proof=store.putBytes(prefix+"-tls-index-binding","application/json",Json.canonicalBytes(Json.obj("kind","NativeSymbolAddressBinding","request",request.wire(),"declaration_ref",resolver.source().wire(),"symbol_plan_ref",resolver.source().wire(),"linkage_authority_ref",loader.wire(),"resolution","NONPREEMPTIBLE_DEFINITION"),grant.profile().cap("per_file_bytes")));
            tlsIndex=R8NativeSymbolAddress.bind(store,request,ignored->proof);
        }
        var stackSource=new R8NativeStackProfilePublisher.Source(providerProfile,actualApproval,original,stack,page,probe);
        ContentRef sdk=source(store,provider,SDK_PROOF,"application/json",true);
        return new Material(grant,intent,validation.admitted(journal).resolved(),authorization,guard,target,abiProfile,abi,runtime,
                R8ModuleResolver.profileRef("DP14-OBJECT-"+t.id,"1",format),format,sdk,stackSource,root,loader,receipt,resolver,tlsIndex);
    }
}
