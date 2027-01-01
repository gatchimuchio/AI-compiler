package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8NativeCompilerPreflight.Context;
import aic.R8NativeCompilerPreflight.Probe;
import aic.R8NativeCompilerPreflight.StackAuthority;
import aic.R8NativeCompilerPreflight.StackInput;
import aic.R8NativeSectionProducer.SymbolSpec;
import aic.R8Product.Target;

import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.Consumer;

/** Publishes compiler stack geometry only from the actual sealed installation evidence admitted by the worker's guard. */
final class R8NativeStackProfilePublisher implements StackAuthority {
    /** The selected installation row and page observation are original, pinned provider sources. They can describe a different target from the host. */
    record Source(ContentRef providerProfile,ContentRef actualControlApproval,ContentRef originalApproval,
                  ContentRef installedTargetRuntime,ContentRef actualTargetPage,SymbolSpec probeSymbol){
        Source{for(ContentRef ref:List.of(providerProfile,actualControlApproval,originalApproval,installedTargetRuntime,actualTargetPage))Objects.requireNonNull(ref);}
    }
    record Published(StackInput input,R8NativeStackProfilePublisher authority){}
    private final Context owner;
    private final Source source;
    private final StackInput input;

    static Published publish(Context context,Source source,String artifactPrefix){
        return new R8NativeStackProfilePublisher(context,source,artifactPrefix).published();
    }
    static Probe consumerProbe(R8EvidenceStore store,R8NativeCompilerMaterial.Installation installation,R8Budget.Profile budget,
                               String artifactPrefix,R8SymbolJson.Checkpoint check){
        Source source=installation.stack();
        for(ContentRef ref:List.of(source.providerProfile(),source.actualControlApproval(),source.originalApproval(),source.installedTargetRuntime(),source.actualTargetPage()))store.verifyPresent(ref);
        Map<String,Object> installed=store.readJson(source.installedTargetRuntime());
        Map<String,Object> selected=Json.object(installed.get("target_profile"));
        require("AIC.NativeTargetStackInstallation/1".equals(installed.get("schema"))&&"APPROVED".equals(installed.get("state"))
                &&installation.grant().target().id.equals(selected.get("id"))&&installation.runtime().sha256().equals(installed.get("runtime_profile_sha256"))
                &&source.actualTargetPage().sha256().equals(installed.get("target_page_evidence_sha256"))
                &&installation.abiProfile().equals(installed.get("abi_profile")),"Actual consumer stack-probe installation differs from the admitted target/ABI");
        Map<String,Object> policy=Json.object(installed.get("stack_probe"));
        if("NONE".equals(policy.get("kind"))){require(source.probeSymbol()==null,"Undeclared actual native consumer stack probe cannot be selected");return null;}
        require("NATIVE_HELPER".equals(policy.get("kind"))&&source.probeSymbol()!=null,"Approved native consumer stack probe requires its exact installed dependency");
        Map<String,Object> document=probeDocument(installation.grant().target(),installation.abiProfile(),source,installed,store::verifyPresent);
        check.check();
        ContentRef contract=store.putBytes(artifactPrefix+"-stack-probe-binding","application/json",
                Json.canonicalBytes(document,budget.cap("per_file_bytes"),Math.toIntExact(budget.cap("parse_depth")),check::check));
        return new Probe(contract,source.probeSymbol());
    }
    private R8NativeStackProfilePublisher(Context owner,Source source,String prefix){
        this.owner=Objects.requireNonNull(owner);this.source=Objects.requireNonNull(source);
        Map<String,Object> installed=verifySources(owner,source);
        Probe selected=probe(owner,source,installed,prefix);
        ContentRef actual=retain(owner,prefix+"-stack-profile",profile(owner,source,installed,selected));
        input=new StackInput(actual,source.actualControlApproval(),source.actualTargetPage(),selected);
    }
    private Published published(){return new Published(input,this);}
    @Override public void verify(Context context,StackInput actual){
        require(context==owner&&actual.equals(input),"Selected stack authority belongs to another concrete guarded compiler prepass");
        Map<String,Object> installed=verifySources(context,source);
        if(actual.probe()!=null){
            present(context,actual.probe().contract());
            require(actual.probe().symbol().equals(source.probeSymbol())&&context.store().readJson(actual.probe().contract()).equals(probeDocument(context,source,installed)),"Actual immutable stack probe binding changed");
        }
        present(context,actual.profile());require(context.store().readJson(actual.profile()).equals(profile(context,source,installed,actual.probe())),"Actual immutable approved stack geometry differs from the admitted installation");
    }

    private static Map<String,Object> verifySources(Context context,Source source){
        context.checkpoint().check();var store=context.store();var grant=context.grant();
        store.requireGuardedAdmission(context.guard(),context.authorization(),context.resourceProfile());
        store.requireGuardProviderProfile(source.providerProfile());
        for(ContentRef ref:List.of(source.actualControlApproval(),source.originalApproval(),source.installedTargetRuntime(),source.actualTargetPage(),context.actualRuntime(),context.actualTarget(),context.actualAbi()))present(context,ref);
        Map<String,Object> provider=store.readJson(source.providerProfile());
        require("AIC.GuardProviderProfile/1".equals(provider.get("schema"))&&grant.host().id.equals(provider.get("host_id")),"Actual native stack installation guard provider differs");
        require(store.guardRef(source.actualControlApproval()).equals(R8GuardChannel.Ref.read(provider.get("approved_control_effect_ref"))),"Actual stack installation does not retain the guarded host approval");
        Map<String,Object> approval=store.readJson(source.actualControlApproval());String providerId=Json.text(provider.get("provider_id")),scope=Json.text(approval.get("scopeRole"));
        require(scope.matches("HOST_GUARD_CONTROL:"+java.util.regex.Pattern.quote(providerId)+":[0-9a-f]{64}")&&"host.guard.control".equals(approval.get("purpose"))&&grant.authorizationDigest().equals(approval.get("authorizationSha256"))
                &&source.originalApproval().sha256().equals(approval.get("approvalSha256"))&&store.guardRef(source.originalApproval()).equals(R8GuardChannel.Ref.read(approval.get("actual_approval_ref"))),"Actual original installation control approval differs");
        List<R8GuardChannel.Ref> pinned=Json.array(provider.get("source_evidence_refs")).stream().map(R8GuardChannel.Ref::read).toList();
        require(pinned.contains(store.guardRef(source.installedTargetRuntime()))&&pinned.contains(store.guardRef(source.actualTargetPage())),"Actual selected target stack and page sources are outside the admitted installation scope");
        Map<String,Object> installed=store.readJson(source.installedTargetRuntime()),page=store.readJson(source.actualTargetPage());
        require("AIC.NativeTargetStackInstallation/1".equals(installed.get("schema"))&&"APPROVED".equals(installed.get("state"))
                &&context.legal().target().equals(installed.get("target_profile"))&&context.abiProfile().equals(installed.get("abi_profile"))
                &&context.actualRuntime().sha256().equals(installed.get("runtime_profile_sha256"))&&source.actualTargetPage().sha256().equals(installed.get("target_page_evidence_sha256")),"Actual approved stack geometry lacks exact selected target runtime/ABI/page identity");
        require("AIC.NativeTargetPageObservation/1".equals(page.get("schema"))&&"OBSERVED".equals(page.get("state"))&&context.legal().target().equals(page.get("target_profile"))
                &&context.actualRuntime().sha256().equals(page.get("runtime_profile_sha256"))&&Objects.equals(page.get("page_size_bytes"),installed.get("page_size_bytes")),"Actual selected target page-size observation absent or mismatched");
        long bound=number(installed,"stack_bound_bytes"),pageSize=number(installed,"page_size_bytes"),modulus=number(installed,"entry_modulus"),residue=number(installed,"entry_residue");
        Target target=grant.target();long minimumResidue=x86(target)?8:0;
        require(bound>0&&bound<=grant.profile().compilationNativeCap("native_memory")&&power(pageSize)&&power(modulus)&&modulus>=16&&residue<modulus&&residue%16==minimumResidue,"Approved stack geometry conflicts with actual native resource/entry ABI constraints");
        require(List.of("REQUIRED","WHEN_NEEDED").contains(installed.get("frame_pointer_policy")),"Actual frame-pointer policy unavailable");
        return installed;
    }
    private static Probe probe(Context c,Source s,Map<String,Object> installed,String prefix){
        Map<String,Object> policy=Json.object(installed.get("stack_probe"));
        if("NONE".equals(policy.get("kind"))){require(s.probeSymbol()==null,"An undeclared actual native stack probe cannot be selected");return null;}
        require("NATIVE_HELPER".equals(policy.get("kind"))&&s.probeSymbol()!=null,"Approved native stack probe requires its actual linked dependency");
        return new Probe(retain(c,prefix+"-stack-probe",probeDocument(c,s,installed)),s.probeSymbol());
    }
    private static Map<String,Object> probeDocument(Context c,Source s,Map<String,Object> installed){
        return probeDocument(c.grant().target(),c.abiProfile(),s,installed,ref->present(c,ref));
    }
    private static Map<String,Object> probeDocument(Target target,Map<String,Object> abiProfile,Source s,Map<String,Object> installed,Consumer<ContentRef> present){
        SymbolSpec symbol=s.probeSymbol();Map<String,Object> policy=Json.object(installed.get("stack_probe"));
        require(target==Target.T_WX||target==Target.T_WA,"Windows native stack helper supplied for another target");
        for(ContentRef ref:List.of(symbol.source(),symbol.signature(),symbol.dependency()))present.accept(ref);
        String relocation=target==Target.T_WX?"IMAGE_REL_AMD64_REL32":"IMAGE_REL_ARM64_BRANCH26";
        require("NATIVE_HELPER".equals(policy.get("kind"))&&"__chkstk".equals(symbol.name())&&"FUNCTION".equals(symbol.kind())&&symbol.required()
                &&"__chkstk".equals(policy.get("native_symbol"))&&relocation.equals(policy.get("relocation_kind"))&&symbol.dependency().sha256().equals(policy.get("dependency_sha256"))
                &&symbol.signature().sha256().equals(policy.get("signature_sha256")),"Actual stack probe import identity differs from the admitted target SDK/runtime");
        return Json.obj("schema","AIC.NativeStackProbeBinding/1","target_id",target.id,"abi_profile",abiProfile,"symbol_id",symbol.id(),"signature_ref",symbol.signature().wire(),"dependency_ref",symbol.dependency().wire(),"relocation_kind",relocation,"approved_installation_ref",s.installedTargetRuntime().wire(),"original_host_approval_ref",s.originalApproval().wire(),"runtime_invocation","NOT_RUN");
    }
    private static Map<String,Object> profile(Context c,Source s,Map<String,Object> installed,Probe selected){
        return Json.obj("schema","AIC.NativeCompilerStackProfile/1","state","ADMITTED","target_profile",c.legal().target(),"abi_profile",c.abiProfile(),"resource_profile_ref",c.resourceProfile().wire(),"guard_binding_ref",c.guard().wire(),"runtime_profile_ref",c.actualRuntime().wire(),
                "actual_approval_ref",s.actualControlApproval().wire(),"actual_page_evidence_ref",s.actualTargetPage().wire(),"approved_installation_ref",s.installedTargetRuntime().wire(),"actual_guard_provider_profile_ref",s.providerProfile().wire(),
                "stack_bound_bytes",installed.get("stack_bound_bytes"),"page_size_bytes",installed.get("page_size_bytes"),"entry_modulus",installed.get("entry_modulus"),"entry_residue",installed.get("entry_residue"),"native_stack_depth",Long.toString(c.grant().profile().compilationNativeCap("native_stack_depth")),
                "frame_pointer_policy",installed.get("frame_pointer_policy"),"probe_contract_ref",selected==null?ContentRef.notCreated("No selected SDK stack probe dependency").wire():selected.contract().wire(),"actual_native_frame_reservation","NOT_RUN");
    }
    private static ContentRef retain(Context c,String id,Map<String,Object> doc){
        c.checkpoint().check();return c.store().putBytes(id,"application/json",Json.canonicalBytes(doc,c.grant().profile().cap("per_file_bytes"),Math.toIntExact(c.grant().profile().cap("parse_depth")),c.checkpoint()::check));
    }
    private static boolean x86(Target t){return t==Target.T_LX||t==Target.T_WX||t==Target.T_MX;}
    private static boolean power(long n){return n>0&&(n&(n-1))==0;}
    private static long number(Map<String,Object> row,String key){return R8Budget.unsigned(row.get(key));}
    private static void present(Context c,ContentRef ref){require(ref!=null&&ref.present(),"Actual native target stack evidence unavailable");c.store().verifyPresent(ref);}
    private static void require(boolean condition,String detail){if(!condition)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",detail);}
}
