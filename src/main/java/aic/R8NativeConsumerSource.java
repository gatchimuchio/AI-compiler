package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8GuardChannel.Ref;
import aic.R8Product.ArtifactKind;
import java.util.*;

/** Actual permission-scoped same-run original artifact acquisition for an independent native caller. */
final class R8NativeConsumerSource {
    record Admitted(ArtifactKind kind,ContentRef original,R8StageJournal.Operation operation,ContentRef record,
                    ContentRef lock,ContentRef resolution,R8NativeLinkBindings.LockedArtifact artifact,
                    R8StaticLinker.DependencyLock dependency,R8NativeDependencyClosure.LockedImage image,
                    R8NativeLinkBindings.LockedArtifact importLibrary,R8StaticLinker.DependencyLock importDependency){ }
    private R8NativeConsumerSource(){ }
    private static void require(boolean condition,String detail){if(!condition)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",detail);}
    private static ContentRef retain(R8EvidenceStore store,R8Budget.Profile budget,String id,Object row,R8SymbolJson.Checkpoint check){return store.putBytes(id,"application/json",Json.canonicalBytes(row,budget.cap("per_file_bytes"),Math.toIntExact(budget.cap("parse_depth")),check::check));}
    static Admitted acquire(R8EvidenceStore store,R8GuardWorker.Session worker,R8Policy.Grant grant,R8StageJournal journal,
            ArtifactKind kind,R8StageJournal.Operation operation,ContentRef original,ContentRef record,Map<String,Object> abi,
            String prefix,R8SymbolJson.Checkpoint check){
        check.check();store.checkpointGuarded();grant.require(R8Policy.Action.EXECUTE);grant.require(R8Policy.Action.LINK);
        require(grant.operation()==R8Product.Operation.RUN&&kind!=ArtifactKind.EXE&&journal.view(operation).status()==R8StageJournal.Status.PASS,"Actual same-run consumer source lacks completed native writer");
        ContentRef stage=journal.view(operation).latestStageRef();String workerOperation=Json.text(worker.launchPlan().get("operation_id"));
        ContentRef scope=store.putNativeConsumerSourceScope(prefix+"-scope",workerOperation,kind,original,stage,record);
        var response=worker.request(R8GuardChannel.Command.OBSERVE,Json.obj("binding_ref",worker.scope().workerBinding().wire(),"operation_id",workerOperation,"observation_scope_ref",store.guardRef(scope).wire()),worker.deadline());
        ContentRef proof=store.registerGuarded(Ref.read(response.body().get("observation_ref")),true,null);Map<String,Object> measured=store.readJson(proof);
        require("ACTUAL_GUARDED_CONSUMER_SOURCE_ACQUISITION".equals(measured.get("kind"))&&"OBSERVED".equals(measured.get("state"))&&store.identity().wire().equals(measured.get("identity"))&&worker.scope().authorization().wire().equals(measured.get("authorization_ref"))&&worker.scope().workerBinding().wire().equals(measured.get("binding_ref"))
                &&store.guardRef(original).wire().equals(measured.get("source_ref"))&&store.guardRef(stage).wire().equals(measured.get("source_stage_ref"))&&store.guardRef(record).wire().equals(measured.get("source_record_ref"))&&kind.name().equals(measured.get("artifact_kind"))&&original.sha256().equals(measured.get("sha256"))&&original.sizeBytes()==R8Budget.unsigned(measured.get("size_bytes")),"Actual supervisor consumer source acquisition differs");
        var budget=grant.profile();byte[] raw=store.readVerified(original);String nativeKind=switch(kind){case OBJECT->"OBJECT";case STATIC_LIBRARY->"STATIC";case SHARED_LIBRARY->"SHARED";default->throw new AicException("E_LINK","Invalid independent consumer artifact kind");};
        boolean peShared=kind==ArtifactKind.SHARED_LIBRARY&&(grant.target()==R8Product.Target.T_WX||grant.target()==R8Product.Target.T_WA);
        String role=switch(kind){case OBJECT->"OBJECT";case STATIC_LIBRARY->"ARCHIVE";case SHARED_LIBRARY->peShared?"LOADER_IMAGE":"LOCKED_LIBRARY";default->throw new IllegalStateException();};
        Map<String,Object> observed=switch(kind){case OBJECT->Json.obj("format","NATIVE_RELOCATABLE_INPUT","eligible_symbols",R8NativeArchive.eligibleSymbols(grant.target(),raw,check),"actual_sha256",original.sha256());case STATIC_LIBRARY->R8NativeArchive.read(grant.target(),raw,budget.cap("artifact_bytes"),check);case SHARED_LIBRARY->R8NativeImageReader.readDependency(grant.target(),raw,budget.cap("artifact_bytes"),check);default->throw new IllegalStateException();};
        String dependencyId=prefix+"-dependency-resolution";ContentRef authorization=R8EvidenceManifest.guardRef(worker.scope().authorization().wire());
        Map<String,Object> acquisition=Json.obj("kind","FILE","content_ref",original.wire(),"absolute_path",measured.get("absolute_path"),"root_identity",measured.get("root_identity"),"file_identity",measured.get("file_identity"),"provider_identity",null,"proof_ref",proof.wire());
        ContentRef lock=retain(store,budget,prefix+"-dependency-lock",Json.obj("kind","DependencyLock","owner_module_id","native-consumer","owner_module_version","1","dependency_id",dependencyId,"dependency_kind",nativeKind,"identity",Json.obj("kind","NATIVE_ARTIFACT","release_version","1"),"content_ref",original.wire(),"abi_profile",abi,"acquisition",acquisition,"native_consumer_source",true,"actual_original_stage_ref",stage.wire(),"actual_original_record_ref",record.wire()),check);
        ContentRef resolution=retain(store,budget,dependencyId,Json.obj("kind","DependencyResolution","owner_module_id","native-consumer","owner_module_version","1","dependency_id",dependencyId,"lock_ref",lock.wire(),"authorization_ref",authorization.wire(),"approval_source_identity",proof.sha256(),"actual_acquisition",acquisition,"target_profile",Json.obj("id",grant.target().id),"abi_profile",abi,"native_consumer_source",true),check);
        R8NativeLinkBindings.LockedArtifact locked=new R8NativeLinkBindings.LockedArtifact(dependencyId,role,original,lock,resolution,observed,List.of());
        R8StaticLinker.DependencyLock dependency=new R8StaticLinker.DependencyLock(dependencyId,"1",original.sha256(),Json.text(abi.get("sha256")),nativeKind);
        R8NativeDependencyClosure.LockedImage image=null;R8NativeLinkBindings.LockedArtifact importLibrary=null;R8StaticLinker.DependencyLock importDependency=null;
        if(kind==ArtifactKind.SHARED_LIBRARY){
            Map<String,Object> loader=Json.object(observed.get("loader"));Object name=peShared
                    ?java.nio.file.Path.of(Json.text(measured.get("absolute_path"))).getFileName().toString()
                    :grant.target()==R8Product.Target.T_MA||grant.target()==R8Product.Target.T_MX?loader.get("install_name"):loader.get("soname");
            require(name instanceof String s&&!s.isBlank(),"Actual shared consumer original requires an explicit loader identity");
            image=new R8NativeDependencyClosure.LockedImage(Json.text(name),original,lock,resolution);
            if(peShared){var generated=R8NativeConsumerPeImportLibrary.create(store,grant,locked,dependency,abi,
                    Json.text(measured.get("absolute_path")),budget.cap("artifact_bytes"),prefix,check);
                importLibrary=generated.artifact();importDependency=generated.dependency();}
        }
        return new Admitted(kind,original,operation,record,lock,resolution,locked,dependency,image,importLibrary,importDependency);
    }
}
