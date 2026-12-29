package aic;

import aic.R8EvidenceStore.ContentRef;
import java.util.*;

/** Connect the actual D12, D13 and D14 producers for one resolved native source module. */
final class R8NativeObjectPipeline {
    private R8NativeObjectPipeline(){}
    record Context(R8SemanticValidation.Accepted accepted,R8ModuleResolver.ModuleKey module,
                   R8AggregateDomain aggregate,R8AtomicDomain atomic,R8ServiceDomain services,R8AbiDomain abi,
                   R8ForeignAuthority foreign,R8NativeSectionProducer sections,R8NativeCompilation.Platform actualPlatform,
                   R8Budget budget,ContentRef resourceProfile,Map<String,Object> targetProfile,Map<String,Object> optimization,
                   ContentRef staticLifecycle,List<ContentRef> profiles,ContentRef buildBasis){
        Context{
            for(Object value:List.of(accepted,module,aggregate,atomic,services,abi,foreign,sections,actualPlatform,budget,resourceProfile,targetProfile,optimization,staticLifecycle,buildBasis))Objects.requireNonNull(value);
            profiles=List.copyOf(profiles);targetProfile=Map.copyOf(targetProfile);optimization=Map.copyOf(optimization);
            require(accepted.graph().moduleId().equals(module.moduleId())&&accepted.graph().target().id.equals(targetProfile.get("id")),"Actual accepted module/target differs from native object pipeline");
        }
    }
    record Lowered(Context context,R8StageJournal.Operation operation,R8Lowering.Result actual){}
    record Encoded(Lowered lower,R8StageJournal.Operation operation,R8DirectEncoder.Result actual){}
    record ObjectProfiles(Map<String,Object> format,ContentRef formatRef,Map<String,Object> abi,ContentRef abiRef,
                          ContentRef sdk,ContentRef bigObj,ContentRef atom,Map<String,R8FrameMetadata.LanguagePlan> language){
        ObjectProfiles{format=Map.copyOf(format);abi=Map.copyOf(abi);language=Map.copyOf(language);for(ContentRef ref:List.of(formatRef,abiRef,sdk,bigObj,atom))Objects.requireNonNull(ref);}
    }
    record Written(Encoded encoded,R8StageJournal.Operation operation,R8NativeLinkBindings.ObjectEvidence actual){}

    static Lowered lower(R8EvidenceStore store,R8StageJournal journal,R8StageJournal.Operation operation,Context context,
                         ContentRef actualResource,String prefix,R8SymbolJson.Checkpoint check){
        running(store,journal,operation,R8Product.Stage.LOWER,actualResource,check);
        for(ContentRef ref:List.of(context.accepted().typedRef(),context.accepted().reportRef(),context.resourceProfile(),context.staticLifecycle(),context.buildBasis()))store.verifyPresent(ref);
        require(journal.view(operation).inputRefs().contains(context.accepted().typedRef()),"Actual accepted typed module is absent from admitted LOWER input population");
        R8NativeCompilation authority=new R8NativeCompilation(store,context.accepted(),context.aggregate().layouts(context.accepted()),context.atomic(),context.services(),context.abi(),context.foreign(),context.budget().profile(),context.actualPlatform(),context.sections(),context.resourceProfile(),actualResource,prefix+"-native",check);
        R8Lowering.Result actual=R8Lowering.build(store,journal,operation,context.accepted(),context.aggregate(),context.budget(),actualResource,context.resourceProfile(),context.targetProfile(),context.optimization(),context.staticLifecycle(),context.profiles(),context.sections(),authority,context.buildBasis(),prefix+"-lower",check);
        require(actual.legal().graph()==context.accepted().graph()&&actual.machine().mirRef().equals(journal.actualBoundOutput(operation,R8StageJournal.Role.MIR,"LEGALIZED_IR")),"Actual LOWER output differs from accepted module occurrence");
        // Finalize exact native object symbol and export plans while the actual selected placement is available.
        context.sections().symbols(actual);return new Lowered(context,operation,actual);
    }

    static Encoded encode(R8EvidenceStore store,R8StageJournal journal,R8StageJournal.Operation operation,Lowered lower,
                          ContentRef actualResource,ContentRef encodingTable,ContentRef relocationTable,ContentRef encoderBuild,
                          String prefix,R8SymbolJson.Checkpoint check){
        running(store,journal,operation,R8Product.Stage.ENCODE,actualResource,check);sameAttempt(operation,lower.operation());
        require(lower.actual().machine().mirRef().equals(journal.requireOutput(lower.operation(),R8StageJournal.Role.MIR,"LEGALIZED_IR"))&&journal.view(operation).inputRefs().contains(lower.actual().machine().mirRef()),"Actual selected lower occurrence is absent from admitted ENCODE inputs");
        var actual=R8DirectEncoder.build(store,journal,operation,lower.actual(),lower.context().budget().profile(),encodingTable,relocationTable,encoderBuild,actualResource,lower.context().profiles(),prefix+"-encode",check);
        require(actual.manifestRef().equals(journal.actualBoundOutput(operation,R8StageJournal.Role.MACHINE_BYTES,"ENCODED_SECTIONS")),"Actual encoder manifest differs from produced occurrence");return new Encoded(lower,operation,actual);
    }

    static Written write(R8EvidenceStore store,R8StageJournal journal,R8StageJournal.Operation operation,Encoded encoded,ObjectProfiles profiles,
                         ContentRef actualResource,ContentRef relocationTable,ContentRef writerIdentity,String objectId,String prefix,R8SymbolJson.Checkpoint check){
        running(store,journal,operation,R8Product.Stage.OBJECT_WRITE,actualResource,check);sameAttempt(operation,encoded.operation());
        require(encoded.actual().manifestRef().equals(journal.requireOutput(encoded.operation(),R8StageJournal.Role.MACHINE_BYTES,"ENCODED_SECTIONS"))&&journal.view(operation).inputRefs().contains(encoded.actual().manifestRef()),"Actual selected encoder occurrence is absent from admitted OBJECT_WRITE inputs");
        Context context=encoded.lower().context();List<R8ObjectWriter.SymbolInput> symbols=context.sections().symbols(encoded.lower().actual());
        var writerInputs=new R8ObjectWriter.Inputs(symbols,profiles.language(),profiles.format(),profiles.formatRef(),profiles.abi(),profiles.abiRef(),profiles.sdk(),profiles.bigObj(),profiles.atom());
        R8ObjectWriter.Result actual=R8ObjectWriter.build(store,journal,operation,encoded.lower().actual(),encoded.actual(),writerInputs,context.budget().profile(),actualResource,relocationTable,writerIdentity,context.profiles(),prefix+"-object",check);
        require(actual.objectRef().equals(journal.actualBoundOutput(operation,R8StageJournal.Role.OBJECT,"ACTUAL_OBJECT_BYTES")),"Actual object bytes differ from produced OBJECT_WRITE occurrence");
        R8NativeLinkBindings.ObjectEvidence linkInput=new R8NativeLinkBindings.ObjectEvidence(objectId,context.module(),actual,symbols,context.sections().exportBindings());return new Written(encoded,operation,linkInput);
    }
    private static void running(R8EvidenceStore store,R8StageJournal journal,R8StageJournal.Operation operation,R8Product.Stage stage,ContentRef actualResource,R8SymbolJson.Checkpoint check){check.check();store.checkpointGuarded();store.verifyPresent(actualResource);require(operation.stage()==stage&&journal.view(operation).status()==R8StageJournal.Status.RUNNING,"Actual running native build stage unavailable: "+stage);}
    private static void sameAttempt(R8StageJournal.Operation current,R8StageJournal.Operation earlier){require(Objects.equals(current.attemptId(),earlier.attemptId())&&!current.id().equals(earlier.id()),"Actual native build stage attempt or operation identity differs");}
    private static void require(boolean actual,String detail){if(!actual)throw new AicException("E_ARTIFACT_CONFLICT",detail);}
}
