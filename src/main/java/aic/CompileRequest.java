package aic;

import java.nio.file.Path;
import java.util.List;
import java.util.Map;

/** Strict immutable AIC.CompileRequest/2 input. Referenced files are re-acquired under the current scoped guard. */
public record CompileRequest(ContentRef sourceRef,ProfileRef formatProfile,ProfileRef semanticProfile,
                             ProfileRef targetProfile,EmitKind emitKind,ProfileRef optimizationProfile,
                             DependencyInputs dependencies,Path outputPath,ProfileRef resourceProfile,ContentRef authorization) {
    static final String SCHEMA="DP18_PublicContracts.candidate.schema.json";
    public enum EmitKind {
        OBJECT("object"),EXE("exe"),STATIC_LIBRARY("static-lib"),SHARED_LIBRARY("shared-lib");
        private final String wire;
        EmitKind(String wire){this.wire=wire;}
        public String value(){return wire;}
        static EmitKind read(String wire){for(EmitKind kind:values())if(kind.wire.equals(wire))return kind;throw new IllegalArgumentException("Invalid emit kind");}
    }
    public enum ReferenceState { KNOWN,UNKNOWN,NOT_APPLICABLE }
    public record OptionalRef(ReferenceState state,ContentRef value,String reason) {
        public OptionalRef {
            if(state==null||state==ReferenceState.KNOWN&&(value==null||value.availability()!=ContentRef.Availability.PRESENT||reason!=null)
                    ||state!=ReferenceState.KNOWN&&(value!=null||reason==null||reason.isBlank()))throw new IllegalArgumentException("Invalid optional reference state");
        }
        public static OptionalRef known(ContentRef ref){return new OptionalRef(ReferenceState.KNOWN,ref,null);}
        public static OptionalRef notApplicable(String reason){return new OptionalRef(ReferenceState.NOT_APPLICABLE,null,reason);}
        Map<String,Object> wire(){return state==ReferenceState.KNOWN?Json.obj("state",state.name(),"value",value.wire()):Json.obj("state",state.name(),"reason",reason);}
    }
    public record DependencyInputs(List<ContentRef> moduleRefs,OptionalRef importLockRef,OptionalRef linkOptionsRef) {
        public DependencyInputs {
            if(moduleRefs==null||importLockRef==null||linkOptionsRef==null)throw new IllegalArgumentException("Missing dependency declaration");
            for(ContentRef ref:moduleRefs)ContentRef.presentOnly(ref);
            moduleRefs=List.copyOf(moduleRefs);
        }
        Map<String,Object> wire(){return Json.obj("module_refs",moduleRefs.stream().map(ContentRef::wire).toList(),
                "import_lock_ref",importLockRef.wire(),"link_options_ref",linkOptionsRef.wire());}
    }
    public CompileRequest {
        ContentRef.presentOnly(sourceRef);ContentRef.presentOnly(authorization);
        if(formatProfile==null||semanticProfile==null||targetProfile==null||emitKind==null||optimizationProfile==null
                ||dependencies==null||outputPath==null||outputPath.toString().isEmpty()||resourceProfile==null)
            throw new IllegalArgumentException("Incomplete compile request");
    }
    Map<String,Object> wire(){return Json.obj("schema","AIC.CompileRequest/2","source_ref",sourceRef.wire(),"format_profile",formatProfile.wire(),
            "semantic_profile",semanticProfile.wire(),"target_profile",targetProfile.wire(),"emit_kind",emitKind.value(),
            "optimization_profile",optimizationProfile.wire(),"dependencies",dependencies.wire(),"output_path",outputPath.toString(),
            "resource_profile",resourceProfile.wire(),"authorization",authorization.wire());}
}
