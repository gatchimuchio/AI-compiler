package aic;

import java.nio.file.Path;
import java.util.Map;

/** Immutable ordinary R8 request. Raw text and confirmed envelope are exclusive inputs. */
public record RunRequest(Input input,Path resultDirectory,AuthorizationBinding authorization) {
    public sealed interface Input permits RawInput,ConfirmedEnvelope { Map<String,Object> wire(); }
    public record RawInput(ContentRef rawSourceRef,ContentRef contextRef) implements Input {
        public RawInput {ContentRef.presentOnly(rawSourceRef);ContentRef.presentOnly(contextRef);}
        @Override public Map<String,Object> wire(){return Json.obj("raw_source_ref",rawSourceRef.wire(),"context_ref",contextRef.wire());}
    }
    public record ConfirmedEnvelope(ContentRef requestEnvelopeRef) implements Input {
        public ConfirmedEnvelope {ContentRef.presentOnly(requestEnvelopeRef);}
        @Override public Map<String,Object> wire(){return Json.obj("request_envelope_ref",requestEnvelopeRef.wire());}
    }
    public enum AuthorizationKind { INPUT_BOUND,EXACT_REF,UNRESOLVED }
    public record AuthorizationBinding(AuthorizationKind kind,ContentRef authorizationRef,String reason) {
        public AuthorizationBinding {
            if(kind==null)throw new IllegalArgumentException("Missing authorization binding");
            switch(kind){
                case INPUT_BOUND->{if(authorizationRef!=null||reason!=null)throw new IllegalArgumentException("Invalid input-bound authorization");}
                case EXACT_REF->{ContentRef.presentOnly(authorizationRef);if(reason!=null)throw new IllegalArgumentException("Invalid exact authorization binding");}
                case UNRESOLVED->{if(authorizationRef!=null||reason==null||reason.isBlank())throw new IllegalArgumentException("Unresolved authorization requires a reason");}
            }
        }
        public static AuthorizationBinding inputBound(){return new AuthorizationBinding(AuthorizationKind.INPUT_BOUND,null,null);}
        public static AuthorizationBinding exact(ContentRef ref){return new AuthorizationBinding(AuthorizationKind.EXACT_REF,ref,null);}
        public static AuthorizationBinding unresolved(String reason){return new AuthorizationBinding(AuthorizationKind.UNRESOLVED,null,reason);}
        Map<String,Object> wire(){return switch(kind){
            case INPUT_BOUND->Json.obj("kind",kind.name());
            case EXACT_REF->Json.obj("kind",kind.name(),"authorization_ref",authorizationRef.wire());
            case UNRESOLVED->Json.obj("kind",kind.name(),"reason",reason);};}
    }
    public RunRequest {
        if(input==null||resultDirectory==null||resultDirectory.toString().isEmpty()||authorization==null)
            throw new IllegalArgumentException("Incomplete run request");
    }
    Map<String,Object> wire(){return Json.obj("schema","AIC.RunRequest/2","input",input.wire(),
            "result_directory",resultDirectory.toString(),"authorization",authorization.wire());}
}
