package aic;

import java.util.List;
import java.util.Map;

/** Immutable AIC.CommandResponse/2 restricted to the public compile operation. */
public record CompileResult(Map<String,Object> response) {
    public enum Status { COMPILED,EXECUTED,VERIFIED_WITHIN_SCOPE,INSPECTED,FAILED_REQUIREMENT,FAILED_SEMANTIC,REJECTED,
        UNSUPPORTED,BLOCKED,INCONCLUSIVE,UNKNOWN,TIMEOUT,CONFLICT,FAILED_EXECUTION,FAILED_BUILD,INVALID_USAGE }
    public CompileResult {
        if(response==null)throw new IllegalArgumentException("Missing compile result");
        try{R8Schema.ofAsset(CompileRequest.SCHEMA).validate("CompileResult",response);}
        catch(AicException failure){throw new IllegalArgumentException("Invalid compile result",failure);}
        response=R8ObjectModel.freezeMap(response);
    }
    public Status status(){return Status.valueOf(Json.text(response.get("status")));}
    public int exitCode(){return ((Number)response.get("exit_code")).intValue();}
    public Map<String,Object> scope(){return Json.object(response.get("scope"));}
    public List<ContentRef> artifacts(){return Json.array(response.get("artifacts")).stream().map(Json::object).map(ContentRef::new).toList();}
    public ContentRef resultRef(){return new ContentRef(Json.object(response.get("result_ref")));}
    public ContentRef evidenceRef(){return new ContentRef(Json.object(response.get("evidence_ref")));}
    public List<Map<String,Object>> diagnostics(){return Json.array(response.get("diagnostics")).stream().map(Json::object).toList();}
    public List<ProfileRef> profileRefs(){return Json.array(response.get("profile_refs")).stream().map(ProfileRef::read).toList();}
    public String json(){return Json.stringify(response);}
}
