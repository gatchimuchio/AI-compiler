package aic;

import java.util.Map;

/** Immutable exact profile identity shared by the R8 public operations. */
public record ProfileRef(String id,String version,String sha256) {
    public ProfileRef {
        if(id==null||id.isBlank()||version==null||version.isBlank()||sha256==null||!sha256.matches("[0-9a-f]{64}"))
            throw new IllegalArgumentException("Invalid exact profile identity");
    }
    Map<String,Object> wire(){return Json.obj("id",id,"version",version,"sha256",sha256);}
    static ProfileRef read(Object value){
        Map<String,Object> m=Json.object(value);
        R8Schema.ofAsset("DP02_FinalRequestEnvelope.schema.json").validate("ProfileRef",m);
        return new ProfileRef(Json.text(m.get("id")),Json.text(m.get("version")),Json.text(m.get("sha256")));
    }
}
