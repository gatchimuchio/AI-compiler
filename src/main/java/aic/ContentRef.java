package aic;

import java.util.Map;

/** Public tagged immutable artifact reference, including the explicitly absent states. */
public record ContentRef(Map<String,Object> value) {
    public enum Availability { PRESENT,NOT_CREATED,HASH_ONLY,MISSING }
    public ContentRef {
        if(value==null)throw new IllegalArgumentException("Missing content reference");
        try{R8Schema.ofAsset(R8EvidenceStore.EVIDENCE_SCHEMA).validate("ContentRef",value);}
        catch(AicException failure){throw new IllegalArgumentException("Invalid content reference",failure);}
        value=R8ObjectModel.freezeMap(value);
    }
    public static ContentRef present(String artifactId,String mediaType,long sizeBytes,String sha256,String location){
        return new ContentRef(Json.obj("availability","PRESENT","artifact_id",artifactId,"media_type",mediaType,
                "size_bytes",Long.toString(sizeBytes),"sha256",sha256,"location",location));
    }
    public Availability availability(){return Availability.valueOf(Json.text(value.get("availability")));}
    public String artifactId(){return value.get("artifact_id") instanceof String id?id:null;}
    public String sha256(){return value.get("sha256") instanceof String digest?digest:null;}
    public String location(){return value.get("location") instanceof String path?path:null;}
    public long sizeBytes(){if(availability()!=Availability.PRESENT)throw new IllegalStateException("Actual present size required");return R8Budget.unsigned(value.get("size_bytes"));}
    Map<String,Object> wire(){return value;}
    static ContentRef presentOnly(ContentRef ref){if(ref==null||ref.availability()!=Availability.PRESENT)throw new IllegalArgumentException("Present content reference required");return ref;}
}
