package aic;

import aic.R8EvidenceStore.ContentRef;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/** D04 guarded structural decode, format conversion and canonical evidence. */
final class R8FormatCodec {
    enum InputRole {
        NORMAL_SYMBOL_INPUT("normal_symbol_input"), MODEL_EXTRACTION("model_extraction"),
        COMPARISON_RAW_INPUT("comparison_raw_input"), STORED_CANONICAL_ARTIFACT("stored_canonical_artifact");
        final String wire;
        InputRole(String wire){this.wire=wire;}
    }
    enum BytePolicy { STRICT_RAW,CANONICAL_ONLY }
    static final class Selection {
        final R8Product.Format format;
        final ContentRef formatRef,semanticRef;
        final Map<String,Object> formatProfile,semanticProfile;
        final InputRole role;
        final BytePolicy policy;
        private Selection(R8Product.Format format,ContentRef formatRef,ContentRef semanticRef,
                          Map<String,Object> formatProfile,Map<String,Object> semanticProfile,InputRole role,BytePolicy policy){
            this.format=format;this.formatRef=formatRef;this.semanticRef=semanticRef;
            this.formatProfile=Map.copyOf(formatProfile);this.semanticProfile=Map.copyOf(semanticProfile);
            this.role=role;this.policy=policy;
        }
    }
    record Structural(R8StageJournal.Status status,Selection input,Selection output,ContentRef raw,
                      ContentRef canonical,ContentRef sourceMap,R8SymbolCodec.Decoded decoded,
                      R8SymbolJson.Node namedProjection,List<R8StageJournal.Diagnostic> diagnostics){
        Structural{diagnostics=List.copyOf(diagnostics);}
        boolean candidate(){return status==R8StageJournal.Status.RUNNING&&decoded!=null;}
    }
    record IdentityMaterial(byte[] preimage,ContentRef canonicalRef,String projectionPolicyDigest,List<String> omittedPaths){
        IdentityMaterial{preimage=preimage.clone();omittedPaths=List.copyOf(omittedPaths);}
        @Override public byte[] preimage(){return preimage.clone();}
    }
    private final R8EvidenceStore store;
    private final R8StageJournal journal;
    private final R8Policy.Grant grant;
    private final R8Budget.Profile limits;
    R8FormatCodec(R8EvidenceStore store,R8StageJournal journal,R8Policy.Grant grant,
                  ContentRef guard,ContentRef authorization,ContentRef resources){
        this.store=Objects.requireNonNull(store);this.journal=Objects.requireNonNull(journal);
        this.grant=Objects.requireNonNull(grant);limits=grant.profile();
        if(!store.identity().taskId().equals(grant.taskId())||store.identity().revision()!=grant.revision()
                ||!authorization.sha256().equals(grant.authorizationDigest()))
            throw new AicException("E_PERMISSION","Format codec requires the admitted run and grant");
        store.requireGuardedAdmission(guard,authorization,resources);
    }
    Selection resolve(ContentRef formatRef,ContentRef semanticRef,InputRole role){
        store.checkpointGuarded();Objects.requireNonNull(role);
        Map<String,Object> format=store.readJson(formatRef),semantic=store.readJson(semanticRef);
        Map<String,Object> f=profile(format,formatRef),s=profile(semantic,semanticRef);
        R8RequestScope.validateProfile(store,f,R8RequestScope.ProfileKind.FORMAT,formatRef,grant);
        R8RequestScope.validateProfile(store,s,R8RequestScope.ProfileKind.SEMANTIC,semanticRef,grant);
        R8Product.Format selected=R8Product.Format.from(Json.text(f.get("id")));
        same(selected.wireName,format.get("wire_format"));same(selected.wireVersion,format.get("wire_version"));
        Map<String,Object> common=Json.object(format.get("semantic_profile"));
        same(s.get("id"),common.get("id"));same(s.get("version"),common.get("version"));
        same(s.get("sha256"),Json.object(common.get("asset")).get("sha256"));
        R8Product product=R8Product.current();
        for(String key:List.of("schema","single_codec_descriptor","opcode_slots","meaning_card_projection",
                "meaning_encoding_contract","generator_contract","abi_and_logical_service_context")){
            Map<String,Object> asset=Json.object(format.get(key));
            same(asset.get("sha256"),Archive.sha256(product.asset(Json.text(asset.get("path")))));
        }
        BytePolicy policy=BytePolicy.valueOf(Json.text(Json.object(format.get("input_bytes_policy_by_role")).get(role.wire)));
        return new Selection(selected,formatRef,semanticRef,f,s,role,policy);
    }
    private static Map<String,Object> profile(Map<String,Object> row,ContentRef ref){
        return Json.obj("id",Json.text(row.get("id")),"version",Json.text(row.get("version")),"sha256",ref.sha256());
    }
    Structural decode(R8StageJournal.Operation op,ContentRef raw,Selection selection,String artifactPrefix){
        return decodeAndConvert(op,raw,selection,selection,artifactPrefix);
    }
    Structural decodeAndConvert(R8StageJournal.Operation op,ContentRef raw,Selection input,Selection output,String prefix){
        if(op.stage()!=R8Product.Stage.PARSE_VALIDATE||journal.view(op).status()!=R8StageJournal.Status.RUNNING)
            throw new AicException("E_ARTIFACT_CONFLICT","Codec requires running PARSE_VALIDATE");
        same(input.semanticRef,output.semanticRef);store.checkpointGuarded();
        List<ContentRef> profiles=input.formatRef.equals(output.formatRef)?List.of(input.formatRef,input.semanticRef)
                :List.of(input.formatRef,output.formatRef,input.semanticRef);
        ContentRef canonical=ContentRef.notCreated("No structural candidate emitted"),map=ContentRef.notCreated("No canonical map emitted");
        try{
            long cap=Math.min(limits.cap("per_file_bytes"),limits.streamCap());
            if(!raw.present())throw new AicException("E_ARTIFACT_CONFLICT","Raw symbol unavailable");
            if(raw.sizeBytes()>cap)throw new AicException("E_LIMIT","Raw symbol exceeds the admitted limit");
            byte[] exact=store.readVerified(raw);
            if(raw.sizeBytes()!=exact.length||!raw.sha256().equals(Archive.sha256(exact)))
                throw new AicException("E_ARTIFACT_CONFLICT","Raw symbol bytes differ from the admitted occurrence");
            int depth=Math.toIntExact(limits.cap("parse_depth"));
            R8SymbolJson.Node rawRoot=R8SymbolJson.parse(exact,cap,depth,store::checkpointGuarded);
            R8SymbolCodec.Decoded decoded=R8SymbolCodec.decode(rawRoot,input.format,Json.text(input.semanticProfile.get("version")),
                    R8SymbolCodec.Limits.from(limits),store::checkpointGuarded);
            R8SymbolJson.Node named=R8SymbolCodec.project(decoded,R8Product.Format.CANONICAL,store::checkpointGuarded);
            R8SymbolJson.Node projection=output.format==R8Product.Format.CANONICAL?named:R8SymbolCodec.project(decoded,output.format,store::checkpointGuarded);
            Json.CanonicalDocument document=Json.canonicalWithSpans(wireValue(projection),limits.cap("per_file_bytes"),depth,store::checkpointGuarded);
            if(input.policy==BytePolicy.CANONICAL_ONLY){
                byte[] normalized=input.format==output.format?document.bytes():Json.canonicalBytes(
                        wireValue(R8SymbolCodec.project(decoded,input.format,store::checkpointGuarded)),cap,depth,store::checkpointGuarded);
                int difference=Arrays.mismatch(exact,normalized);
                if(difference>=0)throw new R8SymbolJson.Fault("E_SCHEMA","NONCANONICAL_BYTES",
                        new R8SymbolJson.Span(difference,Math.min(exact.length,difference+1)),null,"Stored symbol is not exact canonical bytes");
            }
            canonical=store.putBytes(prefix+"-canonical","application/json",document.bytes());
            journal.bind(op,R8StageJournal.Role.SYMBOL,"CANONICAL_CANDIDATE",canonical,List.of(raw),profiles);
            Map<String,Object> sourceMap=R8SourceMap.build(raw,exact,rawRoot,canonical,output.formatProfile,output.semanticProfile,named,
                    R8SymbolCodec.occurrences(decoded,output.format,store::checkpointGuarded),document,limits.cap("per_file_bytes"),store::checkpointGuarded);
            map=R8SourceMap.persist(store,prefix+"-source-map",sourceMap);
            journal.bind(op,R8StageJournal.Role.SOURCE_MAP,"CANONICAL_IDS",map,List.of(raw,canonical),profiles);
            return new Structural(R8StageJournal.Status.RUNNING,input,output,raw,canonical,map,decoded,named,List.of());
        }catch(R8SymbolJson.Fault fault){
            List<R8StageJournal.Diagnostic> ds=new ArrayList<>();
            ContentRef causal=ContentRef.notCreated("No preceding diagnostic");
            if(fault.prior()!=null){
                R8StageJournal.Diagnostic prior=diagnostic(raw,input,fault.code(),fault.reason(),"First occurrence",fault.prior(),causal,R8StageJournal.Severity.INFO);
                ds.add(prior);causal=retain(op,prefix,0,prior,raw,profiles);
            }
            R8StageJournal.Diagnostic d=diagnostic(raw,input,fault.code(),fault.reason(),fault.getMessage(),fault.span(),causal,R8StageJournal.Severity.ERROR);
            retain(op,prefix,ds.size(),d,raw,profiles);ds.add(d);
            return new Structural(status(fault.code(),input.role),input,output,raw,canonical,map,null,null,ds);
        }catch(AicException fault){
            R8StageJournal.Diagnostic d=diagnostic(raw,input,fault.code(),"STRUCTURAL_CODEC",fault.getMessage(),null,
                    ContentRef.notCreated("No preceding diagnostic"),R8StageJournal.Severity.ERROR);
            retain(op,prefix,0,d,raw,profiles);
            return new Structural(status(fault.code(),input.role),input,output,raw,canonical,map,null,null,List.of(d));
        }
    }

    private static R8StageJournal.Status status(String code,InputRole origin){
        return switch(code){
            case "E_LIMIT","E_RESOURCE_LIMIT","E_PERMISSION","E_PROFILE_UNKNOWN","E_ENFORCEMENT_UNAVAILABLE" -> R8StageJournal.Status.BLOCKED;
            case "E_DEADLINE" -> R8StageJournal.Status.TIMEOUT;
            case "E_ARTIFACT_CONFLICT" -> R8StageJournal.Status.CONFLICT;
            default -> origin==InputRole.MODEL_EXTRACTION?R8StageJournal.Status.FAIL:R8StageJournal.Status.REJECTED;
        };
    }
    private static R8StageJournal.Diagnostic diagnostic(ContentRef raw,Selection input,String code,String category,String message,
            R8SymbolJson.Span span,ContentRef cause,R8StageJournal.Severity severity){
        Map<String,Object> source=span==null?R8StageJournal.unknown("No exact source location observed"):
                R8StageJournal.known(Json.obj("source_ref",raw.wire(),"start_byte",Integer.toString(span.startByte()),"end_byte",Integer.toString(span.endByte())));
        return new R8StageJournal.Diagnostic(code,category,R8Product.Stage.PARSE_VALIDATE,severity,source,
                R8StageJournal.na("No accepted semantic node"),R8StageJournal.known(input.format.id),
                R8StageJournal.unknown("No typed expected value"),R8StageJournal.unknown("No typed observed value"),
                R8StageJournal.na("No native operation"),message,cause,R8StageJournal.Effects.NO_EFFECT,
                R8StageJournal.unknown("Recovery depends on confirmed cause"));
    }
    private ContentRef retain(R8StageJournal.Operation op,String prefix,int index,R8StageJournal.Diagnostic diagnostic,
                              ContentRef raw,List<ContentRef> profiles){
        ContentRef ref=store.putJson(prefix+"-diagnostic-"+index,"DP19_Evidence.draft.schema.json","Diagnostic",diagnostic.wire());
        List<ContentRef> parents=new ArrayList<>();if(raw.present())parents.add(raw);if(diagnostic.cause().present())parents.add(diagnostic.cause());
        journal.bind(op,R8StageJournal.Role.DIAGNOSTIC,"PARSE_VALIDATE/"+index,ref,parents,profiles);return ref;
    }
    static Object wireValue(R8SymbolJson.Node node){
        if(node instanceof R8SymbolJson.Obj object){
            Map<String,Object> fields=new LinkedHashMap<>();for(R8SymbolJson.Member member:object.members())fields.put(member.name(),wireValue(member.value()));return fields;
        }
        if(node instanceof R8SymbolJson.Arr array)return array.values().stream().map(R8FormatCodec::wireValue).toList();
        if(node instanceof R8SymbolJson.Str string)return string.value();
        if(node instanceof R8SymbolJson.Bool bool)return bool.value();
        throw new R8SymbolJson.Fault("E_SCHEMA","INVALID_PROJECTED_VALUE",node.span(),null,"Symbol projection contains a forbidden JSON primitive");
    }
    /** D05 obtains the preimage only; its accepted typed core owns the semantic hash. */
    IdentityMaterial executionIdentityMaterial(Structural structural){
        if(!structural.candidate())throw new AicException("E_SCHEMA","No structural candidate for the semantic projection");
        Map<String,Object> root=Json.object(wireValue(structural.namedProjection()));
        Map<String,Object> module=new LinkedHashMap<>(Json.object(root.get("module")));
        Map<String,Object> metadata=new LinkedHashMap<>(Json.object(module.get("metadata")));
        List<String> omitted=new ArrayList<>();
        for(String field:List.of("source_provenance_ref","source_map_ref","annotations")){
            if(!metadata.containsKey(field))throw new AicException("E_SCHEMA","Missing required metadata projection field: "+field);
            metadata.remove(field);omitted.add("module.metadata."+field);
        }
        module.put("metadata",metadata);
        byte[] body=Json.canonicalBytes(Json.obj("semantic_version",root.get("semantic_version"),
                "semantic_profile",structural.input().semanticProfile,"module",module),limits.cap("per_file_bytes"),
                Math.toIntExact(limits.cap("parse_depth")),store::checkpointGuarded);
        byte[] prefix="AICompiler.SemanticIdentity/1\n".getBytes(StandardCharsets.US_ASCII);
        byte[] preimage=Arrays.copyOf(prefix,Math.addExact(prefix.length,body.length));System.arraycopy(body,0,preimage,prefix.length,body.length);
        String policy=Archive.sha256(R8Product.current().exactRowAsset("DP04_FinalCodecContract.jsonl","id","DP04-FINAL-METADATA"));
        return new IdentityMaterial(preimage,structural.canonical(),policy,omitted);
    }
    private static void same(Object expected,Object actual){
        if(!Objects.equals(expected,actual))throw new AicException("E_PROFILE_UNKNOWN","Frozen codec profile or asset identity differs");
    }
}
