package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8GuardChannel.Ref;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/** Non-secret provider qualification and credential locator are selected only from the
 * independently installed owner scope for the actual authorization and model profile. */
final class R8InstalledModelSources {
    static final String REGISTRY="installed-model-providers";
    record Source(R8ModelTransport.Qualification qualification,ContentRef price,ContentRef countEndpoint,ContentRef generationEndpoint,
                  ContentRef descriptor,ContentRef adapter,ContentRef settings,R8InstalledModelCredential credential){}
    private R8InstalledModelSources(){}
    private static AicException blocked(String reason){return new AicException("E_MODEL_CONFIG",reason);}
    private static void require(boolean ok,String reason){if(!ok)throw blocked(reason);}
    private static String text(Map<String,Object> row,String key){return Json.text(row.get(key));}
    private static Set<String> strings(Object v){return Set.copyOf(Json.array(v).stream().map(Json::text).toList());}
    private static List<String> list(Object v){return Json.array(v).stream().map(Json::text).toList();}
    private static ContentRef content(Object wire){return R8EvidenceManifest.guardRef(wire);}
    private static Map<String,Object> source(Map<String,Map<String,Object>> actual,String key){
        var ref=actual.get(key);if(ref==null)throw blocked("Actual independently installed model qualification source is missing");return ref;
    }
    static List<Map<String,Object>> publish(R8LocalApprovalLedger ledger,byte[] authorization,R8HostProviders.ProviderEvidence retained,R8HostProviders.PinnedFile actualJar){
        var approvals=ledger.scopedApprovals(authorization,Set.of("MODEL_PROVIDER:","MODEL_SOURCE:","MODEL_CREDENTIAL:"));
        Map<String,R8LocalApprovalLedger.DependencyApproval> indexed=new LinkedHashMap<>();
        for(var entry:approvals)require(indexed.putIfAbsent(entry.role(),entry)==null,"Ambiguous actual installed model source role");
        List<Map<String,Object>> result=new ArrayList<>(),rows=new ArrayList<>();
        for(var entry:approvals){
            if(!entry.role().startsWith("MODEL_PROVIDER:"))continue;
            var approval=entry.approval().evidence();Map<String,Object> descriptor=Json.object(Json.parse(approval.bytes()));
            require("AIC.InstalledModelProvider/1".equals(descriptor.get("schema")),"Unsupported actual model provider record");
            Map<String,Object> profile=Json.object(descriptor.get("model_profile"));String digest=text(profile,"sha256");
            require(digest.matches("[0-9a-f]{64}")&&entry.role().equals("MODEL_PROVIDER:"+digest),"Actual model profile approval scope differs");
            String tag="installed-model-"+digest.substring(0,16)+"-";
            Map<String,Map<String,Object>> published=new LinkedHashMap<>();
            for(var source:approvals){
                String prefix="MODEL_SOURCE:"+digest+":";if(!source.role().startsWith(prefix))continue;
                String kind=source.role().substring(prefix.length());require(kind.matches("[a-z0-9-]{1,64}"),"Invalid installed model source name");
                var proof=source.approval().evidence();var ref=retained.approval(tag+kind,proof.bytes());
                require(source.key().digest().equals(ref.get("sha256")),"Actual independently approved model source digest differs");
                published.put(kind,ref);result.add(ref);
            }
            var credential=indexed.get("MODEL_CREDENTIAL:"+digest);require(credential!=null,"Actual independently approved model credential locator missing");
            Map<String,Object> locator=Json.object(Json.parse(credential.approval().evidence().bytes()));
            // The approval names an already protected file, not secret material. Reject any additional fields before publication.
            require(locator.keySet().equals(Set.of("schema","authorization_sha256","provider_id","path","file_identity","owner","modified_at","size_bytes","read_principals"))
                    &&"AIC.InstalledModelCredentialLocator/1".equals(locator.get("schema"))&&Archive.sha256(authorization).equals(locator.get("authorization_sha256")),"Actual model credential locator differs");
            Map<String,Object> locatorRef=retained.approval(tag+"credential-locator",credential.approval().evidence().bytes());result.add(locatorRef);
            var descRef=retained.approval(tag+"descriptor",approval.bytes());result.add(descRef);
            Map<String,Object> adapter=new LinkedHashMap<>(Json.object(descriptor.get("adapter")));
            var implementation=retained.pin(actualJar,tag+"adapter-implementation");result.add(implementation);published.put("adapter-implementation",implementation);
            adapter.put("implementation_ref",content(implementation).wire());adapter.put("configuration_schema_ref",content(source(published,"configuration-schema")).wire());
            R8Schema.ofAsset(R8ModelTransport.SCHEMA).validate("AdapterDescriptor",adapter);
            var adapterRef=retained.metadata(tag+"adapter-projection",adapter);result.add(adapterRef);
            Map<String,Object> settings=new LinkedHashMap<>(Json.object(descriptor.get("settings")));
            for(var field:Map.of("decoder_policy_ref","decoder-policy","sampler_policy_ref","sampler-policy","request_api_version_ref","request-api-version","request_schema_ref","request-schema").entrySet())settings.put(field.getKey(),content(source(published,field.getValue())).wire());
            R8Schema.ofAsset(R8ModelTransport.SCHEMA).validate("ProviderSettings",settings);
            var settingsRef=retained.metadata(tag+"settings-projection",settings);result.add(settingsRef);
            Map<String,Object> price=new LinkedHashMap<>(Json.object(descriptor.get("price")));
            List<Map<String,Object>> official=list(price.remove("official_source_ids")).stream().map(id->content(source(published,id)).wire()).toList();
            price.put("official_source_refs",official);price.put("billing_contract_ref",content(source(published,"billing-contract")).wire());
            List<Map<String,Object>> categories=new ArrayList<>();
            for(Object value:Json.array(price.get("categories"))){Map<String,Object> category=new LinkedHashMap<>(Json.object(value));String id=Json.text(category.remove("source_id"));category.put("source_ref",content(source(published,id)).wire());categories.add(category);}
            price.put("categories",categories);R8Schema.ofAsset(R8ModelTransport.SCHEMA).validate("ProviderPriceSnapshot",price);
            var priceRef=retained.metadata(tag+"price",price);result.add(priceRef);
            var row=Json.obj("model_profile",profile,"descriptor_ref",descRef,"credential_locator_ref",locatorRef,"price_ref",priceRef,
                    "adapter_ref",adapterRef,"settings_ref",settingsRef,
                    "capability_snapshot_ref",source(published,"capability-snapshot"),"dispatch_contract_ref",source(published,"dispatch-contract"),
                    "billing_contract_ref",source(published,"billing-contract"),"qualification_evidence_ref",source(published,"qualification-evidence"),
                    "count_endpoint_ref",source(published,"count-endpoint"),"generation_endpoint_ref",source(published,"generation-endpoint"),"source_refs",published.values().stream().toList());
            rows.add(row);
        }
        result.add(retained.metadata(REGISTRY,Json.obj("kind","ACTUAL_INSTALLED_MODEL_PROVIDERS","authorization_sha256",Archive.sha256(authorization),"providers",rows)));
        return List.copyOf(result);
    }
    private static Ref find(Map<String,Object> provider,String id){
        List<Ref> actual=Json.array(provider.get("source_evidence_refs")).stream().map(Ref::read).filter(ref->ref.artifactId().equals(id)).toList();
        require(actual.size()==1,"Actual installed model source registry unavailable");return actual.get(0);
    }
    interface Registration {ContentRef register(Ref ref);Map<String,Object> read(ContentRef ref);}
    static Source select(Map<String,Object> provider,Map<String,Object> modelProfile,R8Policy.Grant grant,Registration registration){
        ContentRef manifest=registration.register(find(provider,REGISTRY));Map<String,Object> data=registration.read(manifest);
        require("ACTUAL_INSTALLED_MODEL_PROVIDERS".equals(data.get("kind"))&&grant.authorizationDigest().equals(data.get("authorization_sha256")),"Actual model source registry authorization differs");
        List<Map<String,Object>> matching=Json.array(data.get("providers")).stream().map(Json::object).filter(row->modelProfile.equals(row.get("model_profile"))).toList();
        require(matching.size()==1,"Actual exact model profile qualification missing");Map<String,Object> row=matching.get(0);
        Map<String,ContentRef> refs=new LinkedHashMap<>();
        for(String k:List.of("descriptor_ref","credential_locator_ref","price_ref","adapter_ref","settings_ref","capability_snapshot_ref","dispatch_contract_ref","billing_contract_ref","qualification_evidence_ref","count_endpoint_ref","generation_endpoint_ref")){
            Ref actual=Ref.read(row.get(k));require(find(provider,actual.artifactId()).equals(actual),"Unregistered model source occurrence");refs.put(k,registration.register(actual));
        }
        for(Object value:Json.array(row.get("source_refs"))){Ref actual=Ref.read(value);require(find(provider,actual.artifactId()).equals(actual),"Unregistered official model source");registration.register(actual);}
        Map<String,Object> desc=registration.read(refs.get("descriptor_ref"));require(modelProfile.equals(desc.get("model_profile")),"Approved model descriptor profile differs");
        Map<String,Object> q=Json.object(desc.get("qualification"));Map<String,R8ModelTransport.TokenField> tokens=new LinkedHashMap<>();
        for(var e:Json.object(q.get("token_fields")).entrySet()){
            Map<String,Object> token=Json.object(e.getValue());tokens.put(e.getKey(),new R8ModelTransport.TokenField(R8ModelTransport.TokenDomain.valueOf(text(token,"domain")),list(token.get("usage_path")),Json.array(token.get("subtract_paths")).stream().map(R8InstalledModelSources::list).toList()));
        }
        var qualification=new R8ModelTransport.Qualification(refs.get("capability_snapshot_ref"),refs.get("dispatch_contract_ref"),refs.get("billing_contract_ref"),refs.get("qualification_evidence_ref"),modelProfile,
                strings(q.get("generation_fields")),strings(q.get("count_fields")),strings(q.get("reasoning_efforts")),Boolean.TRUE.equals(q.get("omitted_reasoning_proved")),
                q.get("standard_tier_wire")==null?null:text(q,"standard_tier_wire"),Boolean.TRUE.equals(q.get("standard_tier_omission_proved")),Math.toIntExact(R8Budget.unsigned(q.get("minimum_output_tokens"))),
                strings(q.get("admitted_observed_model_ids")),tokens,Boolean.TRUE.equals(q.get("billing_categories_complete")),Boolean.TRUE.equals(q.get("count_known_uncharged")),R8Budget.unsigned(q.get("count_billable_input_upper")),R8Budget.unsigned(q.get("count_billable_output_upper")));
        for(var p:R8ModelTransport.Purpose.values()){
            ContentRef endpoint=refs.get(p==R8ModelTransport.Purpose.COUNT_INPUT_TOKENS?"count_endpoint_ref":"generation_endpoint_ref");
            Map<String,Object> actual=registration.read(endpoint);require(R8ModelTransport.PROVIDER.equals(actual.get("provider_id"))&&R8ModelTransport.endpoint(p).equals(actual.get("endpoint"))&&modelProfile.equals(actual.get("model_profile")),"Actual approved endpoint/model identity differs");
        }
        R8Schema.ofAsset(R8ModelTransport.SCHEMA).validate("AdapterDescriptor",registration.read(refs.get("adapter_ref")));
        R8Schema.ofAsset(R8ModelTransport.SCHEMA).validate("ProviderSettings",registration.read(refs.get("settings_ref")));
        return new Source(qualification,refs.get("price_ref"),refs.get("count_endpoint_ref"),refs.get("generation_endpoint_ref"),refs.get("descriptor_ref"),refs.get("adapter_ref"),refs.get("settings_ref"),R8InstalledModelCredential.resolve(registration.read(refs.get("credential_locator_ref")),grant));
    }
}
