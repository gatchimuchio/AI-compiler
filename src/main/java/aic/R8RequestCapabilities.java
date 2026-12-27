package aic;

import aic.R8EvidenceStore.ContentRef;
import java.math.BigDecimal;
import java.util.*;

/** The adopted capability catalog is discovery evidence. It never grants use or execution authority. */
final class R8RequestCapabilities {
    private static final String MODEL="DP03_FinalModelContracts.schema.json";
    private static final String OPCODES="OpcodeSchema.normalized.jsonl",TYPES="TypeSchema.concrete.jsonl",
            SERVICES="DP10_FinalServiceRegistry.jsonl",ABIS="DP09_FinalWireABIBindings.jsonl",CAPABILITIES="DP24_FinalCapabilityBindings.jsonl";
    private static final String TARGETS="DP24_FinalTargetRegistry.jsonl",FORMATS="DP24_FinalFormatRegistry.jsonl",CARD="DP04_CardProjection.design.jsonl";
    private static final String LOWERINGS="DP12_FinalRouteMissingLedger.jsonl",FORMS="DP13_FinalFormRegistry.jsonl",
            TARGET_FEATURES="DP13_FinalTargetProfileBindings.jsonl",ABI_TYPES="DP09_FinalABITypeMatrix.jsonl";
    private R8RequestCapabilities(){}

    record Members(Set<String> opcodes,Set<String> typeKinds,Set<String> serviceIds,Set<String> abiIds){
        Members{opcodes=Set.copyOf(opcodes);typeKinds=Set.copyOf(typeKinds);serviceIds=Set.copyOf(serviceIds);abiIds=Set.copyOf(abiIds);}
    }
    record Catalog(ContentRef ref,Map<String,Map<String,String>> availability,Map<String,Map<String,String>> reportedAvailability,Map<String,Object> wire){
        Catalog{availability=Map.copyOf(availability);reportedAvailability=Map.copyOf(reportedAvailability);wire=Collections.unmodifiableMap(wire);}
    }
    private static AicException invalid(String message){return new AicException("E_SCHEMA",message);}
    private static AicException unsupported(String message){return new AicException("E_CAPABILITY_UNSUPPORTED",message);}
    private static void require(boolean state,String message){if(!state)throw invalid(message);}
    private static void same(Object expected,Object actual,String message){require(Objects.equals(expected,actual),message);}
    private static String text(Map<String,Object> row,String key){return Json.text(row.get(key));}
    private static Map<String,Object> map(Map<String,Object> row,String key){return Json.object(row.get(key));}
    private static List<Map<String,Object>> rows(Object value){return Json.array(value).stream().map(Json::object).toList();}
    private static List<String> strings(Object value){return Json.array(value).stream().map(Json::text).toList();}
    private static ContentRef ref(Map<String,Object> row,String key){return ContentRef.read(row.get(key));}
    private static void verify(R8EvidenceStore store,ContentRef ref){require(ref!=null&&ref.present(),"Actual capability catalog occurrence is unavailable");store.verifyPresent(ref);}

    /** Exact UTF-8 source bytes and row offsets, with no eager expansion of the large route table. */
    private static final class Table {
        final String asset;final byte[] bytes;final String sha256;final List<Integer> starts=new ArrayList<>(),ends=new ArrayList<>();
        private final Map<String,Integer> identities;
        Table(R8Product product,String asset,String identityField){
            this.asset=asset;bytes=product.asset(asset);sha256=Archive.sha256(bytes);
            int start=0;for(int i=0;i<=bytes.length;i++)if(i==bytes.length||bytes[i]=='\n'){
                int end=i;if(end>start&&bytes[end-1]=='\r')end--;
                if(end>start){starts.add(start);ends.add(end);}
                else require(i==bytes.length,"Blank frozen catalog row: "+asset);
                start=i+1;
            }
            Map<String,Integer> ids=new LinkedHashMap<>();
            if(identityField!=null)for(int n=1;n<=starts.size();n++){
                String id=text(row(n),identityField);require(ids.putIfAbsent(id,n)==null,"Duplicate adopted catalog ID in "+asset+": "+id);
            }
            identities=Map.copyOf(ids);
        }
        Set<String> ids(){return identities.keySet();}
        int size(){return starts.size();}
        int line(String id){Integer n=identities.get(id);if(n==null)throw unsupported("Unregistered catalog identity: "+id);return n;}
        byte[] lineBytes(int n){require(n>0&&n<=starts.size(),"Frozen registry line unavailable: "+asset);return Arrays.copyOfRange(bytes,starts.get(n-1),ends.get(n-1));}
        Map<String,Object> row(int n){return Json.object(Json.parse(lineBytes(n)));}
        Map<String,Object> row(String id){return row(line(id));}
        boolean exactFile(ContentRef ref){return ref.present()&&ref.sizeBytes()==bytes.length&&sha256.equals(ref.sha256());}
        boolean exactRow(ContentRef ref,int n){
            byte[] source=lineBytes(n);if(ref.sizeBytes()==source.length&&Archive.sha256(source).equals(ref.sha256()))return true;
            int end=ends.get(n-1);while(end<bytes.length&&(bytes[end]=='\r'||bytes[end]=='\n')){byte b=bytes[end++];if(b=='\n')break;}
            return ref.sizeBytes()==end-starts.get(n-1)&&Archive.sha256(Arrays.copyOfRange(bytes,starts.get(n-1),end)).equals(ref.sha256());
        }
        Map<String,Object> linked(Map<String,Object> link){
            Object path=link.get("path");require(asset.equals(path)||("docs/r8-design/"+asset).equals(path),"Frozen source path differs: "+asset);
            Object value=link.get("line");require(value instanceof BigDecimal,"Frozen source row line must be an exact integer");
            int n;try{n=((BigDecimal)value).intValueExact();}catch(ArithmeticException e){throw invalid("Invalid frozen source line");}byte[] raw=lineBytes(n);
            same(Archive.sha256(raw),link.get("sha256_no_lf"),"Frozen source row digest differs: "+asset+":"+n);return Json.object(Json.parse(raw));
        }
    }
    private static final class Registry {
        final R8Product product=R8Product.current();
        final Table opcodes=new Table(product,OPCODES,"op_id"),types=new Table(product,TYPES,"kind"),services=new Table(product,SERVICES,"service_id"),
                abis=new Table(product,ABIS,"wire_abi_id"),capabilities=new Table(product,CAPABILITIES,"id"),targets=new Table(product,TARGETS,"id"),formats=new Table(product,FORMATS,"id");
        final Table lowerings=new Table(product,LOWERINGS,null),forms=new Table(product,FORMS,"id"),features=new Table(product,TARGET_FEATURES,"target"),abiTypes=new Table(product,ABI_TYPES,null);
        final byte[] card=product.asset(CARD);final String cardHash=Archive.sha256(card);
        final Set<String> targetIds;
        Registry(){
            same(product.opcodeIds(),opcodes.ids(),"Adopted opcode population differs");same(product.capabilities().keySet(),capabilities.ids(),"Adopted capability population differs");
            same(349,opcodes.size(),"Opcode population");same(20,types.size(),"Type population");same(59,services.size(),"Service population");same(9,abis.size(),"ABI population");
            Set<String> ids=new TreeSet<>();for(R8Product.Target target:R8Product.Target.values())ids.add(target.id);targetIds=Set.copyOf(ids);
            same(targetIds,targets.ids(),"Target registry population");same(targetIds,features.ids(),"Target feature registry population");
        }
        Members members(String kind,String id){
            return switch(kind){
                case "OPCODE" -> {opcodes.line(id);yield new Members(Set.of(id),Set.of(),Set.of(),Set.of());}
                case "TYPE_KIND" -> {types.line(id);yield new Members(Set.of(),Set.of(id),Set.of(),Set.of());}
                case "SERVICE_ID" -> {Map<String,Object> row=services.row(id);String op=text(row,"op_id");opcodes.line(op);yield new Members(Set.of(op),Set.of(),Set.of(id),Set.of());}
                case "ABI_ID" -> {abis.line(id);yield new Members(Set.of(),Set.of(),Set.of(),Set.of(id));}
                case "CAPABILITY_ID" -> {
                    R8Product.Capability capability=product.capabilities().get(id);if(capability==null)throw unsupported("Unregistered capability ID: "+id);
                    yield capability.typeKind()==null?new Members(capability.opcodes(),Set.of(),Set.of(),Set.of()):new Members(Set.of(),Set.of(capability.typeKind()),Set.of(),Set.of());
                }
                default -> throw unsupported("Unregistered capability catalog kind: "+kind);
            };
        }
        List<Table> claimTables(String kind){return switch(kind){
            case "OPCODE" -> List.of(opcodes,capabilities);case "TYPE_KIND" -> List.of(types,capabilities);
            case "SERVICE_ID" -> List.of(services);case "ABI_ID" -> List.of(abis);
            case "CAPABILITY_ID" -> List.of(capabilities,opcodes);default -> throw unsupported("Unregistered capability catalog kind: "+kind);
        };}
        boolean includes(Table table,Map<String,Object> row,String kind,String id){
            if(table==opcodes)return switch(kind){case "OPCODE" -> id.equals(row.get("op_id"));case "CAPABILITY_ID" -> id.equals(row.get("capability_id"));default -> false;};
            if(table==types)return kind.equals("TYPE_KIND")&&id.equals(row.get("kind"));
            if(table==services)return kind.equals("SERVICE_ID")&&id.equals(row.get("service_id"));
            if(table==abis)return kind.equals("ABI_ID")&&id.equals(row.get("wire_abi_id"));
            if(table==capabilities)return switch(kind){case "CAPABILITY_ID" -> id.equals(row.get("id"));case "TYPE_KIND" -> id.equals(row.get("type_kind"));
                case "OPCODE" -> row.containsKey("op_ids")&&strings(row.get("op_ids")).contains(id);default -> false;};
            return false;
        }
    }
    private static final class RegistryHolder {private static final Registry CURRENT=new Registry();}
    private static Registry registry(){return RegistryHolder.CURRENT;}
    static Members members(String kind,String id){return registry().members(kind,id);}

    private static Map<String,Object> actualProfile(Registry r,R8Product.Target target){
        Map<String,Object> feature=r.features.row(target.id);R8Product.TargetProfile declared=r.product.target(target);
        require(declared!=null,"Adopted target profile unavailable");same(declared.version(),feature.get("profile_version"),"Selected target feature profile version differs");
        same(declared.definition().get("isa"),feature.get("isa"),"Selected target ISA differs");
        same(declared.requiredFeatures(),Set.copyOf(strings(feature.get("features_required"))),"Required target baseline features differ");
        same(r.forms.sha256,feature.get("form_registry_sha256"),"Target form registry differs");
        return feature;
    }
    private static void declaredRoute(Registry r,String opcode,R8Product.Target target){
        R8Product.Route route=r.product.declaredRoute(opcode,target);
        Map<String,Object> row=r.lowerings.linked(map(route.binding(),"lowering_ref"));
        same(opcode,row.get("op_id"),"Declared lowering opcode differs");same(target.id,row.get("target"),"Declared lowering target differs");
        same(route.mode().name(),row.get("route_candidate"),"Declared lowering mode differs");
        Map<String,Object> feature=actualProfile(r,target);Set<String> selectedForms=Set.copyOf(strings(feature.get("forms")));
        // Optional fast forms are alternatives requiring later measured feature proof; never demand them for the mandatory base route.
        LinkedHashSet<String> requiredForms=new LinkedHashSet<>(strings(row.get("primitive_forms")));requiredForms.addAll(strings(row.get("helper_forms")));
        Map<String,Object> source=map(row,"form_registry_index");String isa=text(row,"isa");
        for(String id:requiredForms){
            if(!selectedForms.contains(id))throw unsupported("Declared target lacks a required baseline form for "+opcode+": "+id);
            Map<String,Object> link=Json.object(source.get(id)),form=r.forms.linked(link);
            same(isa+"/"+id,form.get("id"),"Required target form identity differs");
            require(strings(form.get("legal_targets")).contains(target.id),"Required form is not legal on its declared target");
            Map<String,Object> payload=map(form,"payload");
            // A selected target binding is the frozen feature applicability proof. The physical CPU/OS conditions are verified later.
            require(payload.get("feature_required") instanceof List<?>||payload.get("feature_requirements") instanceof List<?>
                    ||form.get("native_or_object_transition")!=null,"Selected form has no actual feature or transition contract");
        }
    }
    private static void declaredType(Registry r,String kind,R8Product.Target target){
        Map<String,Object> route=r.product.declaredTypeRoute(kind,target);
        if(route==null)throw unsupported("Type kind has no declared target route: "+kind);
        Map<String,Object> abi=r.abiTypes.linked(map(route,"abi_type_ref"));
        same(target.id,abi.get("target"),"Declared type target differs");same(kind,abi.get("kind"),"Declared type identity differs");
        actualProfile(r,target);
        // Layout/type-kind admission does not infer legality at a particular ABI boundary.
    }
    private static void declaredService(Registry r,String id,R8Product.Target target){
        Map<String,Object> s=r.services.row(id);Map<String,Object> binding=map(s,"target_binding");
        require(map(binding,"targets").containsKey(target.id),"Actual registered service has no declared target binding");
    }
    private static void declaredAbi(Registry r,String id,R8Product.Target target){
        Map<String,Object> a=r.abis.row(id);
        if(a.containsKey("target_profile")){
            if(!target.id.equals(a.get("target_profile")))throw unsupported("ABI is not declared for selected target "+target.id+": "+id);
            same(r.product.target(target).version(),a.get("target_profile_version"),"Declared ABI target profile version differs");
        }else if(!strings(a.get("target_profiles")).contains(target.id))throw unsupported("ABI is not declared for selected target "+target.id+": "+id);
        actualProfile(r,target);
    }
    private static void checkTarget(Registry r,Members members,R8Product.Target target){
        if(target==null)return; // All adopted discovery IDs remain discoverable before an actual target is selected.
        for(String op:members.opcodes())declaredRoute(r,op,target);
        for(String type:members.typeKinds())declaredType(r,type,target);
        for(String service:members.serviceIds())declaredService(r,service,target);
        for(String abi:members.abiIds())declaredAbi(r,abi,target);
    }

    static String opcodeDescription(String id){Map<String,Object> row=registry().opcodes.row(id);return "Capability "+text(row,"capability_id")+"; effects "+String.join(",",strings(row.get("effects")));}
    static String typeFamily(String kind){registry().types.line(kind);return kind;}
    static String typeDescription(String kind){return text(registry().types.row(kind),"canonical_value_shape");}
    static String serviceDescription(String id){
        Map<String,Object> row=registry().services.row(id);Map<String,Object> authority=map(row,"required_capability_scope");
        List<String> rights=new ArrayList<>();for(String key:List.of("kind","right","rights_class","additional_right"))if(authority.get(key) instanceof String value)rights.add(value);
        Object effects=row.get("actual_effects");String description=effects instanceof String t?t:String.join(",",strings(effects));
        return "Entry "+text(row,"entry_kind")+"; effects "+description+"; authority "+String.join(",",rights);
    }
    static String abiScope(String id){Map<String,Object> row=registry().abis.row(id);return text(row,row.containsKey("target_profile")?"target_profile":"kind");}

    private static void frozenFile(R8EvidenceStore store,ContentRef ref,Table table){verify(store,ref);require(table.exactFile(ref),"Frozen catalog asset identity differs: "+table.asset);}
    private static void definition(R8EvidenceStore store,ContentRef ref,Table table,String id){
        verify(store,ref);int line=table.line(id);
        if(table.exactFile(ref)||table.exactRow(ref,line))return;
        same(table.row(line),store.readJson(ref),"Actual catalog definition differs from frozen row: "+id);
    }
    private static void knownTargetProfile(R8EvidenceStore store,Registry r,Map<String,Object> selected,R8Product.Target target,Map<String,Object> exact){
        same(target.id,selected.get("id"),"Catalog target identity differs");same(r.product.target(target).version(),selected.get("version"),"Catalog target profile version differs");
        if(exact!=null)same(exact,selected,"Catalog target profile differs from actual admitted target");
        String digest=text(selected,"sha256");R8Product.TargetProfile p=r.product.target(target);
        Map<String,Object> resolved=Json.obj("target_id",target.id,"version",p.version(),"definition",p.definition(),"design_binding",p.designBinding());
        for(ContentRef occurrence:store.references())if(occurrence.present()&&digest.equals(occurrence.sha256())){
            verify(store,occurrence);Map<String,Object> actual=store.readJson(occurrence);
            if(actual.equals(resolved)||actual.equals(p.designBinding()))return;
        }
        throw invalid("Actual catalog-selected target profile occurrence is unavailable");
    }
    /** Current full discovery index, including each adopted ID and the seven-target declaration matrix. */
    static Catalog validateIndex(R8EvidenceStore store,ContentRef ref,R8Product.Target target,Map<String,Object> targetProfile){
        verify(store,ref);return validateIndex(store,ref,store.readJson(ref),target,targetProfile,true);
    }
    private static Catalog validateIndex(R8EvidenceStore store,ContentRef ref,Map<String,Object> catalog,R8Product.Target target,
                                         Map<String,Object> targetProfile,boolean currentPhase){
        Registry r=registry();R8Schema.ofAsset(MODEL).validate("PromptCapabilityIndex",catalog);
        frozenFile(store,ref(catalog,"normalized_opcode_schema_ref"),r.opcodes);frozenFile(store,ref(catalog,"type_registry_ref"),r.types);
        frozenFile(store,ref(catalog,"service_registry_ref"),r.services);frozenFile(store,ref(catalog,"abi_registry_ref"),r.abis);
        frozenFile(store,ref(catalog,"target_registry_ref"),r.targets);frozenFile(store,ref(catalog,"format_registry_ref"),r.formats);
        ContentRef card=ref(catalog,"full_card_ref");verify(store,card);same((long)r.card.length,card.sizeBytes(),"Frozen full card size differs");same(r.cardHash,card.sha256(),"Frozen full card digest differs");
        Map<String,Object> selected=map(catalog,"selected_target");
        if("KNOWN".equals(selected.get("state"))){
            Map<String,Object> value=map(selected,"value");R8Product.Target chosen=R8Product.Target.from(text(value,"id"));
            if(target!=null)same(target,chosen,"Actual selected catalog target differs");
            else if(currentPhase)throw invalid("Catalog selected a target without an admitted target context");
            knownTargetProfile(store,r,value,chosen,targetProfile);
        }else if(currentPhase&&target!=null)throw invalid("Current catalog omitted the actual admitted target");
        Map<String,Map<String,String>> reported=new TreeMap<>(),declared=new TreeMap<>();
        for(Map<String,Object> row:rows(catalog.get("rows"))){
            String op=text(row,"op_id");if(!r.opcodes.ids().contains(op))throw invalid("Catalog introduced an unknown opcode: "+op);
            Map<String,Object> canonical=r.opcodes.row(op);same(canonical.get("record_kind"),row.get("record_kind"),"Catalog record kind differs");
            same(canonical.get("capability_id"),row.get("capability_id"),"Catalog capability ID differs");
            if(currentPhase)same(opcodeDescription(op),row.get("discovery_description"),"Catalog opcode description differs from its adopted family/effects");
            Map<String,String> rawVector=new TreeMap<>(),declaredVector=new TreeMap<>();
            for(Map<String,Object> cell:rows(row.get("availability_by_target"))){
                String id=text(cell,"target_id");require(r.targetIds.contains(id),"Unknown target in discovery vector");
                R8Product.Target t=R8Product.Target.from(id);r.product.declaredRoute(op,t);
                same(Boolean.TRUE,cell.get("target_required"),"Adopted mandatory route disappeared from catalog: "+op+"/"+id);
                String observed=text(cell,"availability");require(rawVector.putIfAbsent(id,observed)==null,"Duplicate target in discovery vector");
                // The frozen row is a mandatory declared route. A construction-era product status is not a declaration denial.
                declaredVector.put(id,"UNKNOWN");
            }
            same(r.targetIds,rawVector.keySet(),"Incomplete opcode target discovery vector");
            require(reported.putIfAbsent(op,Map.copyOf(rawVector))==null,"Duplicate catalog opcode");declared.put(op,Map.copyOf(declaredVector));
        }
        same(r.opcodes.ids(),reported.keySet(),"Actual catalog opcode population differs");
        Set<String> seen=new HashSet<>();
        for(Map<String,Object> row:rows(catalog.get("type_rows"))){
            String id=text(row,"catalog_id");require(r.types.ids().contains(id)&&seen.add(id),"Unknown/duplicate type discovery ID");
            definition(store,ref(row,"definition_ref"),r.types,id);
            if(currentPhase){same(typeFamily(id),row.get("family"),"Type discovery family differs");same(typeDescription(id),row.get("discovery_description"),"Type discovery description differs");}
        }
        same(r.types.ids(),seen,"Incomplete type discovery population");seen.clear();
        for(Map<String,Object> row:rows(catalog.get("service_rows"))){
            String id=text(row,"service_id");require(r.services.ids().contains(id)&&seen.add(id),"Unknown/duplicate service discovery ID");
            Map<String,Object> canonical=r.services.row(id);same(canonical.get("entry_kind"),row.get("entry_kind"),"Service discovery entry kind differs");
            same(canonical.get("op_id"),row.get("operation_id"),"Service discovery opcode differs");definition(store,ref(row,"definition_ref"),r.services,id);
            if(currentPhase)same(serviceDescription(id),row.get("description"),"Service discovery description differs");
        }
        same(r.services.ids(),seen,"Incomplete service discovery population");seen.clear();
        for(Map<String,Object> row:rows(catalog.get("abi_rows"))){
            String id=text(row,"abi_id");require(r.abis.ids().contains(id)&&seen.add(id),"Unknown/duplicate ABI discovery ID");
            definition(store,ref(row,"definition_ref"),r.abis,id);same(abiScope(id),row.get("target_or_private"),"ABI target or private/service scope differs");
        }
        same(r.abis.ids(),seen,"Incomplete ABI discovery population");
        return new Catalog(ref,declared,reported,catalog);
    }

    static void checkDeclaredCapability(R8EvidenceStore store,ContentRef catalogRef,String catalogKind,String catalogId,R8Product.Target target){
        verify(store,catalogRef);Registry r=registry();List<Table> tables=r.claimTables(catalogKind);Members members=r.members(catalogKind,catalogId);
        for(Table table:tables)if(table.exactFile(catalogRef)){
            boolean contained=false;
            for(String rowId:table.ids())if(r.includes(table,table.row(rowId),catalogKind,catalogId)){contained=true;break;}
            if(!contained)throw unsupported("Claimed capability is absent from its exact adopted registry: "+catalogId);
            checkTarget(r,members,target);return;
        }
        for(Table table:tables)for(String id:table.ids())if(table.exactRow(catalogRef,table.line(id))){
            if(!r.includes(table,table.row(id),catalogKind,catalogId))throw unsupported("Claimed capability differs from its exact adopted source row: "+catalogId);
            checkTarget(r,members,target);return;
        }
        Map<String,Object> actual=store.readJson(catalogRef);
        if("AIC.PromptCapabilityIndex/2".equals(actual.get("schema"))){
            // A complete earlier raw discovery index remains valid evidence when the target later becomes confirmed.
            validateIndex(store,catalogRef,actual,target,null,false);checkTarget(r,members,target);return;
        }
        for(Table table:tables)for(String id:table.ids())if(table.row(id).equals(actual)){
            if(!r.includes(table,actual,catalogKind,catalogId))throw unsupported("Claimed capability differs from the actual adopted catalog definition: "+catalogId);
            checkTarget(r,members,target);return;
        }
        throw invalid("Capability claim catalog is not an actual adopted source registry, definition, or current complete discovery index");
    }
}
