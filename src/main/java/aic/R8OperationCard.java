package aic;

import aic.R8EvidenceStore.ContentRef;
import java.util.*;

/** D04 full immutable format-specific operation card, generated from the adopted descriptor registry. */
final class R8OperationCard {
    static final String GENERATOR_VERSION="AIC.CardGenerator.1";
    private static final String DESCRIPTORS="DP04_CodecDefinitionTable.jsonl",RECORD_SLOTS="DP04_RecordSlots.jsonl",
            OPCODE_SLOTS="DP04_OpcodeSlots.jsonl",PROJECTION="DP04_CardProjection.design.jsonl",
            OPCODES="OpcodeSchema.normalized.jsonl",TYPES="TypeSchema.concrete.jsonl",VALIDATORS="DP05_FinalOpcodeValidationRows.jsonl",
            TARGETS="DP24_FinalTargetRegistry.jsonl",CAPABILITIES="DP24_FinalCapabilityBindings.jsonl",FORMATS="DP24_FinalFormatRegistry.jsonl",
            SERVICES="DP10_FinalServiceRegistry.jsonl",ABIS="DP09_FinalWireABIBindings.jsonl",SEMANTIC="DP05_FinalSemanticProfile.json",
            GENERATOR="DP04_GenerationContract.jsonl",CODEC_CONTRACT="DP04_FinalCodecContract.jsonl",TRAPS="DP04_TrapConditionCrosswalk.jsonl";
    private static final long REFERENCE_MAX_BYTES=16_777_216L;
    private R8OperationCard(){}

    static final class Card {
        private final R8Product.Format format;private final byte[] bytes;private final String digest;
        private final Map<String,Object> formatProfile,semanticProfile;
        private Card(R8Product.Format format,byte[] bytes,Map<String,Object> formatProfile,Map<String,Object> semanticProfile){
            this.format=format;this.bytes=bytes.clone();digest=Archive.sha256(bytes);this.formatProfile=Map.copyOf(formatProfile);this.semanticProfile=Map.copyOf(semanticProfile);
        }
        R8Product.Format format(){return format;} byte[] bytes(){return bytes.clone();} long sizeBytes(){return bytes.length;} String sha256(){return digest;}
        Map<String,Object> formatProfile(){return formatProfile;} Map<String,Object> semanticProfile(){return semanticProfile;}
        ContentRef retain(R8EvidenceStore store,String artifactId){
            ContentRef actual=store.putBytes(artifactId,"application/json",bytes());store.verifyPresent(actual);
            same(sizeBytes(),actual.sizeBytes(),"Stored full card extent differs");same(sha256(),actual.sha256(),"Stored full card bytes differ");return actual;
        }
    }
    private static AicException invalid(String message){return new AicException("E_SCHEMA",message);}
    private static void require(boolean condition,String message){if(!condition)throw invalid(message);}
    private static void same(Object expected,Object actual,String message){require(Objects.equals(expected,actual),message);}
    private static String text(Map<String,Object> row,String key){return Json.text(row.get(key));}
    private static Map<String,Object> map(Map<String,Object> row,String key){return Json.object(row.get(key));}
    private static List<String> strings(Object value){return Json.array(value).stream().map(Json::text).toList();}
    private static List<Map<String,Object>> rows(Object value){return Json.array(value).stream().map(Json::object).toList();}
    private static NavigableMap<String,Map<String,Object>> index(R8Product product,String asset,String id,int count){
        NavigableMap<String,Map<String,Object>> result=new TreeMap<>();
        for(Map<String,Object> row:product.linesAsset(asset))require(result.putIfAbsent(text(row,id),row)==null,"Duplicate frozen card source ID in "+asset);
        same(count,result.size(),"Frozen card source population differs: "+asset);return result;
    }
    private static Map<String,Object> asset(R8Product product,String path){
        byte[] bytes=product.asset(path);return Json.obj("path",path,"sha256",Archive.sha256(bytes),"size_bytes",Integer.toString(bytes.length));
    }
    private static Map<String,Object> profile(String id,String version,String digest){return Json.obj("id",id,"version",version,"sha256",digest);}
    private static String localPath(String path){return path.startsWith("docs/r8-design/")?path.substring("docs/r8-design/".length()):path;}

    private static final class Sources {
        final R8Product product=R8Product.current();final R8CodecRegistry registry=R8CodecRegistry.current();
        final NavigableMap<String,Map<String,Object>> descriptors=index(product,DESCRIPTORS,"definition_id",469),records=index(product,RECORD_SLOTS,"record",16),
                slots=index(product,OPCODE_SLOTS,"op_id",349),projection=index(product,PROJECTION,"op_id",349),opcodes=index(product,OPCODES,"op_id",349),
                validators=index(product,VALIDATORS,"op_id",349),types=index(product,TYPES,"kind",20),targets=index(product,TARGETS,"id",7),
                capabilities=index(product,CAPABILITIES,"id",331),formats=index(product,FORMATS,"id",2),services=index(product,SERVICES,"service_id",59),
                abis=index(product,ABIS,"wire_abi_id",9);
        final Map<String,Object> semantic=product.objectAsset(SEMANTIC);
        Sources(){
            same(registry.definitions().keySet(),descriptors.keySet(),"Actual codec registry differs from full card definitions");
            same(registry.operations().keySet(),opcodes.keySet(),"Actual codec operation registry differs from normalized rows");
            same(product.opcodeIds(),opcodes.keySet(),"Adopted opcode population differs");same(opcodes.keySet(),slots.keySet(),"Opcode slot population differs");
            same(opcodes.keySet(),projection.keySet(),"Card projection population differs");same(opcodes.keySet(),validators.keySet(),"Semantic validator population differs");
            same(product.capabilities().keySet(),capabilities.keySet(),"Adopted capability population differs");
            same(R8Product.SEMANTIC_VERSION,semantic.get("version"),"Common semantic version differs");
        }
        List<Map<String,Object>> sourceAssets(R8SymbolJson.Checkpoint checkpoint){
            TreeSet<String> names=new TreeSet<>(List.of(DESCRIPTORS,RECORD_SLOTS,OPCODE_SLOTS,PROJECTION,OPCODES,TYPES,VALIDATORS,TARGETS,CAPABILITIES,
                    FORMATS,SERVICES,ABIS,SEMANTIC,GENERATOR,CODEC_CONTRACT,TRAPS,"DP01_ProfileRegistry.json","DP04_FinalProjectionAudit.json",
                    "DP03_FinalScopedAtomRegistry.jsonl","DP03_FinalScopedGraphContract.jsonl","DP03_FinalScopedMeaningContract.jsonl","DP03_FinalMeaningCardEncoding.jsonl"));
            // Both profile rows bind their exact format grammar. Domain rule sources are bound by the common semantic profile.
            for(Map<String,Object> format:formats.values())names.add(localPath(text(map(format,"schema"),"path")));
            Map<String,String> declared=new TreeMap<>();
            for(Map<String,Object> rule:rows(semantic.get("rule_refs"))){String name=localPath(text(rule,"path"));names.add(name);declared.put(name,text(rule,"sha256"));}
            List<Map<String,Object>> assets=new ArrayList<>();
            for(String name:names){checkpoint.check();Map<String,Object> actual=asset(product,name);if(declared.containsKey(name))same(declared.get(name),actual.get("sha256"),"Common semantic rule source differs: "+name);assets.add(actual);}
            return List.copyOf(assets);
        }
    }

    /** Independent of any request: examples exercise the closed descriptor shape, not a semantic result. */
    private static final class NoFiniteExample extends RuntimeException {}
    private static Object sample(Sources source,R8CodecRegistry.Descriptor descriptor,R8Product.Format format,int seed,
                                 Set<String> active,R8SymbolJson.Checkpoint checkpoint){
        checkpoint.check();
        if(descriptor instanceof R8CodecRegistry.Ref ref){
            String id=ref.definition();if(!active.add(id))throw new NoFiniteExample();
            try{return sample(source,source.registry.definition(id),format,seed,active,checkpoint);}
            finally{active.remove(id);}
        }
        if(descriptor instanceof R8CodecRegistry.Primitive primitive)return switch(primitive.id()){
            case "Id" -> "example"+seed;
            case "UDec","SDec" -> Integer.toString(seed);
            case "PosDec" -> Long.toString((long)seed+1);
            case "Bool" -> seed%2==1;
            case "Text" -> "example"+seed;
            case "Hash" -> "0".repeat(64);
            case "Base64" -> "";
            case "F32Bits" -> "00000000";
            case "F64Bits" -> "0000000000000000";
            default -> throw invalid("No generic lexical example for frozen primitive "+primitive.id());
        };
        if(descriptor instanceof R8CodecRegistry.Constant constant)return constant.value();
        if(descriptor instanceof R8CodecRegistry.FormatConstant constant)return constant.forFormat(format);
        if(descriptor instanceof R8CodecRegistry.EnumValue enumeration)return enumeration.values().get(seed%enumeration.values().size());
        if(descriptor instanceof R8CodecRegistry.RecordDef record){
            Map<String,Object> named=new LinkedHashMap<>();List<Object> positional=new ArrayList<>();
            for(R8CodecRegistry.Field field:record.fields()){
                Object value=record.id().equals("Root")&&field.name().equals("semantic_version")?R8Product.SEMANTIC_VERSION:
                        sample(source,field.codec(),format,seed,active,checkpoint);
                named.put(field.name(),value);positional.add(value);
            }
            return format.wireName.equals("AIC")?named:positional;
        }
        if(descriptor instanceof R8CodecRegistry.Slots slots){
            List<Object> values=new ArrayList<>();for(R8CodecRegistry.Descriptor item:slots.slots())values.add(sample(source,item,format,seed,active,checkpoint));return values;
        }
        if(descriptor instanceof R8CodecRegistry.ListDef list){
            List<Object> values=new ArrayList<>();Set<Object> unique=new HashSet<>();
            for(int i=0;i<list.min();i++){
                Object item=sample(source,list.item(),format,list.unique()?Math.addExact(seed,i):seed,active,checkpoint);
                if(list.unique()&&!unique.add(item))throw new NoFiniteExample();values.add(item);
            }
            return values;
        }
        if(descriptor instanceof R8CodecRegistry.Union union){
            int count=union.alternatives().size();
            for(int i=0;i<count;i++)try{return sample(source,union.alternatives().get((seed+i)%count),format,seed,active,checkpoint);}
            catch(NoFiniteExample recursive){/* choose the next finite structural example, not another accepted grammar */}
            throw new NoFiniteExample();
        }
        throw invalid("Unsupported frozen descriptor during generic example generation: "+descriptor.id());
    }

    private static List<Map<String,Object>> targetDeclaration(R8Product.Capability capability){
        List<Map<String,Object>> result=new ArrayList<>();
        for(R8Product.Target target:Arrays.stream(R8Product.Target.values()).sorted(Comparator.comparing(t->t.id)).toList()){
            if(capability.typeKind()!=null){
                Map<String,Object> type=capability.typeRoutes().get(target);require(type!=null,"Required type target route unavailable");
                result.add(Json.obj("target_id",target.id,"declared_required",capability.mandatory(),"abi_type_binding",type.get("abi_type_ref"),
                        "runtime_availability","UNKNOWN","construction_snapshot",Json.obj("implementation",type.get("implementation_status"),"product_support",type.get("product_support"))));
            }else{
                Map<String,R8Product.Route> routes=capability.routes().get(target);require(routes!=null,"Required operation target route unavailable");
                List<Map<String,Object>> selected=new ArrayList<>();
                for(String op:capability.opcodes().stream().sorted().toList()){
                    R8Product.Route route=routes.get(op);require(route!=null,"Required operation target route unavailable");
                    selected.add(Json.obj("op_id",op,"design_mode",route.mode().name(),"lowering_ref",route.binding().get("lowering_ref"),
                            "runtime_availability","UNKNOWN","construction_snapshot",Json.obj("implementation",route.binding().get("implementation_status"),"product_support",route.binding().get("product_support"))));
                }
                result.add(Json.obj("target_id",target.id,"declared_required",capability.mandatory(),"operations",selected));
            }
        }
        return List.copyOf(result);
    }

    private static List<Map<String,Object>> opcodeDeclaration(Sources source,String opcode,String capabilityId){
        R8Product.Capability capability=source.product.capabilities().get(capabilityId);
        require(capability!=null&&capability.opcodes().contains(opcode)&&capability.mandatory(),"Opcode is absent from its adopted mandatory capability");
        List<Map<String,Object>> result=new ArrayList<>();
        for(R8Product.Target target:Arrays.stream(R8Product.Target.values()).sorted(Comparator.comparing(t->t.id)).toList()){
            R8Product.Route route=source.product.declaredRoute(opcode,target);
            result.add(Json.obj("target_id",target.id,"declared_required",true,"design_mode",route.mode().name(),"lowering_ref",route.binding().get("lowering_ref"),
                    "runtime_availability","UNKNOWN","construction_snapshot",Json.obj("implementation",route.binding().get("implementation_status"),"product_support",route.binding().get("product_support"))));
        }
        return List.copyOf(result);
    }
    private static Map<String,Object> example(Sources source,String id,R8Product.Format format,R8Schema schema,R8SymbolJson.Checkpoint checkpoint){
        Set<String> active=new HashSet<>();active.add(id);Object value;
        try{value=sample(source,source.registry.definition(id),format,0,active,checkpoint);}
        catch(NoFiniteExample failure){throw invalid("No finite generic structural example for frozen definition: "+id);}
        // Structural validity of the generated documentation is part of the card producer, not a semantic or quality assertion.
        schema.validate(id,value);
        return Json.obj("kind","GENERIC_SYNTAX_ONLY","value",value,"semantic_validation","NOT_RUN","authorization","NOT_APPLICABLE","native_execution","NOT_RUN");
    }

    static Card generate(R8Product.Format format,long maximumBytes,R8SymbolJson.Checkpoint checkpoint){
        Objects.requireNonNull(format);Objects.requireNonNull(checkpoint);
        if(maximumBytes<1||maximumBytes>REFERENCE_MAX_BYTES)throw new AicException("E_LIMIT","Invalid admitted complete card extent");
        checkpoint.check();Sources source=new Sources();Map<String,Object> formatRow=source.formats.get(format.id);
        require(formatRow!=null,"Actual frozen format card profile unavailable");same(format.wireName,formatRow.get("wire_format"),"Card format name differs");
        same(format.wireVersion,formatRow.get("wire_version"),"Card format version differs");
        String schemaPath=localPath(text(map(formatRow,"schema"),"path"));Map<String,Object> schemaAsset=asset(source.product,schemaPath);
        same(map(formatRow,"schema").get("sha256"),schemaAsset.get("sha256"),"Selected frozen grammar digest differs");
        Map<String,Object> formatProfile=profile(format.id,format.wireVersion,Archive.sha256(source.product.exactRowAsset(FORMATS,"id",format.id)));
        Map<String,Object> semanticAsset=asset(source.product,SEMANTIC),semanticProfile=profile(text(source.semantic,"id"),text(source.semantic,"version"),text(semanticAsset,"sha256"));
        Map<String,Object> declaredSemantic=map(formatRow,"semantic_profile");same(semanticProfile.get("id"),declaredSemantic.get("id"),"Card common semantic ID differs");
        same(semanticProfile.get("version"),declaredSemantic.get("version"),"Card common semantic revision differs");
        same(semanticProfile.get("sha256"),map(declaredSemantic,"asset").get("sha256"),"Card common semantic digest differs");
        for(var binding:Map.of("single_codec_descriptor",DESCRIPTORS,"opcode_slots",OPCODE_SLOTS,"meaning_card_projection",PROJECTION,"generator_contract",GENERATOR).entrySet()){
            Map<String,Object> exact=asset(source.product,binding.getValue()),declared=map(formatRow,binding.getKey());
            same(binding.getValue(),localPath(text(declared,"path")),"Format card source path differs");same(exact.get("sha256"),declared.get("sha256"),"Format card source digest differs");
        }
        R8Schema grammar=R8Schema.ofAsset(schemaPath);List<Map<String,Object>> definitions=new ArrayList<>();
        for(var entry:source.descriptors.entrySet()){
            checkpoint.check();String id=entry.getKey();Map<String,Object> raw=entry.getValue();R8CodecRegistry.Descriptor descriptor=source.registry.definition(id);
            definitions.add(Json.obj("definition_id",id,"descriptor",raw.get("descriptor"),"domain_typing",raw.get("domain_typing"),"policy",raw.get("policy"),
                    "selected_wire_schema",R8CodecRegistry.schema(descriptor,format),"syntax_example",example(source,id,format,grammar,checkpoint)));
        }
        List<Map<String,Object>> operations=new ArrayList<>();List<String> runtime=new ArrayList<>(),otherSurfaces=new ArrayList<>();
        for(var entry:source.opcodes.entrySet()){
            checkpoint.check();String op=entry.getKey();Map<String,Object> normalized=entry.getValue(),slot=source.slots.get(op),card=source.projection.get(op),validator=source.validators.get(op);
            String capability=text(normalized,"capability_id"),kind=text(normalized,"record_kind");
            for(Map<String,Object> row:List.of(slot,card,validator)){
                same(op,row.get("op_id"),"Operation source ID differs");same(capability,row.get("capability_id"),"Operation capability binding differs");same(kind,row.get("record_kind"),"Operation record kind differs");
            }
            same(slot.get("operand_slots"),card.get("operands"),"Operation operand card projection differs");same(slot.get("attribute_slots"),card.get("attrs"),"Operation attribute card projection differs");
            same(normalized.get("result_type_rule"),slot.get("result_type_rule"),"Operation result codec differs");same(slot.get("result_type_rule"),card.get("result"),"Operation result card differs");
            same(normalized.get("effects"),card.get("effects"),"Operation effects projection differs");same(normalized.get("trap_conditions"),card.get("trap_conditions"),"Operation trap projection differs");
            same(slot.get("validator_ref"),validator.get("validator_id"),"Operation semantic validator binding differs");same(card.get("validator"),validator.get("validator_id"),"Operation card validator differs");
            boolean executableSurface=Boolean.TRUE.equals(slot.get("wire_opcode_surface_eligible"));same(executableSurface,normalized.get("wire_opcode_surface_eligible"),"Operation surface kind differs");
            if(executableSurface)runtime.add(op);else otherSurfaces.add(op);
            String surface=Json.text(executableSurface?slot.get("definition_ref"):slot.get("surface_ref"));same(surface,card.get("surface"),"Operation grammar surface differs");
            R8CodecRegistry.Operation binding=source.registry.operation(op);same(executableSurface,binding.wireOpcode(),"Actual application codec surface differs");
            require(source.registry.definitions().containsKey(binding.definitionId()),"Operation grammar definition unavailable: "+binding.definitionId());
            if(executableSurface)same(surface,binding.definitionId(),"Actual application opcode definition differs");
            operations.add(Json.obj("op_id",op,"capability_id",capability,"record_kind",kind,"wire_opcode_surface",executableSurface,
                    "declared_surface",surface,"surface_definition_id",binding.definitionId(),"declaration_binding",binding.declarationBinding(),"discovery_description",R8RequestCapabilities.opcodeDescription(op),
                    "target_declarations",opcodeDeclaration(source,op,capability),
                    "frozen_contracts",Json.obj("normalized_opcode",normalized,"opcode_slots",slot,"card_projection",card,"semantic_validator",validator)));
        }
        same(339,runtime.size(),"Actual instruction and terminator population differs");same(10,otherSurfaces.size(),"Actual declaration/constant/phi/lifecycle population differs");
        List<Map<String,Object>> types=new ArrayList<>();for(var entry:source.types.entrySet()){
            checkpoint.check();String kind=entry.getKey(),definitionId="TypeDecl_"+kind;require(source.registry.definitions().containsKey(definitionId),"Closed type declaration descriptor unavailable: "+kind);
            R8Product.Capability capability=source.product.capabilities().values().stream().filter(c->kind.equals(c.typeKind())).findFirst().orElseThrow(()->invalid("Mandatory type capability absent"));
            types.add(Json.obj("kind",kind,"definition_id",definitionId,"discovery_description",R8RequestCapabilities.typeDescription(kind),
                    "frozen_type",entry.getValue(),"target_declarations",targetDeclaration(capability)));
        }
        List<Map<String,Object>> capabilities=new ArrayList<>();for(var entry:source.capabilities.entrySet()){
            checkpoint.check();R8Product.Capability actual=source.product.capabilities().get(entry.getKey());require(actual!=null&&actual.mandatory(),"Adopted capability population changed");
            capabilities.add(Json.obj("id",actual.id(),"mandatory",actual.mandatory(),"type_kind",actual.typeKind(),"member_opcode_ids",actual.opcodes().stream().sorted().toList(),
                    "target_declarations",targetDeclaration(actual),"frozen_capability",entry.getValue()));
        }
        List<Map<String,Object>> services=new ArrayList<>();for(var entry:source.services.entrySet()){
            checkpoint.check();Map<String,Object> row=entry.getValue();String op=text(row,"op_id");require(source.opcodes.containsKey(op),"Service points outside adopted opcode population");
            services.add(Json.obj("service_id",entry.getKey(),"entry_kind",row.get("entry_kind"),"operation_id",op,
                    "discovery_description",R8RequestCapabilities.serviceDescription(entry.getKey()),"frozen_service",row,"runtime_availability","UNKNOWN"));
        }
        List<Map<String,Object>> abis=new ArrayList<>();for(var entry:source.abis.entrySet()){
            checkpoint.check();abis.add(Json.obj("abi_id",entry.getKey(),"target_or_private",R8RequestCapabilities.abiScope(entry.getKey()),"frozen_abi",entry.getValue(),"runtime_witness","UNKNOWN"));
        }
        List<Map<String,Object>> targets=new ArrayList<>();for(R8Product.Target target:Arrays.stream(R8Product.Target.values()).sorted(Comparator.comparing(t->t.id)).toList()){
            R8Product.TargetProfile actual=source.product.target(target);same(source.targets.get(target.id),actual.designBinding(),"Target card profile differs");
            targets.add(Json.obj("id",target.id,"version",actual.version(),"definition",actual.definition(),"frozen_target",actual.designBinding(),"native_witness","UNKNOWN"));
        }
        Map<String,Object> header=Json.obj("generator_version",GENERATOR_VERSION,"format",format.wireName,"version",format.wireVersion,"format_profile",formatProfile,
                "semantic_profile",semanticProfile,"selected_schema",schemaAsset,"writer_policy","UTF8_ASCII_KEYS_CONTROL_ESCAPES_ONE_FINAL_LF",
                "wire_syntax",format==R8Product.Format.CANONICAL?"NAMED_RECORD_FIELDS":"ORDERED_RECORD_SLOTS",
                "source_assets",source.sourceAssets(checkpoint),"design_handoff_sha256",R8Product.HANDOFF_SHA256,
                "population",Json.obj("definitions","469","record_slots","16","operations","349","runtime_opcode_surfaces","339","other_surfaces","10",
                        "types","20","capabilities","331","services","59","abis","9","targets","7","formats","2"),
                "availability_rule","All declared mandatory routes are retained. Runtime capability, host/SDK availability, authority and quality require their own actual evidence. Frozen construction snapshots are historical design data.",
                "example_rule","Only generic descriptor-derived structural examples. No request expected values, actual authority, validated typed IR, execution or quality assertion.",
                "model_disclosure_rule","Full card is a versioned resource. D03 admits only exact complete discovery plus applicable semantic dependency closure; no full-card token-fit claim.");
        List<Map<String,Object>> formatRows=new ArrayList<>();for(R8Product.Format f:R8Product.Format.values())formatRows.add(source.formats.get(f.id));
        Map<String,Object> document=Json.obj("schema","AIC.OperationCard/1","header",header,"types",types,"records",definitions,
                "record_slots",List.copyOf(source.records.values()),"operations",operations,"runtime_opcode_ids",runtime,"declaration_and_other_surface_ids",otherSurfaces,
                "capabilities",capabilities,"services",services,"abis",abis,"targets",targets,"formats",formatRows,"trap_crosswalk",source.product.linesAsset(TRAPS));
        byte[] bytes=Json.canonicalMetadataBytes(document,maximumBytes,128,checkpoint::check);
        return new Card(format,bytes,formatProfile,semanticProfile);
    }
    /** Compare an actual retained occurrence to the deterministic selected-format card bytes. */
    static Card verify(R8EvidenceStore store,ContentRef actual,R8Product.Format format,long maximumBytes,R8SymbolJson.Checkpoint checkpoint){
        require(actual!=null&&actual.present(),"Actual full card artifact unavailable");store.verifyPresent(actual);
        Card expected=generate(format,maximumBytes,checkpoint);same(expected.sha256(),actual.sha256(),"Actual full card digest differs");
        same(expected.sizeBytes(),actual.sizeBytes(),"Actual full card extent differs");same("application/json",actual.mediaType(),"Actual full card media type differs");return expected;
    }
}
