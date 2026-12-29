package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8NativeHelperPlans.FrameShape;
import aic.R8NativeHelperPlans.PieceShape;
import aic.R8NativeServiceConstruction.Context;
import aic.R8NativeServiceLowering.SelectedRecipe;
import aic.R8TypedCore.Type;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.*;

/** Exact adopted D15 terminal directory, receipt and compiler-private ValueFrame geometry. */
final class R8NativeServiceTerminalGeometry {
    static final String ASSET="DP15_ServiceTerminalTransportSupplement.json";
    private R8NativeServiceTerminalGeometry(){}
    record Field(String name,long offset,int width){}
    record Layout(String name,long bytes,long stride,Map<String,Field> fields){
        Layout {fields=Collections.unmodifiableMap(new LinkedHashMap<>(fields));}
        long offset(String name){Field field=fields.get(name);if(field==null)throw invalid("Missing adopted terminal field "+this.name+"/"+name);return field.offset();}
        List<String> names(){return List.copyOf(fields.keySet());}
    }
    record Decoded(Layout layout,Map<String,BigInteger> words){
        Decoded{words=Collections.unmodifiableMap(new LinkedHashMap<>(words));}
        BigInteger word(String name){BigInteger value=words.get(name);if(value==null)throw invalid("Missing observed terminal word "+name);return value;}
        Map<String,Object> wire(){Map<String,Object> result=new LinkedHashMap<>();words.forEach((name,value)->result.put(name,value.toString()));return result;}
    }
    record Profile(int code,String name,List<String> services,Map<String,Object> definition){
        Profile{services=List.copyOf(services);definition=Map.copyOf(definition);}
    }
    record CountUnit(int code,String name,String rule){}
    record Projection(FrameShape frame,String selectedType,List<String> payloadPath,List<Map<String,Object>> pieces){
        Projection{payloadPath=List.copyOf(payloadPath);pieces=List.copyOf(pieces);}
        boolean present(){return frame!=null;}
        int words(){return pieces.size();}
        Map<String,Object> wire(){return Json.obj("type_id",selectedType,"payload_path",payloadPath,"frame_ref",frame==null?ContentRef.notCreated("No declared typed payload").wire():frame.ref().wire(),"piece_map",pieces);}
    }
    record Prepared(Context context,SelectedRecipe recipe,Profile profile,CountUnit countUnit,ContentRef countSpecialization,
                    FrameShape request,FrameShape control,FrameShape evidence,Projection error,Projection normal,Projection partial,
                    List<String> evidenceWords,Map<String,Integer> wordIndices,int detailWords,int vectorLanes,int vectorWords,ContentRef reference){
        Prepared{evidenceWords=List.copyOf(evidenceWords);wordIndices=Map.copyOf(wordIndices);}
        int word(String name){Integer index=wordIndices.get(name);if(index==null)throw invalid("Actual terminal frame lacks word "+name);return index;}
    }
    private static final class Contract {
        final Map<String,Layout> layouts;final Map<String,List<String>> frames;final Map<String,Profile> profiles;final Map<String,CountUnit> units;
        final Map<String,Long> phases,roles;
        Contract(){
            Map<String,Object> adopted=R8Product.current().objectAsset(ASSET);
            require("ADOPTED_CONSTRUCTION_CORRECTION".equals(adopted.get("state")),"Native terminal transport supplement lacks actual adopted pin");
            Map<String,Object> c=Json.object(adopted.get("correction")),lookup=Json.object(c.get("protected_lookup")),geometry=Json.object(lookup.get("geometry"));
            Map<String,Layout> l=new LinkedHashMap<>();for(var item:Map.of("directory",160L,"provider_row",312L,"ticket_row",272L,"role_backing",160L,"receipt_binding_row",168L).entrySet()){
                Map<String,Object> raw=Json.object(geometry.get(item.getKey()));long bytes=number(raw.get("bytes")),stride=raw.get("stride_bytes")==null?bytes:number(raw.get("stride_bytes"));require(bytes==item.getValue()&&number(raw.get("alignment"))==8&&stride>=bytes,"Adopted terminal registry geometry differs");l.put(item.getKey(),new Layout(item.getKey(),bytes,stride,fields(raw,0,bytes)));
            }
            Layout ticket=l.get("ticket_row"),role=l.get("role_backing");Map<String,Object> ticketDoc=Json.object(geometry.get("ticket_row"));
            require(ticket.stride()==1872&&number(ticketDoc.get("role_count"))==10&&number(ticketDoc.get("role_stride_bytes"))==role.bytes()&&number(ticketDoc.get("role_offset_bytes"))==ticket.bytes()&&Math.addExact(ticket.bytes(),Math.multiplyExact(10,role.bytes()))==ticket.stride(),"Adopted terminal ticket role geometry differs");
            layouts=Map.copyOf(l);Map<String,Object> frame=Json.object(c.get("frame_geometry"));Map<String,List<String>> f=new LinkedHashMap<>();
            for(var item:Map.of("request_frame",22L,"control_frame",46L,"evidence_frame",69L).entrySet()){Map<String,Object> raw=Json.object(frame.get(item.getKey()));long words=item.getKey().equals("evidence_frame")?number(raw.get("common_words")):number(raw.get("word_count"));require(words==item.getValue(),"Adopted terminal frame word population differs");f.put(item.getKey(),List.copyOf(fields(raw,64,Math.multiplyExact(words,8)).keySet()));}
            frames=Map.copyOf(f);Map<String,Profile> p=new LinkedHashMap<>();Set<Integer> profileIds=new HashSet<>();
            for(Object entry:Json.array(Json.object(c.get("detail_profiles")).get("profiles"))){Map<String,Object> row=Json.object(entry);int id=Math.toIntExact(number(row.get("code")));require(profileIds.add(id),"Duplicate adopted terminal detail profile");List<String> services=Json.array(row.get("service_ids")).stream().map(Json::text).toList();Profile value=new Profile(id,Json.text(row.get("id")),services,row);for(String service:services)require(p.putIfAbsent(service,value)==null,"Duplicate adopted service detail profile");}
            Map<String,CountUnit> u=new LinkedHashMap<>();Set<Integer> unitIds=new HashSet<>();
            for(Object entry:Json.array(Json.object(c.get("count_unit_contract")).get("groups"))){Map<String,Object> row=Json.object(entry);int id=Math.toIntExact(number(row.get("code")));require(unitIds.add(id),"Duplicate adopted terminal count unit");CountUnit value=new CountUnit(id,Json.text(row.get("unit")),Json.text(row.get("rule")));for(Object service:Json.array(row.get("service_ids")))require(u.putIfAbsent(Json.text(service),value)==null,"Duplicate adopted service count unit");}
            Set<String> recipes=new HashSet<>();for(Map<String,Object> row:R8Product.current().linesAsset("DP15_FinalStandardServicePlanBindingsRecipes.jsonl"))require(recipes.add(Json.text(row.get("service_id"))),"Duplicate adopted native service recipe");
            require(recipes.size()==59&&recipes.equals(p.keySet())&&recipes.equals(u.keySet()),"Adopted terminal service/count coverage differs");profiles=Map.copyOf(p);units=Map.copyOf(u);
            phases=reverse(Json.object(c.get("phase_codes")));
            Map<String,Long> existing=reverse(Json.object(lookup.get("receipt_role_codes")));
            Map<String,Object> clarified=R8Product.current().objectAsset("DP15_ServiceTerminalReceiptRolesSupplement.json");
            require("ADOPTED_CONSTRUCTION_CORRECTION".equals(clarified.get("state"))&&existing.size()==24,"Actual original terminal receipt role population differs");
            Map<String,Long> added=reverse(Json.object(Json.object(clarified.get("correction")).get("additional_receipt_role_codes")));
            require(added.equals(Map.of("CONSUMER_CLAIM",25L,"PUBLICATION_INTENT",26L,"TICKET_RETIREMENT",27L)),"Actual terminal receipt role extension differs");
            Map<String,Long> combined=new LinkedHashMap<>(existing);
            added.forEach((key,value)->require(!combined.containsValue(value)&&combined.putIfAbsent(key,value)==null,"Duplicate adopted terminal receipt role"));
            roles=Map.copyOf(combined);
        }
        private static Map<String,Field> fields(Map<String,Object> source,long base,long bytes){
            Map<String,Field> result=new LinkedHashMap<>();long expected=base;for(Object raw:Json.array(source.get("fields"))){Map<String,Object> value=Json.object(raw);String name=Json.text(value.get("name"));long offset=number(value.get("offset_bytes"));int width=Math.toIntExact(number(value.get("width_bytes")));require(width==8&&offset==expected&&"u64".equals(value.get("type"))&&result.putIfAbsent(name,new Field(name,offset,width))==null,"Adopted terminal word layout has a gap, width or duplicate");expected=Math.addExact(expected,width);}
            require(expected==Math.addExact(base,bytes),"Adopted terminal word layout extent differs");return result;
        }
        private static Map<String,Long> reverse(Map<String,Object> row){Map<String,Long> result=new LinkedHashMap<>();row.forEach((code,name)->require(result.putIfAbsent(Json.text(name),Long.parseLong(code))==null,"Duplicate adopted terminal enum"));return Map.copyOf(result);}
    }
    private static final class Pin{static final Contract ACTUAL=new Contract();}
    private static Contract contract(){return Pin.ACTUAL;}
    static Layout layout(String name){Layout actual=contract().layouts.get(name);if(actual==null)throw invalid("Unknown adopted terminal geometry "+name);return actual;}
    static long phase(String name){Long code=contract().phases.get(name);if(code==null)throw invalid("Unknown adopted terminal phase "+name);return code;}
    static boolean validReceiptRole(long code){return contract().roles.containsValue(code);}
    static long receiptRole(String name){Long code=contract().roles.get(name);if(code==null)throw invalid("Unknown adopted terminal receipt role "+name);return code;}
    static Profile profile(String service){Profile value=contract().profiles.get(service);if(value==null)throw invalid("No adopted terminal profile for "+service);return value;}
    static CountUnit countUnit(String service){CountUnit value=contract().units.get(service);if(value==null)throw invalid("No adopted terminal count unit for "+service);return value;}
    static Decoded decodeReceiptBinding(byte[] exact){return decode(layout("receipt_binding_row"),exact);}
    static Decoded decode(Layout layout,byte[] exact){
        require(exact.length==layout.bytes(),"Actual terminal record byte extent differs");ByteBuffer raw=ByteBuffer.wrap(exact).order(ByteOrder.LITTLE_ENDIAN);Map<String,BigInteger> values=new LinkedHashMap<>();
        for(Field field:layout.fields().values())values.put(field.name(),new BigInteger(Long.toUnsignedString(raw.getLong(Math.toIntExact(field.offset())))));return new Decoded(layout,values);
    }
    private static List<String> frameWords(String role){List<String> words=contract().frames.get(role);if(words==null)throw invalid("Unknown adopted terminal frame role");return words;}
    static Prepared compile(Context c,SelectedRecipe recipe,ContentRef adoptedCountSpecialization,String artifact){
        c.checkpoint().check();String service=recipe.serviceId();Profile profile=profile(service);CountUnit count=countUnit(service);
        require(profile.code()!=0&&recipe.target()==c.grant().target()&&service.equals(c.binding().serviceId()),"Terminal frame must bind the selected actual effect service, not dispatcher");
        if(adoptedCountSpecialization!=null&&adoptedCountSpecialization.present()){
            require(count.code()==0||count.code()==13,"Adopted count specialization cannot override fixed standard unit");c.store().verifyPresent(adoptedCountSpecialization);count=new CountUnit(13,"EXACT_ADOPTED_REGISTERED_COUNT",countUnit("call.foreign").rule());
        }
        Projection error=projection(c,"error",c.binding().e(),List.of("outcome","KNOWN_ERROR","error")),normal=projection(c,"normal",c.binding().t(),List.of("outcome","COMPLETED")),partial=projection(c,"partial",c.binding().p(),List.of("outcome","PARTIAL","observed"));
        require(error.present()&&error.words()>0,"Actual adopted terminal error projection absent");
        List<String> words=new ArrayList<>(frameWords("evidence_frame"));for(int i=0;i<error.words();i++)words.add("error-word-"+i);
        List<String> detail=new ArrayList<>();int lanes=0,laneWords=0;var raw=profile.definition();
        if(profile.code()==9){
            boolean writing=R8NativeExternalVector.writes(service);var graph=c.accepted().graph();Type vector=writing?c.binding().argumentTypes().get(1):graph.type(c.binding().t()),lane=graph.type(vector.elementTypeId());lanes=c.layouts().get(vector.id()).repeat().count().intValueExact();laneWords=writing?0:(R8NativeBoundaryScalar.width(lane)+63)/64;
            require(lanes>0,"Actual terminal vector lane population differs");
            for(Object field:Json.array(raw.get("detail_header")))detail.add(Json.text(Json.object(field).get("name")));
            for(int i=0;i<lanes;i++){c.checkpoint().check();for(Object field:Json.array(raw.get("lane_fields")))detail.add("lane-"+i+"-"+Json.text(Json.object(field).get("name")));for(int w=0;w<laneWords;w++)detail.add("lane-"+i+"-observed-word-"+w);}
            require(detail.size()==Math.addExact(3,Math.multiplyExact(lanes,Math.addExact(7,laneWords))),"Actual adopted vector terminal detail extent differs");
        }else{
            for(Object field:Json.array(raw.get("detail_fields")))detail.add(Json.text(Json.object(field).get("name")));
            if(profile.code()==5||profile.code()==6){require(detail.size()==number(raw.get("fixed_detail_word_count")),"Actual counted terminal detail geometry differs");for(int i=0;i<error.words();i++)detail.add("inner-error-word-"+i);}
            else require(detail.size()==number(raw.get("detail_word_count")),"Actual terminal detail word population differs");
        }
        words.addAll(detail);Map<String,Integer> indices=new LinkedHashMap<>();for(int i=0;i<words.size();i++)require(indices.put(words.get(i),i)==null,"Duplicate actual evidence frame word identity");
        FrameShape request=c.helper().terminalWordFrame("request",frameWords("request_frame")),control=c.helper().terminalWordFrame("control",frameWords("control_frame")),evidence=c.helper().terminalWordFrame("evidence",words);
        Map<String,Object> doc=Json.obj("kind","NATIVE_SERVICE_TERMINAL_LAYOUT","state","COMPILE_PLAN","adopted_transport_sha256",Archive.sha256(R8Product.current().asset(ASSET)),"typed_ir_ref",c.accepted().typedRef().wire(),"service_binding_ref",c.binding().ref().wire(),"selected_route_ref",recipe.recipeRef().wire(),"source_helper_ref",c.helper().ref().wire(),"request_frame_ref",request.ref().wire(),"control_frame_ref",control.ref().wire(),"evidence_frame_ref",evidence.ref().wire(),"evidence_word_ids",words,"detail_code",Integer.toString(profile.code()),"detail_words",Integer.toString(detail.size()),"count_unit_code",Integer.toString(count.code()),"count_specialization_ref",adoptedCountSpecialization==null?ContentRef.notCreated("No adopted count specialization").wire():adoptedCountSpecialization.wire(),"error_projection",error.wire(),"normal_projection",normal.wire(),"partial_projection",partial.wire(),"runtime_receipt","NOT_RUN");
        ContentRef ref=c.store().putBytes(artifact,"application/json",Json.canonicalBytes(doc,c.grant().profile().cap("per_file_bytes"),Math.toIntExact(c.grant().profile().cap("parse_depth")),c.checkpoint()::check));
        return new Prepared(c,recipe,profile,count,adoptedCountSpecialization,request,control,evidence,error,normal,partial,words,indices,detail.size(),lanes,laneWords,ref);
    }
    private static Projection projection(Context c,String role,String typeId,List<String> path){
        var root=c.helper().result().slots().get(0);List<PieceShape> selected=root.pieces().stream().filter(p->begins(p.piece().path(),path)).toList();
        if(typeId.equals("void")||typeId.equals("NONE")){require(selected.isEmpty(),"Void/absent terminal payload contains typed pieces");return new Projection(null,typeId,path,List.of());}
        Type type=c.accepted().graph().type(typeId);long base=0;String current=root.type().id();for(String id:path){var slot=c.layouts().get(current).slots().stream().filter(s->s.id().equals(id)).findFirst().orElseThrow(()->invalid("Actual service terminal typed path missing"));base=Math.addExact(base,slot.offset().longValueExact());current=slot.typeId();}
        require(current.equals(type.id()),"Actual service terminal projection differs from binding type");FrameShape frame=c.helper().terminalTypedFrame(role,type);var standalone=frame.slots().get(0);require(selected.size()==standalone.pieces().size(),"Actual service terminal projection population differs");List<Map<String,Object>> proof=new ArrayList<>();
        for(int i=0;i<selected.size();i++){
            c.checkpoint().check();var a=selected.get(i);var b=standalone.pieces().get(i);var x=a.piece();var y=b.piece();List<R8LegalIR.PathStep> relative=x.path().subList(path.size(),x.path().size());
            boolean wrapperRepresentation=y.path().isEmpty()&&Set.of(R8TypedCore.TypeKind.INT,R8TypedCore.TypeKind.FLOAT).contains(y.type().kind())&&y.representation().equals("RAW_BITS")&&x.representation().equals("TYPED_COMPONENT");
            require(x.type()==y.type()&&x.bitWidth()==y.bitWidth()&&Math.subtractExact(x.byteOffset(),base)==y.byteOffset()&&relative.equals(y.path())&&(x.representation().equals(y.representation())||wrapperRepresentation)&&a.activeIdentity()==b.activeIdentity(),"Actual service terminal canonical typed piece mismatch");
            List<R8NativeHelperPlans.Activation> inner=a.activation().stream().filter(v->begins(v.ownerPath(),path)).toList();require(inner.size()==b.activation().size(),"Actual service terminal active path differs");
            for(int j=0;j<inner.size();j++){var first=inner.get(j);var second=b.activation().get(j);require(first.kind().equals(second.kind())&&first.selectorBits()==second.selectorBits()&&first.expected().equals(second.expected())&&first.ownerPath().subList(path.size(),first.ownerPath().size()).equals(second.ownerPath()),"Actual service terminal selector semantics differ");}
            proof.add(Json.obj("word_index",Integer.toString(i),"type_id",y.type().id(),"source_piece",a.wire(),"carrier_piece",b.wire()));
        }
        return new Projection(frame,typeId,path,proof);
    }
    private static boolean begins(List<R8LegalIR.PathStep> actual,List<String> prefix){return actual.size()>=prefix.size()&&actual.subList(0,prefix.size()).stream().map(R8LegalIR.PathStep::id).toList().equals(prefix);}
    private static long number(Object value){return Long.parseLong(Objects.requireNonNull(value).toString());}
    private static void require(boolean condition,String message){if(!condition)throw invalid(message);}
    private static AicException invalid(String message){return new AicException("E_ENFORCEMENT_UNAVAILABLE",message);}
}
