package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8NativeLinkCommand.Command;
import aic.R8NativeLinkCommand.Input;
import aic.R8NativeLinkStaging.Staged;
import aic.R8ObjectModel.Relocation;
import aic.R8ObjectModel.Section;
import aic.R8ObjectModel.Symbol;
import aic.R8Product.Target;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.Charset;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.CharacterCodingException;
import java.nio.file.Path;
import java.util.*;
import java.util.function.Function;
import java.util.regex.*;
import static aic.R8NativeImageReader.*;

/** D15 actual linker placement observation. Unresolved native transformations retain their actual evidence. */
final class R8NativeLinkContribution {
    private R8NativeLinkContribution(){ }
    private record SectionKey(String object,String section){}
    private record SymbolKey(String object,String symbol){}
    private record NativeSection(int index,String name,String segment,long address,long size,long file,long raw,boolean execute,boolean tls){
        boolean contains(long at,long extent){return at>=address&&extent>=0&&at-address<=size&&extent<=size-(at-address);}
        boolean material(long at,long extent){return contains(at,extent)&&at-address<=raw&&extent<=raw-(at-address);}
        long fileAt(long at){return add(file,at-address);}
    }
    private record NativeSymbol(String name,long address,Integer section,Long size,String source){ }
    private record ElfTls(long address,long file,long initialized,long memory,long alignment,boolean executable){
        Map<String,Object> wire(){return Json.obj("template_address",num(address),"file_offset",num(file),"initialized_bytes",num(initialized),"memory_bytes",num(memory),"alignment",num(alignment));}
    }
    private record ElfTlsSymbol(String name,long offset,long size,int section,int binding,int visibility,boolean dynamic,long ordinal){}
    private record Image(long base,List<NativeSection> sections,List<NativeSymbol> symbols,ElfTls tls,List<ElfTlsSymbol> tlsSymbols){
        Image(long base,List<NativeSection> sections,List<NativeSymbol> symbols){this(base,sections,symbols,null,List.of());}
        NativeSection section(long address,long size,String name,String segment){List<NativeSection> matches=sections.stream().filter(s->(name==null||name.equals(s.name()))&&(segment==null||segment.equals(s.segment()))&&s.contains(address,size)).toList();return matches.size()==1?matches.get(0):null;}
        NativeSection section(int index){return sections.stream().filter(s->s.index()==index).findFirst().orElse(null);}
    }
    private record SourceSection(Section section,long file,long raw,Map<Long,Integer> patchMasks){ }
    private record Source(Staged staged,Input input,byte[] bytes,Map<String,SourceSection> sections){ }
    private record MapSpan(String owner,String sourceSection,String outputSection,long address,long bytes,boolean discarded){ }
    private record MapSymbol(String owner,String name,long address,Long bytes,boolean discarded){ }
    private record NativeMap(String format,String state,List<MapSpan> spans,List<MapSymbol> symbols,List<Object> groups,String reason){ }
    private record Placement(SectionKey key,long offset,long size,long address,NativeSection nativeSection,String state,String ownerEvidence,String reason,String sourceHash,String linkedHash){
        boolean resolved(){return nativeSection!=null&&(state.equals("MAP_BYTES_OBSERVED")||state.equals("SYMBOL_BYTES_CORRELATED")||state.equals("MAP_ZERO_FILL_OBSERVED"));}
        boolean contains(long start,long bytes){return resolved()&&start>=offset&&start-offset<=size&&bytes<=size-(start-offset);}
        long linked(long start){return add(address,start-offset);}
        Map<String,Object> wire(){return Json.obj("object_id",key.object(),"section_id",key.section(),"source_offset",num(offset),"size",num(size),"linked_address",nativeSection==null?null:num(address),"linked_section",nativeSection==null?null:nativeSection.name(),"state",state,"owner_evidence",ownerEvidence,"reason",reason,"actual_staged_sha256",sourceHash,"actual_linked_sha256",linkedHash);}
    }
    private record Where(Placement place,long address){ }

    static Map<String,Object> observe(R8EvidenceStore store,R8NativeLinkStaging.Result staging,Command command,ContentRef imageRef,ContentRef imageObservation,ContentRef mapOutput,long maximumMapBytes,R8SymbolJson.Checkpoint check){
        Objects.requireNonNull(store);Objects.requireNonNull(staging);Objects.requireNonNull(command);Objects.requireNonNull(check);check.check();
        store.verifyPresent(imageRef);Map<String,Object> actual=observation(store.readJson(imageObservation));
        require(imageRef.sha256().equals(actual.get("image_sha256"))&&command.target().id.equals(actual.get("target"))&&command.kind().wire.equals(actual.get("artifact_kind")),"Actual linked contribution image differs from independent image observation");
        byte[] imageBytes=store.readVerified(imageRef);Bytes in=new Bytes(imageBytes,check);Image image=readImage(command.target(),in,actual);
        Map<String,Source> sources=sources(store,staging,command,check);NativeMap nativeMap=readMap(store,mapOutput,maximumMapBytes,command,image,check);
        Map<SectionKey,List<Placement>> placements=new LinkedHashMap<>();Map<SymbolKey,Symbol> allSymbols=new LinkedHashMap<>();Map<String,Integer> sourceNames=new HashMap<>();
        for(Source source:sources.values())for(Symbol symbol:source.staged().plan().symbols()){
            allSymbols.put(new SymbolKey(source.staged().objectId(),symbol.id()),symbol);
            if(symbol.definition().equals("SECTION")&&!symbol.kind().equals("SECTION"))sourceNames.merge(symbol.name(),1,Integer::sum);
        }
        List<Object> symbols=new ArrayList<>(),ranges=new ArrayList<>(),relocations=new ArrayList<>(),sectionRows=new ArrayList<>(),coverage=new ArrayList<>();
        for(Source source:sources.values()){
            check.check();for(SourceSection material:source.sections().values()){
                Section section=material.section();SectionKey key=new SectionKey(source.staged().objectId(),section.id());List<Placement> actualPlaces=new ArrayList<>();placements.put(key,actualPlaces);
                List<MapSpan> candidates=nativeMap.spans().stream().filter(s->owner(command,source,s.owner())!=null&&s.sourceSection().equals(section.name())).toList();
                long sameName=source.sections().values().stream().filter(s->s.section().name().equals(section.name())).count();
                if(sameName==1&&candidates.size()==1){MapSpan span=candidates.get(0);
                    if(span.discarded())actualPlaces.add(new Placement(key,0,section.logicalSize(),0,null,"MAP_DISCARDED",owner(command,source,span.owner()),"Actual linker reports discarded selected input contribution",null,null));
                    else if(span.bytes()!=section.logicalSize())actualPlaces.add(new Placement(key,0,section.logicalSize(),span.address(),null,"UNKNOWN_NATIVE_RESIZE",owner(command,source,span.owner()),"Native linker contribution size differs from staged section",null,null));
                    else actualPlaces.add(correlate(in,image,source,material,0,section.logicalSize(),span.address(),span.outputSection(),owner(command,source,span.owner()),check));
                }
                for(Symbol symbol:source.staged().plan().symbols())if(section.id().equals(symbol.sectionId())&&!symbol.kind().equals("SECTION")&&symbol.size()>0){
                    check.check();List<MapSymbol> direct=nativeMap.symbols().stream().filter(s->!s.discarded()&&s.name().equals(symbol.name())&&owner(command,source,s.owner())!=null).toList();
                    if(direct.size()==1){MapSymbol anchor=direct.get(0);Set<Long> binaryAddresses=new HashSet<>();for(NativeSymbol s:image.symbols())if(s.name().equals(symbol.name()))binaryAddresses.add(s.address());
                        if(!binaryAddresses.isEmpty()&&!binaryAddresses.contains(anchor.address()))actualPlaces.add(new Placement(key,symbol.offset(),symbol.size(),anchor.address(),null,"UNKNOWN_MAP_SYMBOL_CONFLICT",owner(command,source,anchor.owner()),"Guarded map symbol address conflicts with actual linked symbol table",null,null));
                        else if(anchor.bytes()==null||anchor.bytes()==symbol.size())actualPlaces.add(correlate(in,image,source,material,symbol.offset(),symbol.size(),anchor.address(),null,owner(command,source,anchor.owner()),check));}
                    else if(sourceNames.getOrDefault(symbol.name(),0)==1){
                        List<NativeSymbol> observed=image.symbols().stream().filter(s->s.name().equals(symbol.name())&&(s.size()==null||s.size()==0||s.size()==symbol.size())).toList();Set<Long> addresses=new LinkedHashSet<>();for(NativeSymbol s:observed)addresses.add(s.address());
                        if(addresses.size()==1)actualPlaces.add(correlate(in,image,source,material,symbol.offset(),symbol.size(),addresses.iterator().next(),null,null,check));
                    }
                }
                // A named symbol anchors an unchanged section only after every source byte outside its exact relocation fields correlates.
                Set<Long> bases=new LinkedHashSet<>();for(Placement p:actualPlaces)if(p.resolved())bases.add(p.address()-p.offset());
                if(bases.size()==1&&!section.zeroFill()&&actualPlaces.stream().noneMatch(p->p.contains(0,section.logicalSize()))){long address=bases.iterator().next();boolean owner=actualPlaces.stream().anyMatch(p->p.resolved()&&p.ownerEvidence()!=null);actualPlaces.add(correlate(in,image,source,material,0,section.logicalSize(),address,null,owner?"MAP_SYMBOL_ANCHOR_AND_FULL_SECTION_BYTES":null,check));}
                if(actualPlaces.isEmpty())actualPlaces.add(new Placement(key,0,section.logicalSize(),0,null,section.logicalSize()==0?"OBSERVED_EMPTY_SOURCE":"UNKNOWN_NO_UNIQUE_ANCHOR",null,section.logicalSize()==0?"Actual selected object section has zero extent":"No exact staged section/linked symbol correspondence",null,null));
                for(Placement placement:actualPlaces)sectionRows.add(placement.wire());
                long covered=0;Long displacement=null;boolean conflict=false;List<Placement> ordered=actualPlaces.stream().filter(p->p.resolved()&&p.ownerEvidence()!=null).sorted(Comparator.comparingLong(Placement::offset)).toList();
                for(Placement p:ordered){if(p.offset()>covered)break;long delta=p.address()-p.offset();if(p.offset()<covered&&displacement!=null&&displacement!=delta){conflict=true;break;}if(p.offset()==covered||displacement==null)displacement=delta;covered=Math.max(covered,p.offset()+p.size());}
                coverage.add(Json.obj("object_id",key.object(),"section_id",key.section(),"source_bytes",num(section.logicalSize()),"contiguous_owner_bound_bytes",num(covered),"state",!conflict&&covered==section.logicalSize()?"OBSERVED":"UNKNOWN"));
            }
        }
        for(Source source:sources.values()){
            check.check();String object=source.staged().objectId();
            for(Symbol symbol:source.staged().plan().symbols())if(symbol.definition().equals("SECTION")){
                Where at=where(placements,new SectionKey(object,symbol.sectionId()),symbol.offset(),symbol.size());Map<String,Object> linkedSymbol=Json.obj("object_id",object,"symbol_id",symbol.id(),"native_name",symbol.name(),"state",at==null?"UNKNOWN":at.place().state(),"linked_address",at==null?null:num(at.address()),"size_bytes",num(symbol.size()),"owner_evidence",at==null?null:at.place().ownerEvidence());
                if(symbol.attributes().containsKey("native_startup_call_marker"))linkedSymbol.put("actual_startup_call_marker",symbol.attributes());symbols.add(linkedSymbol);
            }
            for(SourceSection material:source.sections().values()){
                Section section=material.section();SectionKey key=new SectionKey(object,section.id());Object raw=section.attributes().get("ranges");if(raw==null)continue;
                for(Object item:Json.array(raw)){check.check();Map<String,Object> r=Json.object(item);long offset=number(r.get("offset")),length=number(r.get("length"));Where at=where(placements,key,offset,length);ranges.add(Json.obj("object_id",object,"section_id",section.id(),"staged_offset",num(offset),"bytes",num(length),"source_ids",r.get("source_ids"),"kind",r.get("kind"),"state",at==null?"UNKNOWN":at.place().state(),"linked_address",at==null?null:num(at.address()),"linked_section",at==null?null:at.place().nativeSection().name()));}
            }
        }
        List<Map<String,Object>> publicExports=publicExports(store,command,actual,image,sources,placements,check);
        Map<SymbolKey,SymbolKey> selected=selectedBindings(store,staging);Map<Long,List<Map<String,Object>>> dynamic=dynamic(actual,image.base(),command.target());
        Set<String> generated=sources.keySet();
        List<Map<String,Object>> external=relocatableInputs(command.target(),command.orderedInputs(),generated,nativeMap,image,store::readVerified,maximumMapBytes,check);
        Map<SymbolKey,TargetValue> externalTargets=externalTargets(store.readJson(staging.ordersAndSymbols()),external,image);
        List<Map<String,Object>> loaderAdmissions=loaderAdmissions(store,image,sources,placements,check);
        List<Map<String,Object>> privatePlans=privateCallPlans(store,command.target(),in,image,actual,sources,placements,dynamic,check);
        for(Source source:sources.values())for(Relocation relocation:source.staged().plan().relocations()){
            check.check();relocations.add(relocation(in,image,source,relocation,placements,allSymbols,selected,externalTargets,dynamic,actual));
        }
        List<Map<String,Object>> crtInitializers=windowsCrtInitializers(store,command,actual,image,nativeMap,sources,placements,allSymbols,selected,relocations,check);
        boolean unresolved=loaderAdmissions.stream().anyMatch(r->!"OBSERVED".equals(r.get("state")))||crtInitializers.stream().anyMatch(r->!"OBSERVED".equals(r.get("state")))||publicExports.stream().anyMatch(r->!"OBSERVED".equals(r.get("state")))||privatePlans.stream().anyMatch(r->!"READ_ONLY_BYTES_OBSERVED".equals(r.get("state")))||coverage.stream().map(Json::object).anyMatch(r->"UNKNOWN".equals(r.get("state")))||sectionRows.stream().map(Json::object).anyMatch(r->Set.of("MAP_DISCARDED","UNKNOWN_MAP_SYMBOL_CONFLICT").contains(r.get("state")))||ranges.stream().map(Json::object).anyMatch(r->!Set.of("MAP_BYTES_OBSERVED","MAP_ZERO_FILL_OBSERVED").contains(r.get("state")))||relocations.stream().map(Json::object).anyMatch(r->!"STATIC_FIELD_OBSERVED".equals(r.get("state"))&&!"DYNAMIC_FIELD_BINDING_OBSERVED".equals(r.get("state")));
        return Json.obj("kind","NATIVE_LINK_CONTRIBUTION_OBSERVATION","target",command.target().id,"image_ref",imageRef.wire(),"actual_image_observation_ref",imageObservation.wire(),"actual_link_map_ref",mapOutput.wire(),"actual_map_format",nativeMap.format(),"map_state",nativeMap.state(),"map_reason",nativeMap.reason(),"map_groups",nativeMap.groups(),"actual_staged_selection_ref",staging.selection().wire(),"actual_staged_objects",sources.values().stream().map(s->Json.obj("object_id",s.staged().objectId(),"staged_object_ref",s.staged().object().wire(),"original_object_ref",s.staged().original().wire(),"staging_provenance_ref",s.staged().provenance().wire(),"argument_path",s.input().argumentPath().toString())).toList(),"actual_relocatable_inputs",external,"contributions",sectionRows,"section_coverage",coverage,"symbols",symbols,"public_export_bindings",publicExports,"windows_crt_initializers",crtInitializers,"immutable_private_call_plans",privatePlans,"runtime_loader_admissions",loaderAdmissions,"source_ranges",ranges,"relocations",relocations,"state",unresolved||!"OBSERVED".equals(nativeMap.state())?"UNKNOWN":"OBSERVED");
    }
    /** Correlate the exact compiler-owned empty admission anchor to actual linked image bytes.
     * This records compile/link material only; no runtime loader or worker admission is asserted. */
    private static List<Map<String,Object>> loaderAdmissions(R8EvidenceStore store,Image image,Map<String,Source> sources,
            Map<SectionKey,List<Placement>> placements,R8SymbolJson.Checkpoint check){
        List<Map<String,Object>> result=new ArrayList<>();String empty=Archive.sha256(new byte[R8NativeLoaderRoot.BYTES]);
        for(var source:sources.entrySet())for(Symbol symbol:source.getValue().staged().plan().symbols()){
            check.check();if(!Boolean.TRUE.equals(symbol.attributes().get("runtime_loader_admission")))continue;
            ContentRef contract=ContentRef.read(symbol.attributes().get("root_contract_ref")),runtime=ContentRef.read(symbol.attributes().get("runtime_profile_ref")),loader=ContentRef.read(symbol.attributes().get("loader_contract_ref"));
            for(ContentRef ref:List.of(contract,runtime,loader))store.verifyPresent(ref);
            Where at=where(placements,new SectionKey(source.getKey(),symbol.sectionId()),symbol.offset(),symbol.size());
            SourceSection sec=source.getValue().sections().get(symbol.sectionId());
            boolean exact=at!=null&&symbol.size()==R8NativeLoaderRoot.BYTES&&"RODATA".equals(sec.section().kind())&&"MAP_BYTES_OBSERVED".equals(at.place().state())||
                    at!=null&&symbol.size()==R8NativeLoaderRoot.BYTES&&"RODATA".equals(sec.section().kind())&&"SYMBOL_BYTES_CORRELATED".equals(at.place().state());
            if(exact){long offset=sec.file()+symbol.offset();exact=offset>=0&&offset<=source.getValue().bytes().length-symbol.size()&&empty.equals(Archive.sha256(Arrays.copyOfRange(source.getValue().bytes(),integer(offset),integer(offset+symbol.size()))));}
            result.add(Json.obj("object_id",source.getKey(),"symbol_id",symbol.id(),"native_name",symbol.name(),"root_contract_ref",contract.wire(),"runtime_profile_ref",runtime.wire(),"loader_contract_ref",loader.wire(),
                    "size_bytes",num(symbol.size()),"empty_template_sha256",empty,"linked_address",at==null?null:num(at.address()),"image_relative_address",at==null?null:num(at.address()-image.base()),"state",exact?"OBSERVED":"UNKNOWN","loader_publication","NOT_RUN"));
        }
        return List.copyOf(result);
    }
    /** Bind each generated C initializer to its actual linked XI range and approved CRT entry. */
    private static List<Map<String,Object>> windowsCrtInitializers(R8EvidenceStore store,Command command,Map<String,Object> actual,
            Image image,NativeMap map,Map<String,Source> sources,Map<SectionKey,List<Placement>> placements,
            Map<SymbolKey,Symbol> symbols,Map<SymbolKey,SymbolKey> selected,List<Object> relocations,R8SymbolJson.Checkpoint check){
        if(command.target()!=Target.T_WX&&command.target()!=Target.T_WA)return List.of();
        List<Map<String,Object>> result=new ArrayList<>();
        Map<String,Object> startup=store.readJson(command.startup().startupAndExport());
        require("ACTUAL_NATIVE_STARTUP_AND_EXPORT".equals(startup.get("kind"))&&command.target().id.equals(startup.get("target"))
                &&Objects.equals(command.startup().entry(),startup.get("entry")),"Actual Windows CRT startup plan differs");
        Set<String> approved=new HashSet<>();
        for(String key:List.of("initial_crt","runtime_and_libraries","final_crt"))
            for(Object id:Json.array(startup.get(key)))approved.add(Json.text(id));
        MapSymbol first=crtMapSymbol(store,command,map,approved,"__xi_a",null);
        MapSymbol last=crtMapSymbol(store,command,map,approved,"__xi_z",null);
        Object rawEntry=actual.get("entry");
        if(rawEntry==null&&actual.get("loader") instanceof Map<?,?> loader)rawEntry=loader.get("dll_entry_rva");
        Long entry=rawEntry==null?null:add(image.base(),number(rawEntry));
        MapSymbol start=entry==null||command.startup().entry()==null?null:
                crtMapSymbol(store,command,map,approved,command.startup().entry(),entry);
        for(Source source:sources.values())for(SourceSection material:source.sections().values()){
            check.check();Section section=material.section();
            if(!section.name().equals(".CRT$XIU")||!section.kind().equals("INIT_ARRAY"))continue;
            String object=source.staged().objectId();Where field=where(placements,new SectionKey(object,section.id()),0,8);
            List<Relocation> fixups=source.staged().plan().relocations().stream().filter(r->r.sectionId().equals(section.id())).toList();
            List<Symbol> slots=source.staged().plan().symbols().stream().filter(s->section.id().equals(s.sectionId())
                    &&Boolean.TRUE.equals(s.attributes().get("native_windows_crt_initializer_slot"))).toList();
            boolean valid=slots.size()==1&&slots.get(0).offset()==0&&slots.get(0).size()==8&&section.logicalSize()==8&&fixups.size()==1&&field!=null&&field.place().ownerEvidence()!=null
                    &&first!=null&&last!=null&&start!=null&&first.address()<last.address()
                    &&field.address()>=first.address()&&field.address()<=last.address()-8&&(field.address()-first.address())%8==0
                    &&image.section(first.address(),last.address()-first.address(),null,null)!=null;
            Long callback=null;
            if(valid){
                Relocation fix=fixups.get(0);Symbol symbol=symbols.get(new SymbolKey(object,fix.targetId()));
                TargetValue target=target(source,fix.targetId(),placements,symbols,selected);
                List<Map<String,Object>> observed=relocations.stream().map(Json::object)
                        .filter(r->object.equals(r.get("object_id"))&&section.id().equals(r.get("source_section_id"))&&fix.id().equals(r.get("intent_id"))).toList();
                valid=fix.offset()==0&&fix.width()==64&&fix.addend().signum()==0&&symbol!=null&&symbol.kind().equals("FUNCTION")
                        &&symbol!=null&&Boolean.TRUE.equals(symbol.attributes().get("native_windows_crt_initializer"))
                        &&target!=null&&target.section()!=null&&target.section().execute()&&observed.size()==1;
                if(valid){
                    Map<String,Object> row=observed.get(0);callback=target.value().longValueExact();
                    List<Object> dynamic=Json.array(row.get("actual_dynamic_site_records"));
                    valid="DYNAMIC_FIELD_BINDING_OBSERVED".equals(row.get("state"))
                            &&Long.toString(field.address()).equals(row.get("linked_field_address"))
                            &&target.value().toString().equals(row.get("actual_target_address"))&&dynamic.size()==1
                            &&"DIR64".equals(Json.object(dynamic.get(0)).get("type"));
                }
            }
            result.add(Json.obj("object_id",object,"section_id",section.id(),"slot_symbol_id",slots.size()==1?slots.get(0).id():null,"state",valid?"OBSERVED":"UNKNOWN",
                    "linked_field_address",field==null?null:num(field.address()),"callback_address",callback==null?null:num(callback),
                    "crt_xi_begin",first==null?null:num(first.address()),"crt_xi_end",last==null?null:num(last.address()),
                    "approved_entry_address",start==null?null:num(start.address()),"startup_plan_ref",command.startup().startupAndExport().wire(),
                    "reason",valid?"Actual linked pointer and approved CRT XI range and entry observed":"Actual CRT entry, range, pointer or base relocation unresolved"));
        }
        return List.copyOf(result);
    }
    private static MapSymbol crtMapSymbol(R8EvidenceStore store,Command command,NativeMap map,Set<String> approved,String name,Long address){
        List<MapSymbol> candidates=map.symbols().stream().filter(s->!s.discarded()&&s.name().equals(name)
                &&(address==null||s.address()==address)).toList();
        if(candidates.size()!=1)return null;MapSymbol symbol=candidates.get(0);String owner=winPath(symbol.owner());
        List<Input> matches=new ArrayList<>();
        for(Input input:command.orderedInputs()){
            if(!approved.contains(input.id())||!Set.of("CRT","LOCKED_LIBRARY").contains(input.role()))continue;
            String path=winPath(input.argumentPath().toString()),base=winPath(input.argumentPath().getFileName().toString());
            String stem=base.endsWith(".lib")?base.substring(0,base.length()-4):base;
            if(owner.equals(path)||owner.equals(base)||owner.startsWith(stem+":")||owner.startsWith(base+":"))matches.add(input);
        }
        if(matches.size()!=1)return null;store.verifyPresent(matches.get(0).artifact());store.verifyPresent(matches.get(0).pathBinding());return symbol;
    }
    /** Bind each exported image address to the selected, owner-observed object definition. */
    private static List<Map<String,Object>> publicExports(R8EvidenceStore store,Command command,Map<String,Object> actual,Image image,
            Map<String,Source> sources,Map<SectionKey,List<Placement>> placements,R8SymbolJson.Checkpoint check){
        List<Map<String,Object>> result=new ArrayList<>();Target target=command.target();
        for(R8NativeLinkCommand.Export export:command.startup().exports()){
            check.check();store.verifyPresent(export.actualDeclaration());Map<String,Object> proof=store.readJson(export.actualDeclaration());
            R8NativeLinkCommand.verifyExportDeclaration(export,proof);
            Map<String,Object> id=Json.object(proof.get("selected_symbol"));
            String objectId=Json.text(id.get("object_id")),symbolId=Json.text(id.get("symbol_id"));
            Source source=sources.get(objectId);
            require(source!=null&&source.staged().object().wire().equals(proof.get("selected_object_ref")),
                    "Actual public export does not bind the selected staged object");
            var symbols=source.staged().plan().symbols().stream().filter(s->s.id().equals(symbolId)).toList();
            require(symbols.size()==1,"Actual public export selected symbol is absent");Symbol symbol=symbols.get(0);
            if(export.machReexport()){
                require(symbol.definition().equals("UNDEFINED")&&symbol.name().equals(export.providerName())
                        &&Objects.equals(export.providerDependencyId(),proof.get("provider_dependency_id"))
                        &&Objects.equals(export.providerInstallName(),proof.get("provider_install_name")),
                        "Actual Mach-O re-export selected import differs from its exact provider contract");
                List<Map<String,Object>> matches=Json.array(actual.get("exports")).stream().map(Json::object)
                        .filter(row->export.name().equals(row.get("name"))&&export.providerInstallName().equals(row.get("provider"))
                                &&export.providerName().equals(row.get("import_name"))&&row.get("provider_ordinal") instanceof String ordinal
                                &&ordinal.matches("[1-9][0-9]*")&&row.get("resolver")==null).toList();
                result.add(Json.obj("native_name",export.name(),"selected_symbol",id,"declaration_ref",export.actualDeclaration().wire(),
                        "state",matches.size()==1?"OBSERVED":"UNKNOWN","selected_linked_address",null,"observed_export_addresses",List.of(),
                        "provider_native_name",export.providerName(),"provider_dependency_id",export.providerDependencyId(),
                        "provider_install_name",export.providerInstallName(),"observed_reexport_terminals",matches,
                        "owner_evidence",proof.get("provider_dependency_lock_ref")));
                continue;
            }
            require(symbol.definition().equals("SECTION")&&symbol.name().equals(export.targetName())
                    &&symbol.visibility().equals(proof.get("visibility")),"Actual public export selected definition differs");
            Where at=where(placements,new SectionKey(objectId,symbol.sectionId()),symbol.offset(),symbol.size());
            Set<Long> addresses=new LinkedHashSet<>();
            if(target==Target.T_MX||target==Target.T_MA){
                for(Object raw:Json.array(actual.get("exports"))){Map<String,Object> row=Json.object(raw);
                    if(export.name().equals(row.get("name"))&&row.get("address")!=null&&row.get("provider")==null&&row.get("resolver")==null)
                        addresses.add(number(row.get("address")));
                }
            }else{
                String sourceKind=target==Target.T_WX||target==Target.T_WA?"PE_EXPORT":"ELF_DYNSYM";
                for(NativeSymbol nativeSymbol:image.symbols())if(nativeSymbol.source().equals(sourceKind)&&nativeSymbol.name().equals(export.name()))
                    addresses.add(nativeSymbol.address());
            }
            String state="UNKNOWN";
            if(at!=null&&at.place().ownerEvidence()!=null&&addresses.size()==1){
                require(addresses.contains(at.address()),"Linked public export addresses a different native definition: "+export.name());
                state="OBSERVED";
            }
            result.add(Json.obj("native_name",export.name(),"selected_symbol",id,"declaration_ref",export.actualDeclaration().wire(),
                    "state",state,"selected_linked_address",at==null?null:num(at.address()),
                    "observed_export_addresses",addresses.stream().map(value->num(value)).toList(),
                    "owner_evidence",at==null?null:at.place().ownerEvidence()));
        }
        return result;
    }
    private static Map<String,Object> observation(Map<String,Object> record){return record.get("actual_observation") instanceof Map<?,?>?Json.object(record.get("actual_observation")):record;}
    private static Map<String,Source> sources(R8EvidenceStore store,R8NativeLinkStaging.Result staging,Command command,R8SymbolJson.Checkpoint check){
        Map<String,Source> output=new LinkedHashMap<>();store.verifyPresent(staging.selection());store.verifyPresent(staging.ordersAndSymbols());
        for(Staged object:staging.objects()){
            check.check();require(object.plan().target()==command.target(),"Staged object target differs from actual link target");List<Input> inputs=command.orderedInputs().stream().filter(i->i.artifact().wire().equals(object.object().wire())).toList();require(inputs.size()==1,"Selected staged object lacks exact native linker argument custody");Input input=inputs.get(0);
            Map<String,Object> path=store.readJson(input.pathBinding());require(object.object().wire().equals(path.get("source_ref"))&&input.argumentPath().toString().equals(path.get("execution_path")),"Actual staged object path binding differs");store.verifyPresent(ContentRef.read(path.get("actual_file_observation_ref")));
            byte[] bytes=store.readVerified(object.object());Map<String,Object> proof=store.readJson(object.provenance()),observed=store.readJson(object.observation());require(object.object().wire().equals(proof.get("staged_object_ref"))&&object.original().wire().equals(proof.get("original_object_ref"))&&object.object().wire().equals(observed.get("staged_object_ref")),"Actual staged object provenance mismatch");
            Object indices=proof.get("native_section_indices");if(indices==null)indices=store.readJson(ContentRef.read(proof.get("original_format_ref"))).get("section_indices");Map<String,Integer> nativeIndices=new HashMap<>();for(Object item:Json.array(indices)){Map<String,Object> row=Json.object(item);require(nativeIndices.putIfAbsent(Json.text(row.get("id")),integer(number(row.get("index"))))==null,"Duplicate staged native section index binding");}
            Map<Integer,Map<String,Object>> nativeSections=new HashMap<>();for(Object item:Json.array(observation(observed).get("sections"))){Map<String,Object> row=Json.object(item);Object index=row.containsKey("ordinal")?row.get("ordinal"):row.get("index");nativeSections.put(integer(number(index)),row);}
            Map<String,SourceSection> sections=new LinkedHashMap<>();for(Section section:object.plan().sections()){
                Integer index=nativeIndices.get(section.id());Map<String,Object> row=index==null?null:nativeSections.get(index);require(row!=null&&section.name().equals(row.get("name")),"Actual staged section index/name source mismatch");long size,file,raw;Object hash;
                if(row.containsKey("sh_size")){size=number(row.get("sh_size"));file=number(row.get("sh_offset"));raw=Boolean.TRUE.equals(row.get("zero_fill"))?0:size;hash=row.get("sha256");}
                else if(row.containsKey("logical_size")){size=number(row.get("logical_size"));file=number(row.get("raw_offset"));raw=number(row.get("raw_size"));hash=row.get("raw_sha256");}
                else {size=number(row.get("size"));file=number(row.get("offset"));raw="ZERO_FILL".equals(row.get("payload_kind"))?0:size;hash=row.get("payload_sha256");}
                require(size==section.logicalSize()&&(section.zeroFill()?raw==0:raw==size&&file>=0&&raw<=bytes.length-file),"Actual staged object payload extent differs from selected section");
                if(!section.zeroFill())require(Archive.sha256(Arrays.copyOfRange(bytes,integer(file),integer(file+raw))).equals(hash),"Actual staged object section bytes differ from independent readback digest");
                Map<Long,Integer> masks=new HashMap<>();for(Relocation r:object.plan().relocations())if(r.sectionId().equals(section.id()))for(int i=0;i<r.patchSpan();i++)masks.merge(r.offset()+i,r.mask().shiftRight(i*8).intValue()&255,(a,b)->a|b);
                sections.put(section.id(),new SourceSection(section,file,raw,masks));
            }
            require(output.putIfAbsent(object.objectId(),new Source(object,input,bytes,sections))==null,"Duplicate staged link object identity");
        }
        return output;
    }
    private static String owner(Command command,Source source,String observed){
        if(observed==null)return null;String path=source.input().argumentPath().toString();boolean windows=command.target()==Target.T_WX||command.target()==Target.T_WA;
        if(windows?winPath(path).equals(winPath(observed)):path.equals(observed))return "EXACT_INPUT_PATH";
        if(windows&&!observed.contains(":")&&!observed.contains("/")&&!observed.contains("\\")&&source.input().argumentPath().getFileName().toString().equalsIgnoreCase(observed)){
            long count=command.orderedInputs().stream().filter(i->i.argumentPath().getFileName().toString().equalsIgnoreCase(observed)).count();if(count==1)return "UNIQUE_FROZEN_INPUT_BASENAME";
        }return null;
    }
    private static String winPath(String value){return value.replace('\\','/').toLowerCase(Locale.ROOT);}

    /** Re-observe non-generated relocatable inputs from the same settled map and image bytes. */
    static List<Map<String,Object>> readRelocatableInputs(Target target,ContentRef image,ContentRef map,Path destination,
            Map<String,Object> qualification,List<Input> ordered,Set<String> generated,Function<ContentRef,byte[]> bytes,
            R8Budget.Profile budget,R8SymbolJson.Checkpoint check){
        require(map.present()&&map.sizeBytes()<=budget.cap("per_file_bytes"),"Actual linker map extent unavailable");
        byte[] actualImage=exactBytes(image,bytes),actualMap=exactBytes(map,bytes);
        Image linked=readImage(target,new Bytes(actualImage,check),R8NativeImageReader.read(target,R8Product.ArtifactKind.EXE,actualImage,budget.cap("artifact_bytes"),check));
        NativeMap parsed=readMap(qualification,actualMap,target,destination,linked,check);
        return relocatableInputs(target,ordered,generated,parsed,linked,bytes,budget.cap("artifact_bytes"),check);
    }

    private static byte[] exactBytes(ContentRef ref,Function<ContentRef,byte[]> bytes){
        byte[] actual=bytes.apply(ref);require(ref.present()&&ref.sizeBytes()==actual.length&&ref.sha256().equals(Archive.sha256(actual)),"Actual relocatable-consumer evidence bytes differ");return actual;
    }

    private static List<Map<String,Object>> relocatableInputs(Target target,List<Input> ordered,Set<String> generated,NativeMap map,Image image,
            Function<ContentRef,byte[]> bytes,long maximum,R8SymbolJson.Checkpoint check){
        List<Map<String,Object>> result=new ArrayList<>();
        for(Input input:ordered){
            check.check();if(generated.contains(input.id())||!Set.of("OBJECT","RUNTIME_OBJECT","ARCHIVE").contains(input.role()))continue;
            byte[] actual=exactBytes(input.artifact(),bytes);boolean archive=input.role().equals("ARCHIVE");
            List<Map<String,Object>> candidates=archive?Json.array(R8NativeArchive.read(target,actual,Math.max(maximum,actual.length),check).get("members")).stream().map(Json::object).toList():List.of(Json.obj("name",null,"header_offset",null,"stored_payload_sha256",input.artifact().sha256(),"member_kind","OBJECT","eligible_symbols",R8NativeArchive.eligibleSymbols(target,actual,check)));
            List<Map<String,Object>> members=new ArrayList<>(),symbols=new ArrayList<>();
            for(Map<String,Object> candidate:candidates){
                check.check();if(!"OBJECT".equals(candidate.get("member_kind")))continue;
                String member=(String)candidate.get("name");
                if(archive&&candidates.stream().filter(c->sameMember(target,member,Objects.toString(c.get("name"),""))).count()!=1)continue;
                List<MapSymbol> found=map.symbols().stream().filter(s->!s.discarded()&&inputOwner(target,input,ordered,s.owner(),member)
                        &&Json.array(candidate.get("eligible_symbols")).contains(s.name())&&image.section(s.address(),s.bytes()==null?0:s.bytes(),null,null)!=null).distinct().toList();
                for(MapSymbol symbol:found){
                    Set<Long> actualAddresses=new HashSet<>();for(NativeSymbol observed:image.symbols())if(observed.name().equals(symbol.name()))actualAddresses.add(observed.address());
                    if(!actualAddresses.isEmpty()&&!actualAddresses.contains(symbol.address()))continue;
                    symbols.add(Json.obj("native_name",symbol.name(),"linked_address",num(symbol.address()),"member_name",member,"member_header_offset",candidate.get("header_offset"),"actual_map_owner",symbol.owner()));
                }
                boolean selected=symbols.stream().anyMatch(s->Objects.equals(member,s.get("member_name"))&&Objects.equals(candidate.get("header_offset"),s.get("member_header_offset")))
                        ||map.spans().stream().anyMatch(s->!s.discarded()&&s.bytes()>0&&inputOwner(target,input,ordered,s.owner(),member)&&image.section(s.address(),s.bytes(),s.outputSection(),null)!=null);
                if(selected&&archive)members.add(Json.obj("name",member,"header_offset",candidate.get("header_offset"),"stored_payload_sha256",candidate.get("stored_payload_sha256")));
            }
            boolean selected=!members.isEmpty()||!symbols.isEmpty()||(!archive&&map.spans().stream().anyMatch(s->!s.discarded()&&s.bytes()>0&&inputOwner(target,input,ordered,s.owner(),null)&&image.section(s.address(),s.bytes(),s.outputSection(),null)!=null));
            result.add(Json.obj("input_id",input.id(),"artifact_ref",input.artifact().wire(),"input_role",input.role(),"argument_path",input.argumentPath().toString(),"state",selected&&"OBSERVED".equals(map.state())?"OBSERVED":"UNKNOWN","actual_selected_members",members,"actual_linked_symbols",symbols));
        }
        return List.copyOf(result);
    }

    private static boolean sameMember(Target target,String a,String b){return target==Target.T_WX||target==Target.T_WA?Objects.equals(a==null?null:winPath(a),b==null?null:winPath(b)):Objects.equals(a,b);}
    private static boolean inputOwner(Target target,Input input,List<Input> ordered,String owner,String member){
        if(owner==null)return false;String path=input.argumentPath().toString();boolean windows=target==Target.T_WX||target==Target.T_WA;
        if(!windows)return owner.equals(member==null?path:path+"("+member+")");
        String candidate=winPath(owner),prefix=winPath(path),base=winPath(input.argumentPath().getFileName().toString());
        String suffix=member==null?"":":"+winPath(member);if(candidate.equals(prefix+suffix))return true;
        if(ordered.stream().filter(i->winPath(i.argumentPath().getFileName().toString()).equals(base)).count()!=1)return false;
        if(candidate.equals(base+suffix))return true;
        if(member==null)return false;String stem=base.endsWith(".lib")?base.substring(0,base.length()-4):base;
        return !stem.equals(base)&&candidate.equals(stem+suffix)&&ordered.stream().filter(i->{String name=winPath(i.argumentPath().getFileName().toString());return name.equals(stem)||name.equals(stem+".lib");}).count()==1;
    }

    private static Map<SymbolKey,TargetValue> externalTargets(Map<String,Object> order,List<Map<String,Object>> inputs,Image image){
        Map<SymbolKey,TargetValue> result=new HashMap<>();
        for(Object raw:Json.array(order.get("original_internal_resolution"))){Map<String,Object> row=Json.object(raw);if(!"NATIVE_DEPENDENCY_REQUIRED".equals(row.get("state")))continue;
            var matching=inputs.stream().filter(i->Objects.equals(row.get("dependency_id"),i.get("input_id"))&&"OBSERVED".equals(i.get("state"))).toList();if(matching.size()!=1)continue;
            String nativeName=Json.text(Json.object(row.get("external_key")).get("native_name"));
            List<Map<String,Object>> candidates=Json.array(matching.get(0).get("actual_linked_symbols")).stream().map(Json::object).filter(s->nativeName.equals(s.get("native_name"))).distinct().toList();
            if(candidates.size()!=1)continue;long address=number(candidates.get(0).get("linked_address"));NativeSection section=image.section(address,0,null,null);if(section==null)continue;
            Map<String,Object> ref=Json.object(row.get("reference"));result.put(new SymbolKey(Json.text(ref.get("object_id")),Json.text(ref.get("symbol_id"))),new TargetValue(BigInteger.valueOf(address),section,nativeName));
        }
        return result;
    }
    private static Placement correlate(Bytes image,Image output,Source source,SourceSection material,long offset,long size,long address,String outputName,String owner,R8SymbolJson.Checkpoint check){
        Section section=material.section();SectionKey key=new SectionKey(source.staged().objectId(),section.id());NativeSection linked=output.section(address,size,outputName,null);
        if(linked==null||section.kind().equals("CODE")&&!linked.execute()||section.kind().startsWith("TLS_")&&!linked.tls())return new Placement(key,offset,size,address,null,"UNKNOWN_OUTPUT_SECTION",owner,"Actual linked range does not identify exactly one compatible section",null,null);
        if(section.zeroFill()){
            long initialized=Math.min(size,Math.max(0,linked.raw()-(address-linked.address())));boolean zeros=true;for(long i=0;i<initialized;i++){if((i&4095)==0)check.check();if(image.u8(linked.fileAt(address)+i)!=0){zeros=false;break;}}
            return new Placement(key,offset,size,address,linked,owner!=null&&zeros?"MAP_ZERO_FILL_OBSERVED":"UNKNOWN_ZERO_FILL",owner,"Zero-fill extent has no corresponding staged raw bytes",null,initialized==0?null:image.hash(linked.fileAt(address),initialized));
        }
        if(!linked.material(address,size)||offset<0||size<0||offset>material.raw()-size)return new Placement(key,offset,size,address,linked,"UNKNOWN_MATERIALIZED_RANGE",owner,"Actual linked file bytes do not contain staged source extent",null,null);
        long from=material.file()+offset,to=linked.fileAt(address);boolean equal=true;Set<Long> tlsRewriteBytes=new HashSet<>();if(source.staged().plan().target()==Target.T_LX&&section.kind().equals("CODE")){
            for(Relocation relocation:source.staged().plan().relocations())if(relocation.sectionId().equals(section.id())&&relocation.kind().equals("R_X86_64_GOTPC32_TLSDESC")){
                check.check();TlsPair pair=tlsPair(source,relocation);if(pair==null||pair.start()>=offset+size||pair.start()+18<=offset)continue;long linkedStart=address+(pair.start()-offset);
                if(!linked.material(linkedStart,18)||tlsRewrite(image,linked.fileAt(linkedStart))==null)continue;
                for(long i=pair.start();i<pair.start()+18;i++)tlsRewriteBytes.add(i);
            }
        }
        for(long i=0;i<size;i++){
            if((i&4095)==0)check.check();int mask=material.patchMasks().getOrDefault(offset+i,0);int a=source.bytes()[integer(from+i)]&255,b=image.u8(to+i);if(((a^b)&~mask)!=0&&!tlsRewriteBytes.contains(offset+i)){equal=false;break;}}
        String src=Archive.sha256(Arrays.copyOfRange(source.bytes(),integer(from),integer(from+size))),dst=image.hash(to,size);
        return new Placement(key,offset,size,address,linked,equal?(owner!=null?"MAP_BYTES_OBSERVED":"SYMBOL_BYTES_CORRELATED"):"UNKNOWN_NATIVE_TRANSFORMATION",owner,equal?(tlsRewriteBytes.isEmpty()?"All retained bytes outside exact relocation masks correlate":"Retained bytes correlate with exact adopted TLSDESC rewrite geometry; target binding checked per paired relocation"):"Linker changed bytes outside exact staged relocation fields",src,dst);
    }
    private static Where where(Map<SectionKey,List<Placement>> placements,SectionKey key,long offset,long size){
        if(size<0)return null;List<Placement> candidates=placements.getOrDefault(key,List.of()).stream().filter(p->p.contains(offset,size)).toList();if(candidates.isEmpty())return null;long address=candidates.get(0).linked(offset);
        if(candidates.stream().anyMatch(p->p.linked(offset)!=address))return null;Placement preferred=candidates.stream().filter(p->p.ownerEvidence()!=null).findFirst().orElse(candidates.get(0));return new Where(preferred,address);
    }
    /** Bind every selected immutable CallPlan to its actual linked, non-writable file bytes. */
    private static List<Map<String,Object>> privateCallPlans(R8EvidenceStore store,Target target,Bytes bytes,Image image,
            Map<String,Object> observation,Map<String,Source> sources,Map<SectionKey,List<Placement>> placements,
            Map<Long,List<Map<String,Object>>> dynamic,R8SymbolJson.Checkpoint check){
        List<Map<String,Object>> result=new ArrayList<>();Map<Long,SymbolKey> addresses=new HashMap<>();
        boolean pe=target==Target.T_WX||target==Target.T_WA;
        for(Source source:sources.values())for(Symbol symbol:source.staged().plan().symbols()){
            check.check();if(!"FUNCTION_CALL_PLAN".equals(symbol.attributes().get("immutable_native_plan")))continue;
            SymbolKey key=new SymbolKey(source.staged().objectId(),symbol.id());
            ContentRef pre=ContentRef.read(symbol.attributes().get("preplacement_ref"));store.verifyPresent(pre);
            Map<String,Object> declaration=store.readJson(pre);
            require("NATIVE_PREPLACEMENT_SYMBOL_PLAN".equals(declaration.get("kind"))
                    &&symbol.id().equals(declaration.get("symbol_id"))
                    &&"FUNCTION_CALL_PLAN".equals(declaration.get("source_kind"))
                    &&symbol.size()==R8NativeHelperPlans.CALL_PLAN_BYTES,
                    "Actual immutable private CallPlan declaration differs");
            ContentRef payload=ContentRef.read(declaration.get("actual_payload_ref"));store.verifyPresent(payload);
            byte[] expected=store.readVerified(payload);require(expected.length==R8NativeHelperPlans.CALL_PLAN_BYTES,
                    "Actual immutable private CallPlan payload extent differs");
            Where at=where(placements,new SectionKey(key.object(),symbol.sectionId()),symbol.offset(),symbol.size());
            SourceSection section=source.sections().get(symbol.sectionId());String reason=null;Long file=null,address=null;
            if(at==null||at.place().ownerEvidence()==null||section==null)reason="Actual selected object has no unique owner-bound linked placement";
            else{
                address=at.address();NativeSection linked=at.place().nativeSection();
                if(!linked.material(address,symbol.size()))reason="Actual linked CallPlan is not fully materialized";
                else{
                    long coordinate=pe?Math.subtractExact(address,image.base()):address;
                    List<Map<String,Object>> regions=Json.array(observation.get("regions")).stream().map(Json::object)
                            .filter(r->{long start=number(r.get("address")),size=number(r.get("file_bytes"));
                                return coordinate>=start&&coordinate-start<=size&&symbol.size()<=size-(coordinate-start);}).toList();
                    // Mach-O places __const in the read/execute __TEXT segment, even though
                    // the section contains data rather than instructions. Require that exact section.
                    boolean machConst=(target==Target.T_MX||target==Target.T_MA)
                            &&"RODATA".equals(section.section().kind())&&"__TEXT".equals(linked.segment())
                            &&"__const".equals(linked.name())&&!linked.execute();
                    if(!"RODATA".equals(section.section().kind())||regions.size()!=1||!Boolean.TRUE.equals(regions.get(0).get("read"))
                            ||!Boolean.FALSE.equals(regions.get(0).get("write"))
                            ||(!machConst&&!Boolean.FALSE.equals(regions.get(0).get("execute"))))
                        reason="Actual linked CallPlan does not occupy one admitted read-only image region";
                    else{
                        Map<String,Object> region=regions.get(0);file=Math.addExact(number(region.get("file_offset")),coordinate-number(region.get("address")));
                        require(file==linked.fileAt(address),"Actual linked CallPlan section and image region file offsets differ");
                        long end=Math.addExact(address,symbol.size());
                        boolean patched=source.staged().plan().relocations().stream().anyMatch(r->r.sectionId().equals(symbol.sectionId())
                                &&r.offset()<symbol.offset()+symbol.size()&&symbol.offset()<r.offset()+r.patchSpan());
                        for(var entry:dynamic.entrySet())for(var relocation:entry.getValue()){
                            long site=entry.getKey(),width=relocation.get("width")==null?32:number(relocation.get("width"));
                            if(width<=0||width>32)width=32;
                            if(site<end&&address<Math.addExact(site,width))patched=true;
                        }
                        long original=Math.addExact(section.file(),symbol.offset());
                        bytes.range(file,symbol.size());
                        boolean sourceRange=!section.section().zeroFill()&&symbol.offset()>=0&&symbol.offset()<=section.raw()-symbol.size()
                                &&original>=0&&original<=source.bytes().length-symbol.size();
                        if(patched||!sourceRange
                                ||!Arrays.equals(expected,Arrays.copyOfRange(source.bytes(),integer(original),integer(original+symbol.size())))
                                ||!Arrays.equals(expected,Arrays.copyOfRange(bytes.bytes,integer(file),integer(file+symbol.size()))))
                            reason="Actual staged or linked CallPlan bytes differ or require relocation";
                        else{
                            require(addresses.putIfAbsent(address,key)==null,"Actual distinct private CallPlans share a linked address");
                        }
                    }
                }
            }
            result.add(Json.obj("object_id",key.object(),"symbol_id",key.symbol(),"preplacement_ref",pre.wire(),
                    "call_plan_ref",declaration.get("declaration_ref"),"plan_bytes_ref",payload.wire(),
                    "linked_address",address==null?null:num(address),"image_relative_address",address==null||!pe?null:num(address-image.base()),
                    "file_offset",file==null?null:num(file),"size_bytes",num(symbol.size()),
                    "actual_linked_sha256",reason==null?payload.sha256():null,"state",reason==null?"READ_ONLY_BYTES_OBSERVED":"UNKNOWN","reason",reason));
        }
        return List.copyOf(result);
    }
    private static Map<SymbolKey,SymbolKey> selectedBindings(R8EvidenceStore store,R8NativeLinkStaging.Result staging){
        Map<SymbolKey,SymbolKey> bindings=new HashMap<>();Map<String,Object> actual=store.readJson(staging.ordersAndSymbols());for(Object item:Json.array(actual.get("original_internal_resolution"))){Map<String,Object> row=Json.object(item);if(row.get("definition") instanceof Map<?,?>){Map<String,Object> source=Json.object(row.get("reference")),target=Json.object(row.get("definition"));bindings.put(new SymbolKey(Json.text(source.get("object_id")),Json.text(source.get("symbol_id"))),new SymbolKey(Json.text(target.get("object_id")),Json.text(target.get("symbol_id"))));}}
        return bindings;
    }
    private static Map<Long,List<Map<String,Object>>> dynamic(Map<String,Object> actual,long base,Target target){
        Map<Long,List<Map<String,Object>>> rows=new HashMap<>();boolean pe=target==Target.T_WX||target==Target.T_WA;for(Object item:Json.array(actual.get("relocations"))){Map<String,Object> row=Json.object(item);Object raw=pe?row.get("rva"):row.get("address");if(raw!=null){long at=number(raw);if(pe)at=add(base,at);rows.computeIfAbsent(at,k->new ArrayList<>()).add(row);}}
        return rows;
    }
    private static Image readImage(Target target,Bytes in,Map<String,Object> actual){return switch(target){case T_LX,T_LA,T_LR->elfImage(in,actual);case T_WX,T_WA->peImage(in,actual);case T_MX,T_MA->machImage(in);};}
    private record ElfSection(long type,long flags,long address,long file,long size,long link,long entsize,long name){}
    private static Image elfImage(Bytes in,Map<String,Object> actual){
        require(in.u32(0)==0x464c457fL&&in.u8(4)==2&&in.u8(5)==1,"Contribution image ELF identity differs");long shoff=in.u64(40),count=in.u16(60),strings=in.u16(62);if(shoff==0)return new Image(0,List.of(),List.of());
        require(in.u16(58)==64,"Linked ELF source section record size differs");in.range(shoff,64);if(count==0)count=in.u64(shoff+32);if(strings==0xffff)strings=in.u32(shoff+40);require(count>0&&strings<count,"Invalid linked ELF extended section indexes");in.range(shoff,mul(count,64));List<ElfSection> table=new ArrayList<>();
        for(long i=0;i<count;i++){in.step();long p=shoff+i*64;table.add(new ElfSection(in.u32(p+4),in.u64(p+8),in.u64(p+16),in.u64(p+24),in.u64(p+32),in.u32(p+40),in.u64(p+56),in.u32(p)));}
        ElfSection names=table.get(integer(strings));List<NativeSection> sections=new ArrayList<>();List<NativeSymbol> symbols=new ArrayList<>();
        for(int i=1;i<table.size();i++){in.step();ElfSection row=table.get(i);if((row.flags()&2)==0)continue;String name=names.size()==0?"":in.string(names.file()+row.name(),names.file()+names.size());long raw=row.type()==8?0:row.size();in.range(row.file(),raw);sections.add(new NativeSection(i,name,null,row.address(),row.size(),row.file(),raw,(row.flags()&4)!=0,(row.flags()&0x400)!=0));}
        long phoff=in.u64(32),phnum=in.u16(56);if(phnum==65535)phnum=in.u32(shoff+44);ElfTls tls=null;for(long i=0;i<phnum;i++){long p=phoff+i*56;if(in.u32(p)==7){require(tls==null,"Actual linked ELF has multiple TLS templates");tls=new ElfTls(in.u64(p+16),in.u64(p+8),in.u64(p+32),in.u64(p+40),in.u64(p+48),R8Product.ArtifactKind.EXE.wire.equals(actual.get("artifact_kind")));}}
        require(tls==null?Json.array(actual.get("tls")).isEmpty():Json.array(actual.get("tls")).equals(List.of(tls.wire())),"Actual linked ELF PT_TLS geometry differs from independent image observation");List<ElfTlsSymbol> tlsSymbols=new ArrayList<>();
        for(ElfSection row:table)if(row.type()==2||row.type()==11){
            require(row.entsize()==24&&row.size()%24==0&&row.link()<table.size(),"Invalid linked ELF symbol/string table geometry");ElfSection str=table.get(integer(row.link()));require(str.type()==3,"Linked ELF symbol table lacks actual string table");in.range(row.file(),row.size());in.range(str.file(),str.size());
            for(long i=1;i<row.size()/24;i++){in.step();long p=row.file()+i*24;int section=in.u16(p+6),kind=in.u8(p+4)&15,binding=in.u8(p+4)>>>4,visibility=in.u8(p+5)&3;long name=in.u32(p),value=in.bits64(p+8),size=in.u64(p+16);if(section==0||section>=0xff00||name==0)continue;NativeSection linked=sections.stream().filter(s->s.index()==section).findFirst().orElse(null);if(linked==null)continue;
                require(name<str.size(),"Linked ELF native symbol string index outside table");String text=in.string(str.file()+name,str.file()+str.size());if(kind==6){if(tls==null||!linked.tls()||value<0||value>tls.memory()||size>tls.memory()-value)continue;long offset=value;value=add(tls.address(),value);if(linked.contains(value,size))tlsSymbols.add(new ElfTlsSymbol(text,offset,size,section,binding,visibility,row.type()==11,i));}if(value>=0&&linked.contains(value,size))symbols.add(new NativeSymbol(text,value,section,size,row.type()==2?"ELF_SYMTAB":"ELF_DYNSYM"));}
        }
        return new Image(0,sections,symbols,tls,tlsSymbols);
    }
    private static Image peImage(Bytes in,Map<String,Object> actual){
        long pe=in.u32(60);require(in.u16(0)==0x5a4d&&in.u32(pe)==0x4550,"Contribution PE image identity differs");long coff=pe+4,optional=coff+20,base=in.u64(optional+24),count=in.u16(coff+2),table=optional+in.u16(coff+16);List<NativeSection> sections=new ArrayList<>();List<NativeSymbol> symbols=new ArrayList<>();
        for(int i=0;i<count;i++){in.step();long p=table+40L*i,flags=in.u32(p+36),raw=in.u32(p+16),file=in.u32(p+20);String name=in.fixed(p,8);in.range(file,raw);sections.add(new NativeSection(i+1,name,null,add(base,in.u32(p+12)),Math.max(in.u32(p+8),raw),file,raw,(flags&0x20000000L)!=0,name.equals(".tls")));}
        long symoff=in.u32(coff+8),nsyms=in.u32(coff+12);if(symoff!=0&&nsyms!=0){in.range(symoff,mul(nsyms,18));long strings=symoff+18*nsyms,strsize=in.u32(strings);in.range(strings,strsize);
            for(long index=0;index<nsyms;){in.step();long p=symoff+18*index;int aux=in.u8(p+17),sect=(short)in.u16(p+12);require(aux<nsyms-index,"Linked PE COFF symbol auxiliary span differs");String name;if(in.u32(p)==0){long offset=in.u32(p+4);require(offset>=4&&offset<strsize,"Linked PE COFF symbol string offset differs");name=in.string(strings+offset,strings+strsize);}else name=in.fixed(p,8);if(sect>0&&sect<=sections.size()){
                    NativeSection section=sections.get(sect-1);long address=add(section.address(),in.u32(p+8));if(section.contains(address,0))symbols.add(new NativeSymbol(name,address,sect,null,"PE_COFF_SYMBOL"));}index+=1+aux;}}
        for(Object item:Json.array(actual.get("exports"))){Map<String,Object> export=Json.object(item);if(export.get("name") instanceof String name&&!"FORWARDER".equals(export.get("kind"))){long address=add(base,number(export.get("rva")));for(NativeSection section:sections)if(section.contains(address,1)){symbols.add(new NativeSymbol(name,address,section.index(),null,"PE_EXPORT"));break;}}}
        return new Image(base,sections,symbols);
    }
    private static Image machImage(Bytes in){
        require(in.u32(0)==0xfeedfacfL,"Contribution Mach-O image identity differs");long commands=in.u32(16),end=32+in.u32(20),symoff=0,nsyms=0,stroff=0,strsize=0,base=-1;List<NativeSection> sections=new ArrayList<>();List<NativeSymbol> symbols=new ArrayList<>();
        for(long p=32,i=0;i<commands;i++){in.step();long cmd=in.u32(p),size=in.u32(p+4);require(size>=8&&size<=end-p,"Linked Mach contribution command extent differs");if(cmd==25){long n=in.u32(p+64),initial=in.u32(p+60);require(size==72+80*n,"Linked Mach section command count differs");if("__TEXT".equals(in.fixed(p+8,16))){require(base<0&&in.u64(p+40)==0,"Linked Mach image has ambiguous file-header base");base=in.u64(p+24);}for(long j=0;j<n;j++){
                long q=p+72+j*80,flags=in.u32(q+64),kind=flags&255,extent=in.u64(q+40),raw=Set.of(1L,12L,18L).contains(kind)?0:extent;long file=in.u32(q+48);if(raw>0)in.range(file,raw);sections.add(new NativeSection(sections.size()+1,in.fixed(q,16),in.fixed(q+16,16),in.u64(q+32),extent,file,raw,(flags&0x80000400L)!=0&&(initial&4)!=0,kind==17||kind==18||kind==19));}}
            else if(cmd==2){symoff=in.u32(p+8);nsyms=in.u32(p+12);stroff=in.u32(p+16);strsize=in.u32(p+20);}p+=size;}
        if(nsyms!=0){in.range(symoff,mul(nsyms,16));in.range(stroff,strsize);for(long i=0;i<nsyms;i++){in.step();long p=symoff+i*16,name=in.u32(p),value=in.bits64(p+8);int type=in.u8(p+4),sect=in.u8(p+5);if((type&0xe0)!=0||(type&14)!=14||sect==0||sect>sections.size()||name==0)continue;require(name<strsize,"Linked Mach symbol string index outside actual table");NativeSection section=sections.get(sect-1);if(value>=0&&section.contains(value,0))symbols.add(new NativeSymbol(in.string(stroff+name,stroff+strsize),value,sect,null,"MACH_NLIST"));}}
        require(base>=0,"Linked Mach image header base unavailable");return new Image(base,sections,symbols);
    }

    private static NativeMap readMap(R8EvidenceStore store,ContentRef map,long maximum,Command command,Image image,R8SymbolJson.Checkpoint check){
        Map<String,Object> qual=store.readJson(command.tool().actualQualification());
        if(!map.present())return new NativeMap(Objects.toString(qual.get("actual_link_map_format"),""),"UNKNOWN",List.of(),List.of(),List.of(),"Guarded actual map output unavailable");
        if(maximum<0||map.sizeBytes()>maximum)throw limit("Actual linker contribution map exceeds admitted file capacity");
        return readMap(qual,store.readVerified(map),command.target(),command.destination(),image,check);
    }
    private static NativeMap readMap(Map<String,Object> qual,byte[] bytes,Target target,Path destination,Image image,R8SymbolJson.Checkpoint check){
        String actual=Objects.toString(qual.get("actual_link_map_format"),"");String expected=switch(target){case T_LX,T_LA,T_LR->"GNU_LD_MAP/1";case T_WX,T_WA->"MSVC_LINK_MAP/1";case T_MX,T_MA->"LD64_MAP/1";};
        if(!expected.equals(actual))return new NativeMap(actual,"UNKNOWN",List.of(),List.of(),List.of(),"Actual linker map format has no exact reader qualification");
        String text;
        try{String encoding=Objects.toString(qual.get("actual_link_map_encoding"),"UTF-8");if(!Set.of("UTF-8","windows-31j","windows-1252").contains(encoding))return new NativeMap(actual,"UNKNOWN",List.of(),List.of(),List.of(),"Actual map encoding unadmitted");text=Charset.forName(encoding).newDecoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString();}
        catch(CharacterCodingException invalid){return new NativeMap(actual,"UNKNOWN",List.of(),List.of(),List.of(),"Actual linker map encoding differs from qualified reader");}
        try{String[] lines=text.split("\\R",-1);NativeMap parsed=switch(target){case T_LX,T_LA,T_LR->gnuMap(lines,destination,actual,check);case T_WX,T_WA->msvcMap(lines,image,actual,check);case T_MX,T_MA->darwinMap(lines,target,destination,image,actual,check);};
            return "OBSERVED".equals(parsed.state())?parsed:new NativeMap(actual,parsed.state(),List.of(),List.of(),parsed.groups(),parsed.reason());}
        catch(IllegalArgumentException|ArithmeticException malformed){return new NativeMap(actual,"UNKNOWN",List.of(),List.of(),List.of(),"Actual linker map row geometry is not recognized");}
    }
    private static final String HEX="0[xX][0-9A-Fa-f]+",PLAIN="[0-9A-Fa-f]+";
    private static final Pattern GNU_INPUT=Pattern.compile("^\\s+(\\.[^\\s]+|COMMON)\\s+("+HEX+")\\s+("+HEX+")\\s+(.+?)\\s*$"),GNU_CONT=Pattern.compile("^\\s+("+HEX+")\\s+("+HEX+")\\s+(.+?)\\s*$"),GNU_NAME=Pattern.compile("^\\s+(\\.[^\\s]+|COMMON)\\s*$"),GNU_SYMBOL=Pattern.compile("^\\s+("+HEX+")\\s+([^\\s=]+)\\s*$"),GNU_OUTPUT=Pattern.compile("^(\\.[^\\s]+)\\s+("+HEX+")\\s+("+HEX+").*$");
    private static NativeMap gnuMap(String[] lines,Path destination,String format,R8SymbolJson.Checkpoint check){
        List<MapSpan> spans=new ArrayList<>();List<MapSymbol> symbols=new ArrayList<>();List<Object> groups=new ArrayList<>();boolean live=false,discarded=false,header=false,outputMatch=true;String pending=null,output=null,priorOwner=null;long priorStart=0,priorSize=0;
        for(String line:lines){check.check();String trimmed=line.trim();if(trimmed.equals("Discarded input sections")){discarded=true;live=false;continue;}if(trimmed.equals("Linker script and memory map")){live=true;discarded=false;header=true;continue;}if(trimmed.equals("Memory Configuration")){discarded=false;continue;}if(!live&&!discarded)continue;
            if(live&&trimmed.startsWith("OUTPUT(")){outputMatch=trimmed.startsWith("OUTPUT("+destination.toString()+" ");continue;}
            Matcher m=GNU_OUTPUT.matcher(line);if(live&&m.matches()){output=m.group(1);groups.add(Json.obj("section",output,"address",num(hex(m.group(2))),"bytes",num(hex(m.group(3)))));priorOwner=null;pending=null;continue;}
            if(live&&line.matches("^\\.[^\\s]+\\s*$")){output=trimmed;priorOwner=null;pending=null;continue;}
            m=GNU_INPUT.matcher(line);String sourceName=null,owner=null;long address=0,bytes=0;
            if(m.matches()){sourceName=m.group(1);address=hex(m.group(2));bytes=hex(m.group(3));owner=m.group(4);}
            else if(pending!=null&&(m=GNU_CONT.matcher(line)).matches()){sourceName=pending;address=hex(m.group(1));bytes=hex(m.group(2));owner=m.group(3);}
            if(sourceName!=null){spans.add(new MapSpan(owner,sourceName,discarded?null:output,address,bytes,discarded));priorOwner=owner;priorStart=address;priorSize=bytes;pending=null;continue;}
            m=GNU_NAME.matcher(line);if(m.matches()){pending=m.group(1);priorOwner=null;continue;}
            m=GNU_SYMBOL.matcher(line);if(m.matches()&&priorOwner!=null){address=hex(m.group(1));if(address>=priorStart&&address-priorStart<=priorSize)symbols.add(new MapSymbol(priorOwner,m.group(2),address,null,discarded));}
            else if(!trimmed.isEmpty()&&!trimmed.startsWith("0x"))priorOwner=null;
        }
        return new NativeMap(format,header&&outputMatch?"OBSERVED":"UNKNOWN",spans,symbols,groups,header&&outputMatch?null:"GNU linker memory map header or output path differs");
    }
    private static final Pattern PE_BASE=Pattern.compile("^\\s*Preferred load address is\\s+("+PLAIN+")\\s*$",Pattern.CASE_INSENSITIVE),PE_GROUP=Pattern.compile("^\\s*("+PLAIN+"):("+PLAIN+")\\s+("+PLAIN+")[Hh]\\s+(\\S+)\\s+(\\S+)\\s*$"),PE_PUBLIC=Pattern.compile("^\\s*("+PLAIN+"):("+PLAIN+")\\s+(\\S+)\\s+("+PLAIN+")\\s+(.+?)\\s*$");
    private static NativeMap msvcMap(String[] lines,Image image,String format,R8SymbolJson.Checkpoint check){
        List<MapSymbol> symbols=new ArrayList<>();List<Object> groups=new ArrayList<>();boolean publicRows=false,seenBase=false,header=false;for(String line:lines){check.check();Matcher m=PE_BASE.matcher(line);if(m.matches()){if(hex(m.group(1))!=image.base())return new NativeMap(format,"UNKNOWN",List.of(),List.of(),List.of(),"MSVC map preferred base differs from linked PE image");seenBase=true;continue;}
            String trimmed=line.trim();if(trimmed.contains("Publics by Value")&&trimmed.contains("Rva+Base")){publicRows=true;header=true;continue;}if(trimmed.equals("Static symbols")){publicRows=true;continue;}if(trimmed.startsWith("entry point at")){publicRows=false;continue;}
            if(!publicRows){m=PE_GROUP.matcher(line);if(m.matches()){int index=integer(hex(m.group(1)));NativeSection s=image.section(index);if(s!=null){long address=add(s.address(),hex(m.group(2))),bytes=hex(m.group(3));if(s.contains(address,bytes))groups.add(Json.obj("section",m.group(4),"class",m.group(5),"address",num(address),"bytes",num(bytes)));}}continue;}
            m=PE_PUBLIC.matcher(line);if(m.matches()){int index=integer(hex(m.group(1)));NativeSection section=image.section(index);if(section==null)continue;long address=hex(m.group(4));if(address!=add(section.address(),hex(m.group(2)))||!section.contains(address,0))continue;String owner=m.group(5).trim();while(owner.startsWith("f ")||owner.startsWith("i "))owner=owner.substring(2).stripLeading();symbols.add(new MapSymbol(owner,m.group(3),address,null,false));}
        }return new NativeMap(format,seenBase&&header?"OBSERVED":"UNKNOWN",List.of(),symbols,groups,seenBase&&header?null:"MSVC map preferred base or public symbol header absent");
    }
    private static final Pattern DARWIN_FILE=Pattern.compile("^\\s*\\[\\s*([0-9]+)\\]\\s+(.+?)\\s*$"),DARWIN_SECTION=Pattern.compile("^\\s*("+HEX+")\\s+("+HEX+")\\s+(\\S+)\\s+(\\S+)\\s*$"),DARWIN_SYMBOL=Pattern.compile("^\\s*("+HEX+"|<<dead>>)\\s+("+HEX+")\\s+\\[\\s*([0-9]+)\\]\\s+(.+?)\\s*$");
    private static NativeMap darwinMap(String[] lines,Target target,Path destination,Image image,String format,R8SymbolJson.Checkpoint check){
        Map<Integer,String> files=new HashMap<>();List<MapSymbol> symbols=new ArrayList<>();List<Object> groups=new ArrayList<>();int state=0;boolean arch=false,path=false,header=false;
        for(String line:lines){check.check();String trimmed=line.trim();if(trimmed.startsWith("# Path:")){path=trimmed.substring(7).trim().equals(destination.toString());continue;}if(trimmed.startsWith("# Arch:")){arch=trimmed.substring(7).trim().equals(target==Target.T_MX?"x86_64":"arm64");continue;}if(trimmed.equals("# Object files:")){state=1;continue;}if(trimmed.equals("# Sections:")){state=2;continue;}if(trimmed.equals("# Symbols:")){state=3;header=true;continue;}if(trimmed.startsWith("# Dead Stripped Symbols:")){state=4;continue;}if(trimmed.isEmpty()||trimmed.startsWith("#"))continue;
            if(state==1){Matcher m=DARWIN_FILE.matcher(line);if(m.matches())files.put(Integer.parseInt(m.group(1)),m.group(2));}
            else if(state==2){Matcher m=DARWIN_SECTION.matcher(line);if(m.matches()){long address=hex(m.group(1)),bytes=hex(m.group(2));NativeSection section=image.section(address,bytes,m.group(4),m.group(3));if(section!=null)groups.add(Json.obj("segment",m.group(3),"section",m.group(4),"address",num(address),"bytes",num(bytes)));}}
            else if(state>=3){Matcher m=DARWIN_SYMBOL.matcher(line);if(m.matches()){String owner=files.get(Integer.parseInt(m.group(3)));if(owner==null)continue;boolean dead=state==4||m.group(1).equals("<<dead>>");symbols.add(new MapSymbol(owner,m.group(4),dead?0:hex(m.group(1)),hex(m.group(2)),dead));}}
        }
        return new NativeMap(format,path&&arch&&header?"OBSERVED":"UNKNOWN",List.of(),symbols,groups,path&&arch&&header?null:"Apple linker map path, architecture or symbol header differs");
    }
    private record TargetValue(BigInteger value,NativeSection section,String name){}
    private static TargetValue target(Source source,String id,Map<SectionKey,List<Placement>> places,Map<SymbolKey,Symbol> symbols,Map<SymbolKey,SymbolKey> selected){
        String object=source.staged().objectId();SymbolKey key=new SymbolKey(object,id);Symbol symbol=symbols.get(key);
        if(symbol==null){if(source.sections().containsKey(id)){Where at=where(places,new SectionKey(object,id),0,0);if(at!=null)return new TargetValue(BigInteger.valueOf(at.address()),at.place().nativeSection(),id);}return null;}
        if(symbol.definition().equals("UNDEFINED")){SymbolKey actual=selected.get(key);if(actual==null||actual.equals(key))return null;key=actual;symbol=symbols.get(key);if(symbol==null)return null;}
        if(symbol.definition().equals("ABSOLUTE"))return new TargetValue(symbol.absoluteValue(),null,symbol.name());
        if(!symbol.definition().equals("SECTION"))return null;Where at=where(places,new SectionKey(key.object(),symbol.sectionId()),symbol.offset(),0);
        return at==null?null:new TargetValue(BigInteger.valueOf(at.address()),at.place().nativeSection(),symbol.name());
    }
    private static TargetValue target(Source source,String id,Map<SectionKey,List<Placement>> places,Map<SymbolKey,Symbol> symbols,Map<SymbolKey,SymbolKey> selected,Map<SymbolKey,TargetValue> external){
        TargetValue actual=target(source,id,places,symbols,selected);return actual==null?external.get(new SymbolKey(source.staged().objectId(),id)):actual;
    }
    private record TlsPair(Relocation descriptor,Relocation call,long start){}
    private static final byte[] TLS_SOURCE=HexFormat.of().parseHex("488d0500000000ff10644803042500000000");
    private static final Map<String,byte[]> TLS_FORMS=Map.of(
            "TLSDESC_UNRELAXED",TLS_SOURCE,
            "TLSDESC_TO_LE",HexFormat.of().parseHex("48c7c0000000006690644803042500000000"),
            "TLSDESC_TO_IE",HexFormat.of().parseHex("488b05000000006690644803042500000000"));
    /** Exact paired source recipe from D15-TLS-LINUX-X64-TLSDESC. The source
     * relocation retains logical A=0 and next-PC bias 4 (ELF RELA A=-4). */
    private static TlsPair tlsPair(Source source,Relocation member){
        if(source.staged().plan().target()!=Target.T_LX||member.pairGroup()==null)return null;
        List<Relocation> group=source.staged().plan().relocations().stream().filter(r->member.pairGroup().equals(r.pairGroup())).toList();if(group.size()!=2)return null;
        Relocation descriptor=group.stream().filter(r->r.kind().equals("R_X86_64_GOTPC32_TLSDESC")).findFirst().orElse(null),call=group.stream().filter(r->r.kind().equals("R_X86_64_TLSDESC_CALL")).findFirst().orElse(null);
        if(descriptor==null||call==null||!descriptor.sectionId().equals(call.sectionId())||!descriptor.targetId().equals(call.targetId())||descriptor.offset()<3||call.offset()!=descriptor.offset()+4||descriptor.width()!=32||!descriptor.mask().equals(mask(32))||call.width()!=0||call.mask().signum()!=0||descriptor.addend().signum()!=0||call.addend().signum()!=0||!"NEXT_INSTRUCTION".equals(descriptor.pcAnchor())||!bias(descriptor).equals(BigInteger.valueOf(4))||!"INSTRUCTION_START".equals(call.pcAnchor())||!"lea/64".equals(descriptor.form())||!"call.indirect/rm64".equals(call.form()))return null;
        long start=descriptor.offset()-3;SourceSection material=source.sections().get(descriptor.sectionId());if(material==null||!"CODE".equals(material.section().kind())||start>material.raw()-TLS_SOURCE.length)return null;
        if(source.staged().plan().relocations().stream().anyMatch(r->r.sectionId().equals(descriptor.sectionId())&&r!=descriptor&&r!=call&&r.offset()<start+18&&start<r.offset()+r.patchSpan()))return null;
        int file=integer(material.file()+start);return Arrays.equals(TLS_SOURCE,Arrays.copyOfRange(source.bytes(),file,file+TLS_SOURCE.length))?new TlsPair(descriptor,call,start):null;
    }
    /** Every byte except the exact four-byte immediate/displacement is fixed. */
    private static String tlsRewrite(Bytes image,long file){
        for(var form:TLS_FORMS.entrySet()){byte[] expected=form.getValue();boolean exact=true;for(int i=0;i<expected.length;i++){if(i>=3&&i<7)continue;if(image.u8(file+i)!=(expected[i]&255)){exact=false;break;}}if(exact)return form.getKey();}return null;
    }
    private static Map<String,Object> tlsRelocation(Map<String,Object> result,Bytes image,Image linked,Source source,Relocation r,Map<SectionKey,List<Placement>> places,Map<SymbolKey,Symbol> symbols,Map<SymbolKey,SymbolKey> selected,Map<Long,List<Map<String,Object>>> dynamic){
        TlsPair pair=tlsPair(source,r);if(pair==null)return unresolved(result,"Actual TLS descriptor source lacks exact adopted 18-byte paired recipe");String object=source.staged().objectId();Where group=where(places,new SectionKey(object,r.sectionId()),pair.start(),18);
        if(group==null||group.place().ownerEvidence()==null||!group.place().nativeSection().execute()||!group.place().nativeSection().material(group.address(),18))return unresolved(result,"Actual complete TLS descriptor group lacks unique owner-bound executable placement");long file=group.place().nativeSection().fileAt(group.address());String rewrite=tlsRewrite(image,file);if(rewrite==null)return unresolved(result,"Actual TLS descriptor group differs from all adopted exact recipes");
        SymbolKey targetKey=new SymbolKey(object,r.targetId());Symbol original=symbols.get(targetKey);if(original==null||!"TLS".equals(original.kind())||"WEAK".equals(original.binding()))return unresolved(result,"Actual TLS source target is not a nonweak typed TLS symbol");
        if("UNDEFINED".equals(original.definition()))targetKey=selected.get(targetKey);Symbol target=targetKey==null?null:symbols.get(targetKey);
        if(target==null||!"TLS".equals(target.kind())||!"SECTION".equals(target.definition())||target.size()<=0||"WEAK".equals(target.binding())||linked.tls()==null)return unresolved(result,"Actual native selected TLS definition or template unavailable");
        Where tls=where(places,new SectionKey(targetKey.object(),target.sectionId()),target.offset(),target.size());if(tls==null||tls.place().ownerEvidence()==null||!tls.place().nativeSection().tls())return unresolved(result,"Actual source TLS variable lacks unique owner-bound typed template placement");ElfTls template=linked.tls();long offset=tls.address()-template.address();
        if(offset<0||offset>template.memory()||target.size()>template.memory()-offset||offset%target.alignment()!=0)return unresolved(result,"Actual selected TLS symbol extent/alignment exceeds observed PT_TLS template");
        List<ElfTlsSymbol> actualSymbols=linked.tlsSymbols().stream().filter(s->s.name().equals(target.name())&&s.offset()==offset&&s.size()==target.size()&&s.section()==tls.place().nativeSection().index()&&s.binding()!=2).toList();
        if(actualSymbols.isEmpty()||actualSymbols.stream().anyMatch(s->s.binding()!=0&&s.visibility()==0&&!template.executable()))return unresolved(result,"Actual independent TLS symbol table does not establish selected nonpreemptible definition");
        Map<String,Object> proof=Json.obj("recipe","D15-TLS-LINUX-X64-TLSDESC","rewrite",rewrite,"pair_group",r.pairGroup(),"descriptor_intent_id",pair.descriptor().id(),"call_intent_id",pair.call().id(),"recipe_address",num(group.address()),"recipe_bytes",HexFormat.of().formatHex(image.bytes,integer(file),integer(file+18)),"source_recipe_bytes",HexFormat.of().formatHex(TLS_SOURCE),"target_object_id",targetKey.object(),"target_symbol_id",target.id(),"tls_symbol",target.name(),"tls_symbol_offset",num(offset),"tls_symbol_bytes",num(target.size()),"tls_symbol_alignment",num(target.alignment()),"actual_tls_template",template.wire(),"actual_tls_symbol_rows",actualSymbols.stream().map(s->Json.obj("table",s.dynamic()?"ELF_DYNSYM":"ELF_SYMTAB","symbol_index",num(s.ordinal()),"binding",num(s.binding()),"visibility",num(s.visibility()),"section_index",num(s.section()),"offset",num(s.offset()),"size",num(s.size()))).toList(),"runtime_tls_observation","NOT_RUN");
        long immediate=(int)image.u32(file+3);boolean staticRec=false;
        if("TLSDESC_TO_LE".equals(rewrite)){
            Long expected=staticTpoff(template,offset);if(expected==null||!fitsSigned(BigInteger.valueOf(expected),32)||immediate!=expected)return unresolved(result,"Actual local-exec TLS offset is not the proven main image Variant-II template displacement");proof.put("expected_tpoff",Long.toString(expected));proof.put("actual_encoded_tpoff",Long.toString(immediate));staticRec=true;
        }else{
            long entry;try{entry=Math.addExact(Math.addExact(group.address(),7),immediate);}catch(ArithmeticException overflow){return unresolved(result,"Actual TLS GOT descriptor displacement overflows linked address");}
            int extent="TLSDESC_UNRELAXED".equals(rewrite)?16:8;NativeSection got=linked.section(entry,extent,null,null);if(got==null||got.execute()||got.tls()||!Set.of(".got",".got.plt").contains(got.name())||entry%8!=0||!got.material(entry,extent))return unresolved(result,"Actual TLS descriptor does not reach an exact linked GOT entry");
            List<Map<String,Object>> records=dynamic.getOrDefault(entry,List.of());proof.put("got_address",num(entry));proof.put("got_bytes",num(extent));proof.put("actual_got_file_bytes",HexFormat.of().formatHex(image.bytes,integer(got.fileAt(entry)),integer(got.fileAt(entry)+extent)));proof.put("actual_dynamic_site_records",records);
            if(records.size()==1){Map<String,Object> record=records.get(0);String expectedType=extent==16?"R_X86_64_TLSDESC":"R_X86_64_TPOFF64";if(!expectedType.equals(record.get("type"))||number(record.get("width"))!=extent||record.get("symbol_index")==null||record.get("addend")==null)return unresolved(result,"Actual TLS GOT record type or geometry differs");long symbolIndex=number(record.get("symbol_index")),addend=number(record.get("addend"));
                boolean binding=symbolIndex==0&&addend==offset&&"".equals(record.get("symbol"))||symbolIndex>0&&addend==0&&target.name().equals(record.get("symbol"))&&actualSymbols.stream().anyMatch(s->s.dynamic()&&s.ordinal()==symbolIndex);
                if(!binding)return unresolved(result,"Actual dynamic TLS GOT record does not bind the exact selected TLS symbol/offset");
            }else if(records.isEmpty()&&extent==8){
                Long expected=staticTpoff(template,offset);if(expected==null||image.bits64(got.fileAt(entry))!=expected||dynamic.entrySet().stream().anyMatch(e->e.getKey()<entry+8&&e.getValue().stream().anyMatch(row->e.getKey()+number(row.get("width"))>entry)))return unresolved(result,"Actual static initial-exec GOT word differs from proven main image Variant-II TLS offset");proof.put("expected_tpoff",Long.toString(expected));staticRec=true;
            }else return unresolved(result,"Actual TLS descriptor requires exactly one matching dynamic binding record");
        }
        result.put("actual_tls_link_binding",proof);result.put("actual_target_address",num(tls.address()));result.put("actual_target_name",target.name());if(staticRec){result.put("state","STATIC_FIELD_OBSERVED");result.put("reason","Exact adopted static TLS rewrite and independent selected template offset binding observed");return result;}
        return dynamicObserved(result,"Exact adopted TLS rewrite and independently bound GOT relocation observed; actual loaded worker TLS remains required");
    }
    private static Long staticTpoff(ElfTls tls,long symbolOffset){
        long align=Math.max(1,tls.alignment());if(!tls.executable()||(align&(align-1))!=0||tls.address()%align!=0)return null;
        try{return Math.subtractExact(symbolOffset,Math.multiplyExact(Math.floorDiv(Math.addExact(tls.memory(),align-1),align),align));}catch(ArithmeticException overflow){return null;}
    }
    private record GdPair(Relocation high,Relocation low,Relocation call){}
    private record GdCoordinates(long descriptor,long resolverPlt){}
    private static GdPair gdPair(Source source,Relocation member){
        Target target=source.staged().plan().target();if(target!=Target.T_LA&&target!=Target.T_LR)return null;
        boolean arm=target==Target.T_LA;String highKind=arm?"R_AARCH64_TLSGD_ADR_PAGE21":"R_RISCV_TLS_GD_HI20",lowKind=arm?"R_AARCH64_TLSGD_ADD_LO12_NC":"R_RISCV_PCREL_LO12_I",callKind=arm?"R_AARCH64_CALL26":"R_RISCV_CALL_PLT";
        if(!Set.of(highKind,lowKind,callKind).contains(member.kind()))return null;
        List<Relocation> relocs=source.staged().plan().relocations();List<Relocation> highs=relocs.stream().filter(r->highKind.equals(r.kind())&&r.sectionId().equals(member.sectionId())&&
                (r==member||lowKind.equals(member.kind())&&Objects.equals(r.pairGroup(),member.pairGroup())||callKind.equals(member.kind())&&r.offset()+8==member.offset())).toList();
        if(highs.size()!=1)return null;Relocation high=highs.get(0);if(high.pairGroup()==null||high.addend().signum()!=0)return null;
        List<Relocation> group=relocs.stream().filter(r->high.pairGroup().equals(r.pairGroup())).toList();if(group.size()!=2)return null;
        Relocation low=group.stream().filter(r->lowKind.equals(r.kind())).findFirst().orElse(null);
        List<Relocation> calls=relocs.stream().filter(r->callKind.equals(r.kind())&&high.sectionId().equals(r.sectionId())&&r.offset()==high.offset()+8).toList();
        if(low==null||calls.size()!=1||!low.sectionId().equals(high.sectionId())||low.offset()!=high.offset()+4||low.addend().signum()!=0||!low.targetId().equals(arm?high.targetId():high.pairGroup()))return null;
        Relocation call=calls.get(0);if(call.addend().signum()!=0||member!=high&&member!=low&&member!=call)return null;
        SourceSection section=source.sections().get(high.sectionId());int extent=arm?12:16;
        if(section==null||!section.section().kind().equals("CODE")||high.offset()>section.raw()-extent)return null;
        int file=integer(section.file()+high.offset());byte[] expected=HexFormat.of().parseHex(arm?"000000900000009100000094":"170500001305050097000000e7800000");
        if(!Arrays.equals(expected,Arrays.copyOfRange(source.bytes(),file,file+extent)))return null;
        if(relocs.stream().anyMatch(r->r!=high&&r!=low&&r!=call&&r.sectionId().equals(high.sectionId())&&r.offset()<high.offset()+extent&&high.offset()<r.offset()+r.patchSpan()))return null;
        return new GdPair(high,low,call);
    }
    private static long armPage(long word,long pc){long immediate=((word>>>5)&0x7ffffL)*4+((word>>>29)&3);return Math.addExact(pc&-4096L,((immediate<<43)>>43)*4096);}
    private static long rvPair(long high,long low,long pc){return Math.addExact(pc,Math.addExact((int)(high&0xfffff000L),(int)low>>20));}
    private static GdCoordinates gdCoordinates(Bytes image,long file,long address,boolean arm){
        long hi=image.u32(file),lo=image.u32(file+4),call=image.u32(file+8);
        if(arm){
            if((hi&0x9f00001fL)!=0x90000000L||(lo&0xffc003ffL)!=0x91000000L||(call&0xfc000000L)!=0x94000000L)return null;
            long descriptor=Math.addExact(armPage(hi,address),(lo>>>10)&0xfffL),target=Math.addExact(address+8,(((call&0x3ffffffL)<<38)>>38)*4);
            return new GdCoordinates(descriptor,target);
        }
        long jump=image.u32(file+12);
        if((hi&0xfffL)!=0x517L||(lo&0xfffffL)!=0x50513L||(call&0xfffL)!=0x97L||(jump&0xfffffL)!=0x80e7L)return null;
        return new GdCoordinates(rvPair(hi,lo,address),rvPair(call,jump,address+8));
    }
    // Standard non-BTI/non-PAC AArch64 PLT (SysV ABI 2025Q1), and the
    // 16-byte LP64D PLT from RISC-V psABI v1.0. Prove the actual slot, not just a branch into .plt.
    private static Long resolverGot(Bytes image,long file,long address,boolean arm){
        long high=image.u32(file),load=image.u32(file+4),third=image.u32(file+8),last=image.u32(file+12);
        if(arm){
            if((high&0x9f00001fL)!=0x90000010L||(load&0xffc003ffL)!=0xf9400211L||(third&0xffc003ffL)!=0x91000210L||last!=0xd61f0220L)return null;
            long offset=((load>>>10)&0xfffL)*8;if(offset!=((third>>>10)&0xfffL))return null;return Math.addExact(armPage(high,address),offset);
        }
        if((high&0xfffL)!=0xe17L||(load&0xfffffL)!=0xe3e03L||third!=0x000e0367L||last!=0x00000013L)return null;
        return rvPair(high,load,address);
    }
    private static boolean tlsEntryRecord(Map<String,Object> row,String expected,long symbolOffset,String name,List<ElfTlsSymbol> actualSymbols){
        if(!expected.equals(row.get("type"))||number(row.get("width"))!=8||row.get("symbol_index")==null||row.get("addend")==null)return false;
        long index=number(row.get("symbol_index")),addend=Long.parseLong(Json.text(row.get("addend")));
        return index==0&&"".equals(row.get("symbol"))&&addend==symbolOffset||index>0&&addend==0&&name.equals(row.get("symbol"))&&actualSymbols.stream().anyMatch(s->s.dynamic()&&s.ordinal()==index);
    }
    private static boolean exactGot(NativeSection got,long address,long bytes){return got!=null&&!got.execute()&&!got.tls()&&Set.of(".got",".got.plt").contains(got.name())&&address%8==0&&got.material(address,bytes);}
    private static Map<String,Object> gdRelocation(Map<String,Object> result,Bytes image,Image linked,Source source,GdPair pair,Relocation member,
            Map<SectionKey,List<Placement>> places,Map<SymbolKey,Symbol> symbols,Map<SymbolKey,SymbolKey> selected,Map<Long,List<Map<String,Object>>> dynamic){
        boolean arm=source.staged().plan().target()==Target.T_LA;String object=source.staged().objectId();int extent=arm?12:16;
        Where group=where(places,new SectionKey(object,pair.high().sectionId()),pair.high().offset(),extent);
        if(group==null||group.place().ownerEvidence()==null||!group.place().nativeSection().execute()||!group.place().nativeSection().material(group.address(),extent))return unresolved(result,"Actual full GD TLS group lacks a unique owner-bound executable placement");
        if(!arm){TargetValue anchor=target(source,pair.low().targetId(),places,symbols,selected);if(anchor==null||!anchor.value().equals(BigInteger.valueOf(group.address())))return unresolved(result,"Actual RV64 GD low relocation lacks exact linked AUIPC anchor");}
        Symbol resolver=symbols.get(new SymbolKey(object,pair.call().targetId()));
        if(resolver==null||!"FUNCTION".equals(resolver.kind())||!"__tls_get_addr".equals(resolver.name())||!"UNDEFINED".equals(resolver.definition())||"WEAK".equals(resolver.binding()))return unresolved(result,"Actual GD TLS source resolver is not the exact admitted native dependency");
        long file=group.place().nativeSection().fileAt(group.address());GdCoordinates coordinates=gdCoordinates(image,file,group.address(),arm);
        if(coordinates==null)return unresolved(result,"Actual linked GD TLS instructions differ from the unrelaxed adopted recipe");
        SymbolKey key=new SymbolKey(object,pair.high().targetId());Symbol original=symbols.get(key);if(original==null||!"TLS".equals(original.kind())||"WEAK".equals(original.binding()))return unresolved(result,"Actual GD TLS target is not a nonweak typed TLS symbol");
        if("UNDEFINED".equals(original.definition()))key=selected.get(key);Symbol target=key==null?null:symbols.get(key);
        if(target==null||!"TLS".equals(target.kind())||!"SECTION".equals(target.definition())||target.size()<=0||"WEAK".equals(target.binding())||linked.tls()==null)return unresolved(result,"Actual selected GD TLS definition or template unavailable");
        Where tls=where(places,new SectionKey(key.object(),target.sectionId()),target.offset(),target.size());if(tls==null||tls.place().ownerEvidence()==null||!tls.place().nativeSection().tls())return unresolved(result,"Actual GD TLS symbol lacks exact owner-bound template placement");
        ElfTls template=linked.tls();long offset=tls.address()-template.address();if(offset<0||offset>template.memory()||target.size()>template.memory()-offset||offset%target.alignment()!=0)return unresolved(result,"Actual GD TLS symbol exceeds selected template");
        List<ElfTlsSymbol> actualSymbols=linked.tlsSymbols().stream().filter(s->s.name().equals(target.name())&&s.offset()==offset&&s.size()==target.size()&&s.section()==tls.place().nativeSection().index()&&s.binding()!=2).toList();
        if(actualSymbols.isEmpty()||actualSymbols.stream().anyMatch(s->s.binding()!=0&&s.visibility()==0&&!template.executable()))return unresolved(result,"Actual GD TLS symbol table does not establish the selected nonpreemptible definition");
        long descriptor=coordinates.descriptor(),plt=coordinates.resolverPlt();NativeSection got=linked.section(descriptor,16,null,null),pltSection=linked.section(plt,16,null,null);
        if(!exactGot(got,descriptor,16)||pltSection==null||!pltSection.execute()||!Set.of(".plt",".plt.sec").contains(pltSection.name())||!pltSection.material(plt,16))return unresolved(result,"Actual GD TLS GOT pair or resolver PLT entry lacks exact native placement");
        long pltFile=pltSection.fileAt(plt);Long resolverGot=resolverGot(image,pltFile,plt,arm);if(resolverGot==null||!exactGot(linked.section(resolverGot,8,null,null),resolverGot,8)||resolverGot>=descriptor&&resolverGot<descriptor+16)return unresolved(result,"Actual GD resolver PLT does not address a separate exact GOT slot");
        List<Map<String,Object>> resolverRows=dynamic.getOrDefault(resolverGot,List.of());String jumpSlot=arm?"R_AARCH64_JUMP_SLOT":"R_RISCV_JUMP_SLOT";
        if(resolverRows.size()!=1||!jumpSlot.equals(resolverRows.get(0).get("type"))||number(resolverRows.get(0).get("width"))!=8||!"__tls_get_addr".equals(resolverRows.get(0).get("symbol"))||number(resolverRows.get(0).get("symbol_index"))<=0||!"0".equals(resolverRows.get(0).get("addend")))return unresolved(result,"Actual GD PLT slot does not bind exact __tls_get_addr dependency");
        List<Map<String,Object>> moduleRows=dynamic.getOrDefault(descriptor,List.of()),offsetRows=dynamic.getOrDefault(descriptor+8,List.of());
        String moduleKind=arm?"R_AARCH64_TLS_IMPDEF1":"R_RISCV_TLS_DTPMOD64",offsetKind=arm?"R_AARCH64_TLS_IMPDEF2":"R_RISCV_TLS_DTPREL64";
        if(moduleRows.isEmpty()){if(!template.executable()||image.bits64(got.fileAt(descriptor))<=0)return unresolved(result,"Actual GD TLS static module word lacks a selected executable template");}
        else if(moduleRows.size()!=1||!tlsEntryRecord(moduleRows.get(0),moduleKind,0,target.name(),actualSymbols))return unresolved(result,"Actual GD TLS descriptor lacks exact module relocation");
        // RISC-V psABI's DTPREL64 uses S+A-TLS_DTV_OFFSET (0x800).
        long expectedDtp=Math.subtractExact(offset,arm?0:2048);
        if(offsetRows.isEmpty()){if(image.bits64(got.fileAt(descriptor+8))!=expectedDtp)return unresolved(result,"Actual GD static DTPREL word differs from the exact typed TLS offset");}
        else if(offsetRows.size()!=1||!tlsEntryRecord(offsetRows.get(0),offsetKind,offset,target.name(),actualSymbols))return unresolved(result,"Actual GD TLS descriptor lacks exact offset relocation");
        Map<String,Object> proof=Json.obj("recipe",arm?"D15-TLS-LINUX-A64":"D15-TLS-LINUX-RV64","rewrite","GD_UNRELAXED","pair_group",pair.high().pairGroup(),"high_intent_id",pair.high().id(),"low_intent_id",pair.low().id(),"call_intent_id",pair.call().id(),"recipe_address",num(group.address()),"recipe_bytes",HexFormat.of().formatHex(image.bytes,integer(file),integer(file+extent)),"target_object_id",key.object(),"target_symbol_id",target.id(),"tls_symbol",target.name(),"tls_symbol_offset",num(offset),"tls_symbol_bytes",num(target.size()),"tls_symbol_alignment",num(target.alignment()),"actual_tls_template",template.wire(),"actual_tls_symbol_rows",actualSymbols.stream().map(s->Json.obj("table",s.dynamic()?"ELF_DYNSYM":"ELF_SYMTAB","symbol_index",num(s.ordinal()),"binding",num(s.binding()),"visibility",num(s.visibility()),"section_index",num(s.section()),"offset",num(s.offset()),"size",num(s.size()))).toList(),"got_address",num(descriptor),"got_bytes","16","expected_dtp_offset",Long.toString(expectedDtp),"actual_got_file_bytes",HexFormat.of().formatHex(image.bytes,integer(got.fileAt(descriptor)),integer(got.fileAt(descriptor)+16)),"actual_module_site_records",moduleRows,"actual_offset_site_records",offsetRows,"resolver_plt_address",num(plt),"resolver_plt_bytes",HexFormat.of().formatHex(image.bytes,integer(pltFile),integer(pltFile+16)),"resolver_got_address",num(resolverGot),"actual_resolver_site_record",resolverRows.get(0),"runtime_tls_observation","NOT_RUN");
        result.put("actual_tls_link_binding",proof);result.put("actual_target_address",num(member==pair.call()?plt:tls.address()));result.put("actual_target_name",member==pair.call()?resolver.name():target.name());
        return dynamicObserved(result,"Exact GD TLS argument pair and resolver PLT binding observed; actual loaded worker TLS and resolver still required");
    }
    private static Map<String,Object> relocation(Bytes image,Image linked,Source source,Relocation r,Map<SectionKey,List<Placement>> places,Map<SymbolKey,Symbol> symbols,Map<SymbolKey,SymbolKey> selected,Map<SymbolKey,TargetValue> external,Map<Long,List<Map<String,Object>>> dynamic,Map<String,Object> actual){
        String object=source.staged().objectId();Map<String,Object> result=Json.obj("object_id",object,"intent_id",r.id(),"kind",r.kind(),"source_section_id",r.sectionId(),"source_offset",num(r.offset()),"target_id",r.targetId(),"pair_group",r.pairGroup(),"logical_addend",r.addend().toString(),"mask",r.mask().toString(16));
        Where field=where(places,new SectionKey(object,r.sectionId()),r.offset(),r.patchSpan());if(field==null||!field.place().nativeSection().material(field.address(),r.patchSpan()))return unresolved(result,"Actual relocated source field has no unique materialized contribution");
        long address=field.address(),file=field.place().nativeSection().fileAt(address);SourceSection material=source.sections().get(r.sectionId());long stagedAt=material.file()+r.offset();
        result.put("linked_field_address",num(address));result.put("staged_field_bytes",HexFormat.of().formatHex(source.bytes(),integer(stagedAt),integer(stagedAt+r.patchSpan())));result.put("linked_field_bytes",HexFormat.of().formatHex(image.bytes,integer(file),integer(file+r.patchSpan())));
        BigInteger observed=readBits(image.bytes,file,r.patchSpan()).and(r.mask());result.put("actual_encoded_field_bits",observed.toString(16));List<Map<String,Object>> actualDynamic=dynamic.getOrDefault(address,List.of());result.put("actual_dynamic_site_records",actualDynamic);
        if(source.staged().plan().target()==Target.T_LX&&Set.of("R_X86_64_GOTPC32_TLSDESC","R_X86_64_TLSDESC_CALL").contains(r.kind()))return tlsRelocation(result,image,linked,source,r,places,symbols,selected,dynamic);
        GdPair pair=gdPair(source,r);if(pair!=null)return gdRelocation(result,image,linked,source,pair,r,places,symbols,selected,dynamic);
        if(Set.of(Target.T_MX,Target.T_MA).contains(source.staged().plan().target())&&(Set.of("X86_64_RELOC_TLV","ARM64_RELOC_TLVP_LOAD_PAGE21","ARM64_RELOC_TLVP_LOAD_PAGEOFF12").contains(r.kind())||Set.of("MACH_TLV_BOOTSTRAP","MACH_TLV_TEMPLATE").contains(r.form())))
            return machTlvRelocation(result,image,linked,source,r,field,places,symbols,selected,dynamic,actual);
        if(r.width()==0)return unresolved(result,"Zero-patch annotation needs exact linked instruction/optimization group evidence");
        TargetValue value=target(source,r.targetId(),places,symbols,selected,external);Symbol original=symbols.get(new SymbolKey(object,r.targetId()));String expectedName=original==null?null:original.name();
        if(value!=null){result.put("actual_target_address",value.value().toString());result.put("actual_target_name",value.name());}
        // Actual loader relocation at the same field can retain the typed target even before runtime application.
        if(r.pairGroup()==null&&wholeAddress(r.kind())&&r.width()==64&&actualDynamic.size()==1){
            Map<String,Object> record=actualDynamic.get(0);String type=Objects.toString(record.get("type"),""),table=Objects.toString(record.get("table"),"");String name=Objects.toString(record.get("symbol"),Objects.toString(record.get("name"),""));
            if(value!=null){BigInteger expected=value.value().add(r.addend());boolean exact=false;
                if(type.endsWith("RELATIVE")&&!type.endsWith("IRELATIVE")&&record.get("addend") instanceof String a)exact=expected.equals(new BigInteger(a));
                else if(table.equals("CHAINED_REBASE")&&record.get("target") instanceof String target)exact=expected.equals(new BigInteger(target))&&"0".equals(record.get("high8"));
                else if(type.equals("DIR64")&&record.get("original_word") instanceof String word)exact=expected.equals(new BigInteger(word));
                else if(table.equals("RELR")&&record.get("original_word") instanceof String word)exact=expected.equals(new BigInteger(word));
                if(exact){result.put("expected_logical_value",expected.toString());return dynamicObserved(result,"Actual runtime relocation binds exact observed linked target, loader effect separate");}
            }else if(expectedName!=null&&expectedName.equals(name)&&record.get("addend") instanceof String a&&r.addend().equals(new BigInteger(a))&&(type.endsWith("_64")||type.endsWith("ABS64")||table.equals("CHAINED_BIND"))){return dynamicObserved(result,"Actual dynamic address record binds original native symbol/addend, provider effect separate");}
            return unresolved(result,"Actual dynamic field exists but exact selected target/addend binding remains unverified");
        }
        String kind=r.kind();String geometry=Json.text(Json.object(r.row().get("geometry")).get("field_kind"));BigInteger p=BigInteger.valueOf(address),a=r.addend(),encoded,logical;
        if((kind.contains("GOT")||kind.equals("X86_64_RELOC_TLV"))&&geometry.equals("WHOLE_LE_FIELD")&&r.width()==32){
            BigInteger disp=signed(observed,32),entry=disp.add(p).add(bias(r)).subtract(a);if(entry.signum()>=0&&entry.bitLength()<63){List<Map<String,Object>> targets=dynamic.getOrDefault(entry.longValueExact(),List.of());result.put("actual_indirect_address",entry.toString());result.put("actual_indirect_site_records",targets);
                if(targets.size()==1&&expectedName!=null){Map<String,Object> target=targets.get(0);String name=Objects.toString(target.get("symbol"),Objects.toString(target.get("name"),""));if(expectedName.equals(name))return dynamicObserved(result,"Actual PC-relative field reaches dynamic entry bound to exact staged symbol; runtime TLS/GOT/provider proof required");}}
            return unresolved(result,"GOT/TLV entry or native relaxation lacks exact observed target evidence");
        }
        if(value==null)return unresolved(result,"Actual selected relocation target placement or provider address unresolved");
        if(kind.contains("GOT")||kind.contains("TLS")||kind.contains("TPOFF")||kind.contains("DTP")||kind.contains("TLV")||kind.contains("IMPORT"))return unresolved(result,"Native indirect/TLS relocation needs exact linker/runtime allocation and rewrite proof");
        BigInteger s=value.value(),x=s.add(a);
        if(r.pairGroup()!=null&&(kind.endsWith("SUBTRACTOR")||kind.endsWith("UNSIGNED"))){
            List<Relocation> group=source.staged().plan().relocations().stream().filter(q->r.pairGroup().equals(q.pairGroup())).toList();Relocation minus=group.stream().filter(q->q.kind().endsWith("SUBTRACTOR")).findFirst().orElse(null),plus=group.stream().filter(q->q.kind().endsWith("UNSIGNED")).findFirst().orElse(null);
            if(group.size()!=2||minus==null||plus==null||minus.offset()!=plus.offset())return unresolved(result,"Native paired difference relocation lacks exact retained pair");TargetValue lo=target(source,minus.targetId(),places,symbols,selected,external),hi=target(source,plus.targetId(),places,symbols,selected,external);
            if(lo==null||hi==null)return unresolved(result,"Native difference pair target placements unresolved");x=hi.value().add(plus.addend()).subtract(lo.value().add(minus.addend()));encoded=x;
        }else if(kind.endsWith("_SECTION")){if(value.section()==null||a.signum()!=0)return unresolved(result,"COFF section relocation lacks actual linked section ordinal");x=BigInteger.valueOf(value.section().index());encoded=x;}
        else if(kind.endsWith("_SECREL")){if(value.section()==null)return unresolved(result,"COFF section-relative relocation lacks actual linked section base");x=x.subtract(BigInteger.valueOf(value.section().address()));encoded=x;}
        else if(kind.endsWith("ADDR32NB")){x=x.subtract(BigInteger.valueOf(linked.base()));encoded=x;}
        else if(geometry.equals("A64_WORD")){
            if(kind.equals("R_AARCH64_ADR_PREL_PG_HI21")||kind.equals("IMAGE_REL_ARM64_PAGEBASE_REL21")||kind.equals("ARM64_RELOC_PAGE21")){x=page(x).subtract(page(p));encoded=x.shiftRight(12);}
            else if(kind.contains("LO12")||kind.contains("PAGEOFF")||kind.contains("PAGEOFFSET")){x=x.and(BigInteger.valueOf(4095));int scale=scale(r.form());if(scale==0||x.mod(BigInteger.valueOf(scale)).signum()!=0)return unresolved(result,"Actual linked A64 low field scale does not match source form");encoded=x.divide(BigInteger.valueOf(scale));}
            else{x=x.subtract(p);boolean scaled=kind.contains("BRANCH")||kind.contains("BR19")||kind.contains("BR14")||kind.contains("JUMP26")||kind.contains("CALL26")||kind.contains("LD_PREL_LO19");if(scaled&&x.mod(BigInteger.valueOf(4)).signum()!=0)return unresolved(result,"Actual native A64 branch/literal delta is unaligned");encoded=scaled?x.shiftRight(2):x;}
        }else if(geometry.equals("RV_CALL_PAIR")){x=x.subtract(p);BigInteger h=high(x),lo=x.subtract(h.shiftLeft(12));if(x.mod(BigInteger.valueOf(4)).signum()!=0||!fitsSigned(h,20)||!fitsSigned(lo,12))return unresolved(result,"Actual native RV call pair delta outside selected range");encoded=h.and(mask(20)).shiftLeft(12).or(lo.and(mask(12)));}
        else if(geometry.equals("RV_B_WORD")||geometry.equals("RV_J_WORD")){x=x.subtract(p);if(x.mod(BigInteger.valueOf(4)).signum()!=0)return unresolved(result,"Actual native RV branch/jump delta unaligned");encoded=x;}
        else if(geometry.equals("RV_U_WORD")){if(kind.equals("R_RISCV_PCREL_HI20"))x=x.subtract(p);x=high(x);encoded=x;}
        else if(geometry.equals("RV_I_WORD")||geometry.equals("RV_S_WORD")){
            if(kind.contains("PCREL_LO12")){List<Relocation> high=source.staged().plan().relocations().stream().filter(q->r.pairGroup()!=null&&r.pairGroup().equals(q.pairGroup())&&q.kind().equals("R_RISCV_PCREL_HI20")).toList();if(high.size()!=1||a.signum()!=0)return unresolved(result,"RV low relocation lacks original exact selected high pair");Relocation hi=high.get(0);Where site=where(places,new SectionKey(object,hi.sectionId()),hi.offset(),hi.patchSpan());TargetValue target=target(source,hi.targetId(),places,symbols,selected,external);if(site==null||target==null||!s.equals(BigInteger.valueOf(site.address())))return unresolved(result,"Actual RV high target/anchor correspondence unresolved");x=target.value().add(hi.addend()).subtract(BigInteger.valueOf(site.address()));}
            BigInteger h=high(x);if(!fitsSigned(h,20))return unresolved(result,"Actual RV paired low relocation high part outside selected range");x=x.subtract(h.shiftLeft(12));encoded=x;
        }else if(geometry.equals("WHOLE_LE_FIELD")||geometry.equals("MACH_DATA_FIELD_WIDTH_BY_R_LENGTH")||geometry.equals("MACH_A64_DATA_FIELD")){
            if(kind.equals("IMAGE_REL_ARM64_REL32"))x=x.subtract(p.add(BigInteger.valueOf(4)));
            else if(Set.of("FIELD_SITE","NEXT_INSTRUCTION","INSTRUCTION_START").contains(r.pcAnchor()))x=x.subtract(p.add(bias(r)));
            else if(!r.pcAnchor().equals("ABSOLUTE"))return unresolved(result,"Unadmitted actual whole-field PC basis");encoded=x;
        }else return unresolved(result,"Exact native relocation geometry requires a separate selected reader");
        logical=x;Map<String,Object> range=Json.object(r.intent().get("range"));BigInteger min=new BigInteger(Json.text(range.get("min"))),max=new BigInteger(Json.text(range.get("max")));
        if(logical.compareTo(min)<0||logical.compareTo(max)>0)return unresolved(result,"Derived linked relocation value lies outside original range; native veneer/rewrite needs exact proof");
        if(!Set.of("RV_B_WORD","RV_J_WORD","RV_CALL_PAIR").contains(geometry)){
            boolean signed="SIGNED".equals(r.intent().get("signedness"))&&!kind.contains("LO12")&&!kind.contains("PAGEOFFSET")&&!kind.contains("PAGEOFF");
            if(signed?!fitsSigned(encoded,r.width()):encoded.signum()<0||encoded.bitLength()>r.width())return unresolved(result,"Derived native encoded value exceeds original bitfield width");
        }
        BigInteger expected=patchBits(r,encoded);result.put("expected_logical_value",logical.toString());result.put("expected_encoded_field_bits",expected.toString(16));
        if(!observed.equals(expected))return unresolved(result,"Actual patched relocation differs from direct formula; no unproved rewrite accepted");
        result.put("state","STATIC_FIELD_OBSERVED");result.put("reason","Actual linked field matches original typed geometry and independently observed source/target coordinates");return result;
    }
    /** Match the independently decoded Mach-O descriptor and chained fixups,
     * including ld64's TLV template-offset conversion. Runtime resolver
     * execution and the resulting worker-local address remain separate. */
    private static Map<String,Object> machTlvRelocation(Map<String,Object> result,Bytes image,Image linked,Source source,Relocation r,
            Where field,Map<SectionKey,List<Placement>> places,Map<SymbolKey,Symbol> symbols,Map<SymbolKey,SymbolKey> selected,
            Map<Long,List<Map<String,Object>>> dynamic,Map<String,Object> actual){
        long address=field.address(),file=field.place().nativeSection().fileAt(address);
        if(r.addend().signum()!=0)return unresolved(result,"Actual Mach TLV relocation requires the exact zero-addend descriptor recipe");
        String object=source.staged().objectId();
        if(Set.of("MACH_TLV_BOOTSTRAP","MACH_TLV_TEMPLATE").contains(r.form())){
            long descriptor=r.form().equals("MACH_TLV_BOOTSTRAP")?address:address-16;
            Map<String,Object> tlv=machTlvFact(actual,descriptor);NativeSection definition=linked.section(descriptor,24,"__thread_vars",null);
            if(r.width()!=64||r.patchSpan()!=8||tlv==null||definition==null||!definition.material(descriptor,24)||!definition.tls()||definition.execute())
                return unresolved(result,"Actual Mach TLV field is not in the unique linked descriptor");
            if(r.form().equals("MACH_TLV_BOOTSTRAP")){
                Symbol helper=symbols.get(new SymbolKey(object,r.targetId()));var rows=dynamic.getOrDefault(address,List.of());Object fixup=tlv.get("thunk_fixup");
                if(helper==null||!"__tlv_bootstrap".equals(helper.name())||rows.size()!=1||!rows.get(0).equals(fixup)||!machBootstrapBind(rows.get(0)))
                    return unresolved(result,"Actual Mach TLV thunk lacks exact independent __tlv_bootstrap bind");
                result.put("actual_tls_link_binding",Json.obj("recipe","MACH_TLV_DESCRIPTOR_BOOTSTRAP","descriptor_address",num(descriptor),"actual_descriptor",tlv,"actual_thunk_binding",rows.get(0),"runtime_tls_observation","NOT_RUN"));
                return dynamicObserved(result,"Exact Mach descriptor bootstrap bind observed; actual dyld resolver remains required");
            }
            TargetValue template=target(source,r.targetId(),places,symbols,selected);long offset=number(tlv.get("template_offset"));
            if(template==null||template.section()==null||!template.section().tls()||!Set.of("__thread_data","__thread_bss").contains(template.section().name())
                    ||!template.value().equals(BigInteger.valueOf(number(tlv.get("template_address"))))||image.bits64(file)!=offset||!dynamic.getOrDefault(address,List.of()).isEmpty())
                return unresolved(result,"Actual Mach TLV template word does not equal the exact linked selected template offset");
            result.put("actual_target_address",template.value().toString());result.put("actual_target_name",template.name());result.put("expected_logical_value",num(offset));
            result.put("actual_tls_link_binding",Json.obj("recipe","MACH_TLV_DESCRIPTOR_TEMPLATE","descriptor_address",num(descriptor),"template_address",template.value().toString(),"template_offset",num(offset),"actual_descriptor",tlv,"runtime_tls_observation","NOT_RUN"));
            result.put("state","STATIC_FIELD_OBSERVED");result.put("reason","Exact ld64 TLV template offset independently observed");return result;
        }
        SymbolKey targetKey=new SymbolKey(object,r.targetId());Symbol symbol=symbols.get(targetKey);
        if(symbol!=null&&symbol.definition().equals("UNDEFINED")){targetKey=selected.get(targetKey);symbol=targetKey==null?null:symbols.get(targetKey);}
        TargetValue target=target(source,r.targetId(),places,symbols,selected);
        if(symbol==null||target==null||target.section()==null||!"TLS".equals(symbol.kind())||symbol.size()!=24||!"__thread_vars".equals(target.section().name())
                ||!target.section().tls()||target.section().execute()||!"TLS_DESCRIPTOR".equals(symbol.attributes().get("native_metadata_role")))
            return unresolved(result,"Actual Mach TLV code target is not the selected typed descriptor");
        long descriptor=target.value().longValueExact();Map<String,Object> tlv=machTlvFact(actual,descriptor);
        if(tlv==null||!target.section().material(descriptor,24)||!(tlv.get("thunk_fixup") instanceof Map<?,?>)||!machBootstrapBind(Json.object(tlv.get("thunk_fixup"))))
            return unresolved(result,"Actual Mach TLV descriptor has no exact bootstrap binding");
        String templateId=Objects.toString(symbol.attributes().get("template_symbol_id"),"");Symbol template=symbols.get(new SymbolKey(targetKey.object(),templateId));
        Where templateAt=template==null?null:where(places,new SectionKey(targetKey.object(),template.sectionId()),template.offset(),template.size());
        if(templateAt==null||!templateAt.place().nativeSection().tls()||!Set.of("__thread_data","__thread_bss").contains(templateAt.place().nativeSection().name())
                ||templateAt.address()!=number(tlv.get("template_address")))
            return unresolved(result,"Actual Mach TLV descriptor template does not match selected linked TLS symbol");
        long entry,recipeAddress,recipeBytes;
        if(r.kind().equals("X86_64_RELOC_TLV")){
            if(source.staged().plan().target()!=Target.T_MX||r.width()!=32||r.patchSpan()!=4||!bias(r).equals(BigInteger.valueOf(4))||file<3||address<3
                    ||(image.u8(file-3)&0xf8)!=0x48||image.u8(file-2)!=0x8b||(image.u8(file-1)&0xc7)!=5)
                return unresolved(result,"Actual Mach x64 TLV RIP-relative load instruction differs");
            entry=Math.addExact(Math.addExact(address,4),(int)image.u32(file));recipeAddress=address-3;recipeBytes=7;
        }else{
            if(source.staged().plan().target()!=Target.T_MA||r.pairGroup()==null)return unresolved(result,"Actual Mach AArch64 TLVP pair unavailable");
            var group=source.staged().plan().relocations().stream().filter(q->r.pairGroup().equals(q.pairGroup())).toList();
            Relocation high=group.stream().filter(q->q.kind().equals("ARM64_RELOC_TLVP_LOAD_PAGE21")).findFirst().orElse(null),low=group.stream().filter(q->q.kind().equals("ARM64_RELOC_TLVP_LOAD_PAGEOFF12")).findFirst().orElse(null);
            if(group.size()!=2||high==null||low==null||!high.sectionId().equals(low.sectionId())||!high.targetId().equals(low.targetId())||!high.targetId().equals(r.targetId())
                    ||low.offset()!=high.offset()+4||high.addend().signum()!=0||low.addend().signum()!=0)
                return unresolved(result,"Actual Mach AArch64 TLVP source pair differs");
            Where hi=where(places,new SectionKey(object,high.sectionId()),high.offset(),4),lo=where(places,new SectionKey(object,low.sectionId()),low.offset(),4);
            if(hi==null||lo==null||lo.address()!=hi.address()+4||!hi.place().nativeSection().material(hi.address(),8)||!hi.place().nativeSection().execute())
                return unresolved(result,"Actual linked Mach AArch64 TLVP pair placement differs");
            long h=image.u32(hi.place().nativeSection().fileAt(hi.address())),l=image.u32(lo.place().nativeSection().fileAt(lo.address()));
            int reg=(int)(h&31);if((h&0x9f000000L)!=0x90000000L||(l&0xffc00000L)!=0xf9400000L||reg==31||(l&31)!=reg||((l>>>5)&31)!=reg)
                return unresolved(result,"Actual linked Mach AArch64 TLVP ADRP/LDR registers or encoding differ");
            long pages=((h>>>5)&0x7ffff)*4+((h>>>29)&3);if((pages&0x100000)!=0)pages-=0x200000;
            entry=Math.addExact(Math.addExact(hi.address()&~4095L,Math.multiplyExact(pages,4096)),Math.multiplyExact((l>>>10)&0xfff,8));recipeAddress=hi.address();recipeBytes=8;
        }
        NativeSection pointer=linked.section(entry,8,"__thread_ptrs",null),code=linked.section(recipeAddress,recipeBytes,null,null);
        var fixups=dynamic.getOrDefault(entry,List.of());
        if(entry<=0||pointer==null||!pointer.material(entry,8)||pointer.execute()||machSectionKind(image,pointer)!=20||code==null||!code.execute()||!code.material(recipeAddress,recipeBytes)
                ||fixups.size()!=1||!"CHAINED_REBASE".equals(fixups.get(0).get("table"))||number(fixups.get(0).get("width"))!=8||number(fixups.get(0).get("target"))!=descriptor||!"0".equals(fixups.get(0).get("high8")))
            return unresolved(result,"Actual Mach TLVP pointer cell lacks exact chained rebase to selected descriptor");
        long recipeFile=code.fileAt(recipeAddress);
        result.put("actual_target_address",num(descriptor));result.put("actual_target_name",target.name());
        result.put("actual_tls_link_binding",Json.obj("recipe",r.kind().equals("X86_64_RELOC_TLV")?"D15-TLS-MAC-X64-TLV":"D15-TLS-MAC-A64-TLVP","pair_group",r.pairGroup(),"recipe_address",num(recipeAddress),
                "recipe_bytes",HexFormat.of().formatHex(image.bytes,integer(recipeFile),integer(recipeFile+recipeBytes)),"target_object_id",targetKey.object(),"target_symbol_id",targetKey.symbol(),"tls_symbol",target.name(),
                "descriptor_address",num(descriptor),"descriptor_bytes","24","template_address",num(templateAt.address()),"template_offset",tlv.get("template_offset"),"template_bytes",num(template.size()),
                "actual_descriptor",tlv,"tlv_pointer_address",num(entry),"actual_pointer_site_record",fixups.get(0),"runtime_tls_observation","NOT_RUN"));
        return dynamicObserved(result,"Exact Mach linked TLVP cell and selected descriptor/template observed; actual dyld applied pointer and worker TLS remain required");
    }
    private static Map<String,Object> machTlvFact(Map<String,Object> actual,long address){
        List<Map<String,Object>> found=new ArrayList<>();
        for(Object raw:Json.array(actual.get("tls"))){Map<String,Object> section=Json.object(raw);if(!(section.get("descriptors") instanceof List<?>))continue;
            for(Object value:Json.array(section.get("descriptors"))){var descriptor=Json.object(value);if(number(descriptor.get("address"))==address)found.add(descriptor);}}
        return found.size()==1&&"0".equals(found.get(0).get("initial_key"))?found.get(0):null;
    }
    private static boolean machBootstrapBind(Map<String,Object> binding){
        return "CHAINED_BIND".equals(binding.get("table"))&&"__tlv_bootstrap".equals(binding.get("name"))&&"0".equals(binding.get("addend"))&&"8".equals(binding.get("width"))&&!Boolean.TRUE.equals(binding.get("weak"))
                &&binding.get("provider") instanceof String provider&&provider.startsWith("/usr/lib/");
    }
    private static long machSectionKind(Bytes image,NativeSection actual){
        long commands=image.u32(16),at=32;int index=0;
        for(long i=0;i<commands;i++){image.step();long kind=image.u32(at),size=image.u32(at+4);
            if(kind==25){long n=image.u32(at+64);for(long j=0;j<n;j++){long section=at+72+j*80;if(++index==actual.index())return image.u32(section+64)&255;}}
            at=add(at,size);
        }
        return -1;
    }
    private static boolean wholeAddress(String kind){return Set.of("R_X86_64_64","R_AARCH64_ABS64","R_RISCV_64","IMAGE_REL_AMD64_ADDR64","IMAGE_REL_ARM64_ADDR64","X86_64_RELOC_UNSIGNED","ARM64_RELOC_UNSIGNED").contains(kind);}
    private static Map<String,Object> unresolved(Map<String,Object> row,String reason){row.put("state","UNKNOWN");row.put("reason",reason);return row;}
    private static Map<String,Object> dynamicObserved(Map<String,Object> row,String reason){row.put("state","DYNAMIC_FIELD_BINDING_OBSERVED");row.put("reason",reason);return row;}
    private static BigInteger readBits(byte[] bytes,long offset,int span){BigInteger result=BigInteger.ZERO;for(int i=0;i<span;i++)result=result.or(BigInteger.valueOf(bytes[integer(offset+i)]&255).shiftLeft(i*8));return result;}
    private static BigInteger patchBits(Relocation r,BigInteger encoded){BigInteger result=BigInteger.ZERO,destination=BigInteger.ZERO;for(Object item:Json.array(r.intent().get("bitfield"))){Map<String,Object> slice=Json.object(item);int bit=integer(number(slice.get("byte_offset"))*8+number(slice.get("bit_offset"))),width=integer(number(slice.get("width"))),lsb=integer(number(slice.get("value_lsb")));BigInteger mask=mask(width).shiftLeft(bit);require(destination.and(mask).signum()==0,"Retained relocation bit geometry overlaps");destination=destination.or(mask);result=result.or(encoded.shiftRight(lsb).and(mask(width)).shiftLeft(bit));}require(destination.equals(r.mask()),"Actual relocation bitfield differs from retained mask");return result;}
    private static BigInteger mask(int width){return BigInteger.ONE.shiftLeft(width).subtract(BigInteger.ONE);}private static BigInteger signed(BigInteger value,int width){return value.testBit(width-1)?value.subtract(BigInteger.ONE.shiftLeft(width)):value;}
    private static BigInteger bias(Relocation r){return new BigInteger(Json.text(Json.object(r.intent().get("pc_anchor")).get("bias")));}
    private static BigInteger page(BigInteger v){return v.shiftRight(12).shiftLeft(12);}private static BigInteger high(BigInteger v){return v.add(BigInteger.valueOf(2048)).shiftRight(12);}
    private static boolean fitsSigned(BigInteger value,int bits){BigInteger half=BigInteger.ONE.shiftLeft(bits-1);return value.compareTo(half.negate())>=0&&value.compareTo(half)<0;}
    private static int scale(String form){if(form.equals("add.imm"))return 1;if(!form.endsWith(".unsignedoff"))return 0;return switch(form.split("\\.")[1]){case "1"->1;case "2"->2;case "4","s"->4;case "8","d"->8;case "q"->16;default->0;};}
    private static long hex(String value){String text=value.startsWith("0x")||value.startsWith("0X")?value.substring(2):value;return new BigInteger(text,16).longValueExact();}
    private static long number(Object value){return new BigInteger(Objects.requireNonNull(value).toString()).longValueExact();}
}
