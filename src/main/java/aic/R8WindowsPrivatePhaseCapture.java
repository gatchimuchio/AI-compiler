package aic;

import aic.R8NativeReceiptRetention.Observation;
import aic.R8NativeReceiptRetention.Ticket;
import java.math.BigInteger;
import java.util.*;

/** Decode only the bounded, coherently copied native ticket log. Referenced external
 * observations remain the responsibility of their independent source observer. */
final class R8WindowsPrivatePhaseCapture {
    static final int HEADER=96,ROW=120,GROUP_ROWS=96,GROUP_BYTES=ROW*GROUP_ROWS;
    private R8WindowsPrivatePhaseCapture(){}
    record Group(long ordinal,byte[] retentionHeader,byte[] bytes){
        Group{retentionHeader=retentionHeader.clone();bytes=bytes.clone();}
    }
    private static BigInteger word(byte[] bytes,int offset){return R8NativeReceiptRetention.read(bytes,offset);}
    private static long index(byte[] bytes,int offset){return word(bytes,offset).longValueExact();}
    private static void equal(byte[] left,int leftOffset,byte[] right,int rightOffset){require(word(left,leftOffset).equals(word(right,rightOffset)),"Protected receipt retention identity or fact differs");}
    private static void exact(byte[] bytes,int offset,long expected){require(word(bytes,offset).equals(BigInteger.valueOf(expected)),"Protected receipt retention layout or phase differs");}
    private static void positive(byte[] bytes,int offset){require(word(bytes,offset).signum()>0,"Actual retained observation identity unavailable");}
    private static void require(boolean condition,String message){if(!condition)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",message);}

    static Map<String,Observation> observations(Group capture,byte[] receipt,Ticket ticket,
                                                R8NativeReceiptBootstrap.TargetGrant target,Map<String,Object> targetProof){
        byte[] group=capture.bytes(),header=capture.retentionHeader();
        require(group.length==GROUP_BYTES&&header.length==HEADER,"Actual protected retention capture extent differs");
        exact(group,8,4);exact(group,16,2);equal(group,0,group,104);positive(group,0);
        require(word(group,72).equals(ticket.identity()),"Actual protected retention ticket differs");
        for(int i=0;i<4;i++)equal(group,24+8*i,receipt,24+8*i);
        exact(group,56,target.prepared().directoryIdentity());equal(group,64,receipt,184);equal(group,80,receipt,256);
        exact(group,88,R8Budget.unsigned(targetProof.get("actual_root_observation_id")));exact(group,96,target.prepared().admissionObservation());
        int used=Math.toIntExact(index(group,112));
        require(used>=3&&used<=GROUP_ROWS,"Actual retained phase row count exceeds ticket reservation");
        int source=ROW,binding=ROW*2;
        identity(group,0,source,1);exact(group,source+8,5);exact(group,source+16,2);equal(group,source+24,receipt,0);
        int[] sourceFields={160,168,176,152,56,80,144,264,216,8,16};
        for(int i=0;i<sourceFields.length;i++)equal(group,source+32+8*i,receipt,sourceFields[i]);
        identity(group,0,binding,2);exact(group,binding+8,6);exact(group,binding+16,2);equal(group,binding+24,receipt,0);
        int[] bindingFields={128,104,112,120,200,208,272,280};
        for(int i=0;i<bindingFields.length;i++)equal(group,binding+32+8*i,receipt,bindingFields[i]);
        equal(group,binding+104,receipt,136);
        require(Arrays.equals(Arrays.copyOfRange(group,used*ROW,group.length),new byte[(GROUP_ROWS-used)*ROW]),"Unclaimed protected retention rows contain data");

        Map<String,BigInteger> required=R8NativeReceiptRetention.requiredEvidence(receipt);
        Map<Integer,String> fieldByOffset=new HashMap<>();
        var contract=Json.object(R8Product.current().objectAsset("DP15_PrivateCallReceiptSupplement.json").get("correction"));
        Map<String,Object> phaseEdges=Json.object(contract.get("phase_edges")),phaseCodes=Json.object(contract.get("phase_codes"));
        for(Object raw:Json.array(Json.object(contract.get("call_record")).get("fields"))){
            var field=Json.object(raw);
            if(Integer.parseInt(field.get("width_bytes").toString())==8)
                fieldByOffset.put(Integer.parseInt(field.get("offset_bytes").toString()),Json.text(field.get("name")));
        }
        Map<String,Observation> local=new LinkedHashMap<>();long phase=1;BigInteger entry=null;
        for(int ordinal=3;ordinal<used;){
            int at=ordinal*ROW;identity(group,0,at,ordinal);exact(group,at+16,2);equal(group,at+24,receipt,0);equal(group,at+32,receipt,8);
            long kind=index(group,at+8),from=index(group,at+40),to=index(group,at+48);
            require(from==phase,"Actual protected receipt phase log is discontinuous");
            if(kind==7){
                String prior=Json.text(phaseCodes.get(Long.toString(from))),next=Json.text(phaseCodes.get(Long.toString(to)));
                require(Json.array(phaseEdges.get(prior)).contains(next),"Actual retained transition violates adopted receipt graph");phase=to;
            }else if(kind==8){
                require(phase==7&&to==phase&&entry==null,"Actual retained incoming claim differs");entry=word(group,at);
            }else if(kind==9){
                require(phase==20&&to==phase,"Actual retained backing release is not in its admitted phase");
            }else throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual retained terminal receipt contains unresolved or unknown phase row");
            equal(group,at+104,group,64);equal(group,at+112,group,80);
            int facts=Math.toIntExact(index(group,at+56)),payloads=Math.toIntExact(index(group,at+64));
            require(facts>=0&&payloads==(facts+4)/5&&payloads<used-ordinal,"Actual retained phase facts extent exceeds reserved group");
            Map<String,BigInteger> observed=new LinkedHashMap<>();
            for(int payload=0;payload<payloads;payload++){
                int pos=(ordinal+1+payload)*ROW;identity(group,0,pos,ordinal+1+payload);
                exact(group,pos+8,11);exact(group,pos+16,2);equal(group,pos+24,group,at);exact(group,pos+32,payload);
                for(int cell=0;cell<5;cell++){
                    int off=pos+40+16*cell;
                    if(payload*5+cell>=facts){exact(group,off,0);exact(group,off+8,0);continue;}
                    int fieldOffset=Math.toIntExact(index(group,off));String field=fieldByOffset.get(fieldOffset);
                    require(field!=null&&observed.putIfAbsent(field,word(group,off+8))==null,"Actual retained phase fact identity unavailable or duplicate");
                    equal(group,off+8,receipt,fieldOffset);
                }
            }
            BigInteger actualIdentity=word(group,at);
            byte[] bytes=Arrays.copyOfRange(group,at,(ordinal+1+payloads)*ROW);
            for(var fact:observed.entrySet()){
                // A phase's self-ID is a directly observed local fact. Any other ID,
                // including a cleanup/release/stack/plan grant, requires its own evidence.
                if(actualIdentity.equals(fact.getValue())&&actualIdentity.equals(required.get(fact.getKey())))
                    require(local.putIfAbsent(fact.getKey(),new Observation(fact.getKey(),actualIdentity,"application/octet-stream",bytes))==null,
                            "Actual retained phase evidence field is duplicated");
            }
            ordinal+=1+payloads;
        }
        exact(receipt,16,phase);require(phase==21||phase==22,"Actual protected phase log has no terminal settlement");
        require((entry==null?BigInteger.ZERO:entry).equals(word(group,binding+96)),"Actual protected entry observation identity differs");
        // Preserve the complete coherent group once in the durable slot, including all
        // transition claims and immutable source bindings, beyond the individually indexed facts.
        require(!local.isEmpty(),"Actual protected receipt has no directly retained local observations");
        Observation first=local.values().iterator().next();byte[] full=Arrays.copyOf(header,header.length+group.length);
        System.arraycopy(group,0,full,header.length,group.length);
        local.put(first.field(),new Observation(first.field(),first.identity(),first.mediaType(),full));
        return local;
    }
    private static void identity(byte[] bytes,int first,int at,int ordinal){
        require(word(bytes,at).equals(word(bytes,first).add(BigInteger.valueOf(ordinal))),"Actual protected observation identity is outside the reserved ticket range");
    }
}
