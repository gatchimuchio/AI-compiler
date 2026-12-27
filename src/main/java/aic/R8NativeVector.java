package aic;

import aic.R8MachineIR.Reg;
import aic.R8NativeNumerics.Operand;
import aic.R8NativeNumerics.Output;
import aic.R8NativeNumerics.Words;
import aic.R8NumericValue.ScalarType;
import aic.R8NumericValue.TypeSpec;
import aic.R8NumericValue.VectorType;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Ordered lane emission, with results staged until every selected scalar lane succeeds. */
final class R8NativeVector {
    private R8NativeVector(){}
    static Output emit(R8WordBuilder b,String opcode,List<Operand> operands,TypeSpec result,Map<String,Object> attrs){
        R8VectorMath.validate(opcode,operands.stream().map(Operand::type).toList(),result,attrs);R8VectorMath.NativeRule rule=R8VectorMath.nativeRule(opcode);Words w=new Words(b,null);
        return switch(rule.kind()){
            case "STRUCTURE"->structure(w,opcode,operands,result,attrs);
            case "LANE"->lanes(w,rule,operands,(VectorType)result,attrs);
            case "REDUCE"->reduce(w,rule,operands.get(0),(ScalarType)result,attrs);
            default->throw R8NativeNumerics.invalid(opcode);
        };
    }
    private static Operand lane(Operand vector,int j){VectorType type=(VectorType)vector.type();int pieces=R8NativeNumerics.pieces(type.laneType());return new Operand(type.laneType(),vector.words().subList(j*pieces,(j+1)*pieces));}
    private static Output structure(Words w,String opcode,List<Operand> operands,TypeSpec result,Map<String,Object> attrs){
        List<Reg> words=new ArrayList<>();Operand a=operands.get(0);
        switch(opcode){
            case "vector.construct"->{for(Operand item:operands)words.addAll(item.words());}
            case "vector.splat"->{for(int j=0;j<((VectorType)result).laneCount();j++)words.addAll(a.words());}
            case "vector.extract","vector.insert"->{VectorType type=(VectorType)a.type();int count=type.laneCount(),pieces=R8NativeNumerics.pieces(type.laneType());Reg index=operands.get(1).words().get(0);w.trapIf(w.not(w.lt(index,w.lit(count))),"INDEX_RANGE");
                if(opcode.equals("vector.extract")){for(int p=0;p<pieces;p++){Reg selected=w.zero;for(int j=0;j<count;j++)selected=w.choose(w.eq(index,w.lit(j)),lane(a,j).words().get(p),selected);words.add(selected);}}
                else for(int j=0;j<count;j++){Reg selected=w.eq(index,w.lit(j));for(int p=0;p<pieces;p++)words.add(w.choose(selected,operands.get(2).words().get(p),lane(a,j).words().get(p)));}}
            case "vector.select"->{VectorType type=(VectorType)result;int pieces=R8NativeNumerics.pieces(type.laneType());for(int j=0;j<type.laneCount();j++){Reg mask=lane(a,j).words().get(0);for(int p=0;p<pieces;p++)words.add(w.choose(mask,lane(operands.get(1),j).words().get(p),lane(operands.get(2),j).words().get(p)));}}
            case "vector.shuffle"->{int count=((VectorType)a.type()).laneCount();for(Object raw:(List<?>)attrs.get("mapping")){int j=Integer.parseInt((String)raw);words.addAll(j<count?lane(a,j).words():lane(operands.get(1),j-count).words());}}
            default->throw R8NativeNumerics.invalid(opcode);
        }
        return Output.plain(words);
    }
    private static Output scalar(Words w,R8VectorMath.NativeRule rule,List<Operand> operands,ScalarType result,Map<String,Object> attrs,int lane,R8NativeFloat.Workspace work){
        Reg index=w.lit(lane);if(rule.floating())return R8NativeFloat.emit(w.b,rule.scalar(),operands,result,attrs,index,work);
        if(rule.scalar().equals("int.min")||rule.scalar().equals("int.max")){
            Operand a=operands.get(0),c=operands.get(1);Reg less=R8NativeNumerics.emit(w.b,"int.cmp.lt",operands,ScalarType.of("bool"),Map.of(),index).words().get(0);Reg choose=rule.scalar().equals("int.min")?less:w.not(less);List<Reg> selected=new ArrayList<>();for(int p=0;p<a.words().size();p++)selected.add(w.choose(choose,a.words().get(p),c.words().get(p)));return Output.plain(selected);
        }
        return R8NativeNumerics.emit(w.b,rule.scalar(),operands,result,attrs,index);
    }
    private static Output lanes(Words w,R8VectorMath.NativeRule rule,List<Operand> operands,VectorType result,Map<String,Object> attrs){
        R8NativeFloat.Workspace work=rule.floating()&&R8NativeFloat.needsWorkspace(rule.scalar())?R8NativeFloat.Workspace.reserve(w.b):null;List<Reg> words=new ArrayList<>(),flags=new ArrayList<>();
        for(int j=0;j<result.laneCount();j++){List<Operand> args=new ArrayList<>();for(Operand op:operands)args.add(lane(op,j));Output out=scalar(w,rule,args,result.laneType(),attrs,j,work);words.addAll(out.words());flags.addAll(out.flags());}
        return new Output(words,flags);
    }
    private static Output reduce(Words w,R8VectorMath.NativeRule rule,Operand source,ScalarType result,Map<String,Object> attrs){
        R8NativeFloat.Workspace work=rule.floating()&&R8NativeFloat.needsWorkspace(rule.scalar())?R8NativeFloat.Workspace.reserve(w.b):null;List<?> order=(List<?>)attrs.get("lane_order");Map<String,Object> scalarAttrs=new LinkedHashMap<>(attrs);scalarAttrs.remove("lane_order");Operand accumulator=lane(source,Integer.parseInt((String)order.get(0)));Reg[] flags=rule.flagged()?w.array(5):new Reg[0];
        for(int j=1;j<order.size();j++){int index=Integer.parseInt((String)order.get(j));Output out=scalar(w,rule,List.of(accumulator,lane(source,index)),result,scalarAttrs,index,work);accumulator=new Operand(result,out.words());for(int f=0;f<flags.length;f++)w.b.move(flags[f],w.or(flags[f],out.flags().get(f)));}
        return new Output(accumulator.words(),List.of(flags));
    }
}
