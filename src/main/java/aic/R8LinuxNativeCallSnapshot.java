package aic;

import aic.R8GuardChannel.Ref;
import java.math.BigInteger;
import java.util.Map;
import java.util.Objects;

/** Actual ptrace-stopped CALL_SP and ABI register readback, tied to a verified linked caller. */
record R8LinuxNativeCallSnapshot(String phase,long programCounter,long stackPointer,
                                 Map<String,BigInteger> registers,Map<String,BigInteger> fpControl,
                                 byte[] stack,Ref evidence,long callAddress,long continuation,long callTarget,Ref installation){
    R8LinuxNativeCallSnapshot{
        if(!("BEFORE".equals(phase)||"AFTER".equals(phase))||programCounter<=0||stackPointer<=0||callAddress<=0||continuation<=callAddress||callTarget<=0)
            throw new IllegalArgumentException("Actual stopped native call geometry differs");
        registers=Map.copyOf(registers);fpControl=Map.copyOf(fpControl);stack=stack.clone();Objects.requireNonNull(evidence);Objects.requireNonNull(installation);
    }
    @Override public byte[] stack(){return stack.clone();}
}
