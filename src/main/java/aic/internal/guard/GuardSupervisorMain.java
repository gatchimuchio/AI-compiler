package aic.internal.guard;

import aic.R8GuardAssembly;

/** Fixed private same-JAR supervisor entrypoint. */
public final class GuardSupervisorMain {
    private GuardSupervisorMain() {}
    public static void main(String[] args) {
        int result=R8GuardAssembly.runPrivate(args);
        if(result!=0)System.exit(result);
    }
}
