package aic.internal.guard;

import aic.R8GuardAssembly;

/** Fixed same-JAR entry for the private guarded supervisor. */
public final class GuardSupervisorMain {
    private GuardSupervisorMain() {}
    public static void main(String[] args) {
        System.exit(R8GuardAssembly.runPrivate(args));
    }
}
