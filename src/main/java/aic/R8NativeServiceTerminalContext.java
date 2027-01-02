package aic;

import java.util.Objects;

/** Common run-scoped inputs used by a target's native service terminal controller. */
record R8NativeServiceTerminalContext(
        R8ProtectedNativeManagedPlan.Binding binding,
        String leaseId,
        R8GuardSupervisor supervisor,
        R8NativeStartupSources.Retained startupSources) {
    R8NativeServiceTerminalContext {
        Objects.requireNonNull(binding);
        Objects.requireNonNull(leaseId);
        Objects.requireNonNull(supervisor);
        Objects.requireNonNull(startupSources);
        require(!leaseId.isBlank(), "Actual native service terminal lease identity unavailable");
    }

    static R8NativeServiceTerminalContext fromLinux(R8LinuxStartupCoordinator.Target target) {
        Objects.requireNonNull(target);
        var local = target.local();
        return new R8NativeServiceTerminalContext(local.binding(), local.lease().leaseId(), local.supervisor(), local.startupSources());
    }

    static R8NativeServiceTerminalContext fromWindows(R8WindowsStartupCoordinator.TargetMaterial actual) {
        Objects.requireNonNull(actual);
        var pre = actual.scope().local().preallocation();
        return new R8NativeServiceTerminalContext(pre.binding(), pre.lease().leaseId(), pre.supervisor(), pre.startupSources());
    }

    static R8NativeServiceTerminalContext fromDarwin(R8MacStartupCoordinator.Target target) {
        Objects.requireNonNull(target);
        var local = target.local();
        return new R8NativeServiceTerminalContext(local.binding(), local.lease().leaseId(), local.supervisor(), local.startupSources());
    }

    private static void require(boolean valid, String message) {
        if (!valid) throw new AicException("E_ENFORCEMENT_UNAVAILABLE", message);
    }
}
