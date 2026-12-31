package dev.mazewall.platform;

import dev.mazewall.platform.lifecycle.Deadline;
import dev.mazewall.platform.lifecycle.NewFdFlags;
import dev.mazewall.platform.lifecycle.OpenFlags;
import dev.mazewall.platform.lifecycle.Pid;
import dev.mazewall.platform.lifecycle.SandboxedPath;
import dev.mazewall.platform.lifecycle.Tid;
import dev.mazewall.platform.lifecycle.Uid;
import dev.mazewall.platform.syscall.Arch;
import dev.mazewall.platform.syscall.SeccompAction;
import dev.mazewall.platform.syscall.Syscall;
import org.junit.jupiter.api.Test;

import java.nio.file.Path;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PlatformJavaApiTest {

    @Test
    void staticFactoriesAndBoxedValueClassesWorkFromJava() {
        assertNotNull(Arch.current());
        assertEquals(Arch.AMD64.INSTANCE, Arch.current("x86_64"));
        assertEquals(Arch.AMD64.INSTANCE, Arch.amd64());
        assertEquals(Arch.AARCH64.INSTANCE, Arch.aarch64());
        assertEquals(Arch.AMD64.INSTANCE, Arch.fromAudit(Arch.AUDIT_ARCH_X86_64));
        assertEquals(
                SeccompAction.ACT_KILL_PROCESS.INSTANCE,
                SeccompAction.stricterOf(SeccompAction.ACT_ALLOW.INSTANCE, SeccompAction.ACT_KILL_PROCESS.INSTANCE)
        );
        assertEquals(Syscall.READ, Syscall.tryParse("read"));
        assertEquals(Syscall.OPENAT, Syscall.fromLinuxName("openat"));

        Pid pid = new Pid(42);
        Tid tid = new Tid(99);
        Uid uid = new Uid(1000);
        OpenFlags flags = new OpenFlags(0);
        Deadline deadline = new Deadline(1000L);
        NewFdFlags newFdFlags = new NewFdFlags(0);

        assertEquals(42, pid.getValue());
        assertEquals(99, tid.getValue());
        assertEquals(1000, uid.getValue());
        assertEquals(0, flags.getValue());
        assertEquals(1000L, deadline.getNanoTime());
        assertEquals(0, newFdFlags.getValue());
    }

    @Test
    void sandboxedPathWorksAsBoxedElementInJavaSet() {
        SandboxedPath fromString = SandboxedPath.of("/tmp", true);
        SandboxedPath fromPath = SandboxedPath.of(Path.of("/tmp"), true);
        assertEquals(fromString, fromPath);
        assertEquals(fromString.hashCode(), fromPath.hashCode());
        assertTrue(Set.of(SandboxedPath.of("/tmp", true)).contains(SandboxedPath.of("/tmp", true)));
        assertTrue(Set.of(fromPath).contains(SandboxedPath.of("/tmp", true)));
    }
}
