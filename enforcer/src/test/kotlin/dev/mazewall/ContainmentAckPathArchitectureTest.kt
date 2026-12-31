package dev.mazewall.enforcer.api

import com.tngtech.archunit.core.importer.ClassFileImporter
import com.tngtech.archunit.junit.ArchTest
import com.tngtech.archunit.lang.syntax.ArchRuleDefinition.noClasses
import dev.mazewall.enforcer.api.*
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows

class ContainmentAckPathArchitectureTest {
    private val rule = noClasses()
        .that()
        .resideInAnyPackage(
            "dev.mazewall.enforcer.internal.supervisor..",
            "dev.mazewall.seccomp..",
            "dev.mazewall.landlock..",
            "dev.mazewall.enforcer.state..",
            "dev.mazewall.enforcer.engine..",
        ).should()
        .dependOnClassesThat()
        .resideInAPackage("kotlinx.coroutines..")
        .because("Putting coroutines on the ACK path can deadlock USER_NOTIF and poison Loom carrier threads")

    @ArchTest
    fun coroutinesMustBeBannedOnAckPath(allClasses: com.tngtech.archunit.core.domain.JavaClasses) {
        rule.check(allClasses)
    }

    @Test
    fun coroutinesBannedOnAckPathDetectsViolation() {
        val classes = ClassFileImporter().importClasses(dev.mazewall.enforcer.internal.supervisor.DummyCoroutineAckViolator::class.java)
        assertThrows<AssertionError> {
            rule.check(classes)
        }
    }
}
