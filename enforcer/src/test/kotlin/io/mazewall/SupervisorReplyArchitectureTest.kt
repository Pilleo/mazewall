package io.mazewall.enforcer.api

import com.tngtech.archunit.base.DescribedPredicate
import com.tngtech.archunit.core.domain.JavaClasses
import com.tngtech.archunit.core.domain.JavaMethodCall
import com.tngtech.archunit.core.importer.ImportOption
import com.tngtech.archunit.junit.AnalyzeClasses
import com.tngtech.archunit.junit.ArchTest
import com.tngtech.archunit.lang.syntax.ArchRuleDefinition.noClasses
import com.tngtech.archunit.lang.syntax.ArchRuleDefinition.noMethods
import io.mazewall.enforcer.api.*
import io.mazewall.enforcer.internal.supervisor.SupervisorSessionHandler
import io.mazewall.platform.engine.*
import io.mazewall.platform.fd.*
import io.mazewall.platform.lifecycle.*
import io.mazewall.platform.process.*
import io.mazewall.platform.socket.*
import io.mazewall.platform.syscall.*
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.nio.file.Files
import java.nio.file.Path

@AnalyzeClasses(
    locations = [MazewallProductionLocations::class],
    importOptions = [ImportOption.DoNotIncludeTests::class, DoNotIncludeCompiledTestOutputs::class],
)
class SupervisorReplyArchitectureTest {
    @Test
    fun `handler stays within its coordinator size budget`() {
        val file = Path.of("src/main/kotlin/io/mazewall/enforcer/internal/supervisor/SupervisorSessionHandler.kt")
        val lines = Files.readAllLines(file).size
        assertTrue(lines <= 320, "SupervisorSessionHandler has $lines physical lines; maximum is 320")
    }

    @ArchTest
    fun `only the reply interpreter can send supervisor kernel replies`(allClasses: JavaClasses) {
        noClasses()
            .that()
            .resideInAPackage("io.mazewall.enforcer.internal.supervisor..")
            .and()
            .haveNameNotMatching(".*SupervisorReplyInterpreter(\\$.*)?")
            .should()
            .callMethodWhere(
                object : DescribedPredicate<JavaMethodCall>("kernel reply sending") {
                    override fun test(input: JavaMethodCall): Boolean =
                        (input.target.owner.name == "io.mazewall.platform.seccomp.UserNotifReply" && input.target.name == "send") ||
                            input.target.name in setOf("sendSeccompError", "sendSeccompContinue")
                },
            ).check(allClasses)
    }

    @ArchTest
    fun `legacy synchronous processNotification stays deleted from supervisor handler`(allClasses: JavaClasses) {
        noMethods()
            .that()
            .areDeclaredIn(SupervisorSessionHandler::class.java)
            .should()
            .haveNameMatching("processNotification.*")
            .because("Legacy synchronous processNotification must stay deleted in favor of the nonblocking beginNotification reactor path.")
            .check(allClasses)
    }
}
