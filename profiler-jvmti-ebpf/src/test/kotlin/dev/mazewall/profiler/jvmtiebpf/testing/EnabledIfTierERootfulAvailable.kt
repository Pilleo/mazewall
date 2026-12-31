package dev.mazewall.profiler.jvmtiebpf.testing

import dev.mazewall.profiler.jvmtiebpf.tools.TierERunConfiguration
import dev.mazewall.testing.containers.ContainerEndpoint
import dev.mazewall.testing.containers.ContainerEndpointDiscovery
import dev.mazewall.testing.containers.ContainerEngine
import dev.mazewall.testing.containers.EndpointConfig
import dev.mazewall.testing.containers.EndpointSelection
import org.junit.jupiter.api.extension.ConditionEvaluationResult
import org.junit.jupiter.api.extension.ExecutionCondition
import org.junit.jupiter.api.extension.ExtendWith
import org.junit.jupiter.api.extension.ExtensionContext
import org.junit.jupiter.api.extension.ParameterContext
import org.junit.jupiter.api.extension.ParameterResolver
import java.nio.file.Files
import java.nio.file.Path
import java.util.Locale

@Target(AnnotationTarget.CLASS, AnnotationTarget.FUNCTION)
@Retention(AnnotationRetention.RUNTIME)
@ExtendWith(TierERootfulExtension::class)
public annotation class EnabledIfTierERootfulAvailable

/** A Tier E profile resolves legacy names once; generic discovery receives explicit typed settings. */
public class TierERootfulExtension :
    ExecutionCondition,
    ParameterResolver {
    private fun selection(context: ExtensionContext): EndpointSelection =
        checkNotNull(
            context.root
                .getStore(ExtensionContext.Namespace.create(TierERootfulExtension::class.java))
                .computeIfAbsent(TierERootfulExtension::class.java.name, {
                    try {
                        val root = generateSequence(Path.of("").toAbsolutePath()) { it.parent }
                            .first { Files.exists(it.resolve("profiler-jvmti-ebpf/config/smoke.json")) }
                        val settings = TierERunConfiguration.load(root.resolve("profiler-jvmti-ebpf/config/smoke.json")).container
                        ContainerEndpointDiscovery().discover(EndpointConfig(ContainerEngine.valueOf(settings.engine.uppercase(Locale.ROOT)), settings.uri))
                    } catch (error: Exception) {
                        EndpointSelection.Skipped("invalid Tier E profile/endpoint: ${error.message}")
                    }
                }, EndpointSelection::class.java),
        )

    override fun evaluateExecutionCondition(context: ExtensionContext): ConditionEvaluationResult =
        when (val selected = selection(context)) {
            is EndpointSelection.Ready -> ConditionEvaluationResult.enabled("Rootful Tier E ${selected.endpoint.engine} endpoint selected")
            is EndpointSelection.Skipped -> {
                System.err.println("Tier E rootful container tests skipped: ${selected.reason}")
                ConditionEvaluationResult.disabled(selected.reason)
            }
        }

    override fun supportsParameter(
        parameterContext: ParameterContext,
        extensionContext: ExtensionContext,
    ): Boolean = parameterContext.parameter.type == ContainerEndpoint::class.java

    override fun resolveParameter(
        parameterContext: ParameterContext,
        extensionContext: ExtensionContext,
    ): Any = (selection(extensionContext) as EndpointSelection.Ready).endpoint
}
