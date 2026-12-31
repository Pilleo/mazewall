package dev.mazewall.portal.codegen

import dev.mazewall.platform.lifecycle.MazewallInternal
import org.gradle.api.DefaultTask
import org.gradle.api.GradleException
import org.gradle.api.Project
import org.gradle.api.file.ConfigurableFileCollection
import org.gradle.api.model.ObjectFactory
import org.gradle.api.plugins.JavaPluginExtension
import org.gradle.api.provider.ListProperty
import org.gradle.api.provider.Property
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.InputFiles
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import org.gradle.api.tasks.TaskAction
import org.gradle.work.DisableCachingByDefault
import java.io.Serializable
import java.lang.classfile.ClassFile
import java.lang.classfile.instruction.InvokeInstruction
import java.lang.constant.ClassDesc
import java.lang.constant.MethodTypeDesc
import java.nio.file.Files
import java.nio.file.Path
import javax.inject.Inject

/** A JVM method symbol, with a slash-separated owner and a complete descriptor. */
public data class PortalJvmMethod(
    val owner: String,
    val name: String,
    val descriptor: String,
) : Serializable {
    internal fun validate() {
        if (owner.startsWith("[")) ClassDesc.ofDescriptor(owner) else ClassDesc.ofInternalName(owner)
        require(name.isNotBlank() && name.none { it in ".;/[" }) { "invalid JVM method name: $name" }
        MethodTypeDesc.ofDescriptor(descriptor)
    }

    override fun toString(): String = "$owner.$name$descriptor"

    private companion object {
        const val serialVersionUID: Long = 1L
    }
}

public data class PortalHostCallRule(
    val target: PortalJvmMethod,
    val portalEntry: String,
    val allowedCallers: List<PortalJvmMethod> = emptyList(),
) : Serializable {
    private companion object {
        const val serialVersionUID: Long = 1L
    }
}

public open class PortalHostCallsExtension
    @Inject
    constructor(
    objects: ObjectFactory,
) {
    public val enabled: Property<Boolean> = objects.property(Boolean::class.javaObjectType).convention(false)
    public val rules: ListProperty<PortalHostCallRule> = objects.listProperty(PortalHostCallRule::class.java).convention(emptyList())
}

/** Checks symbolic direct call instructions in compiled main host output. */
@MazewallInternal
@DisableCachingByDefault(because = "The check reports diagnostics and has no reusable outputs.")
public abstract class PortalHostCallCheckTask : DefaultTask() {
    @get:InputFiles
    @get:PathSensitive(PathSensitivity.RELATIVE)
    public abstract val hostClasses: ConfigurableFileCollection

    @get:Input
    public abstract val rules: ListProperty<PortalHostCallRule>

    @TaskAction
    public fun verify() {
        val configured = rules.get()
        require(configured.isNotEmpty()) { "portalHostCallCheck requires at least one rule" }
        val byTarget = configured.associateBy { it.target }
        require(byTarget.size == configured.size) { "portalHostCallCheck rules must have distinct JVM targets" }
        configured.forEach { rule ->
            require(rule.portalEntry.isNotBlank()) { "portalHostCallCheck requires a Portal entry for ${rule.target}" }
            rule.target.validate()
            rule.allowedCallers.forEach(PortalJvmMethod::validate)
        }
        logger.lifecycle(
            "portalHostCallCheck scans main host class outputs for direct JVM invocations by symbolic target. " +
                "Dynamic dispatch resolution, reflection, method handles, invokedynamic, native code, agents and later-loaded code are outside its scope.",
        )
        val violations = sortedSetOf<String>()
        hostClasses.files.filter { it.isDirectory }.forEach { directory ->
            Files.walk(directory.toPath()).use { paths ->
                paths.filter { Files.isRegularFile(it) && it.toString().endsWith(".class") }.forEach { file ->
                    inspect(file, byTarget, violations)
                }
            }
        }
        if (violations.isNotEmpty()) {
            throw GradleException(violations.joinToString("\n", prefix = "Prohibited Portal host calls:\n"))
        }
    }

    private fun inspect(
        file: Path,
        rules: Map<PortalJvmMethod, PortalHostCallRule>,
        violations: MutableSet<String>,
    ) {
        val model = ClassFile.of().parse(file)
        val owner = model.thisClass().asInternalName()
        model.methods().forEach { method ->
            val caller = PortalJvmMethod(owner, method.methodName().stringValue(), method.methodType().stringValue())
            method.code().ifPresent { code ->
                code.forEach { element ->
                    if (element is InvokeInstruction) {
                        val target = PortalJvmMethod(element.owner().asInternalName(), element.name().stringValue(), element.type().stringValue())
                        val rule = rules[target]
                        if (rule != null && caller !in rule.allowedCallers) {
                            violations.add("$caller -> $target (Portal entry: ${rule.portalEntry})")
                        }
                    }
                }
            }
        }
    }
}

internal fun configurePortalHostCallCheck(project: Project) {
    val extension = project.extensions.create("portalHostCalls", PortalHostCallsExtension::class.java)
    project.pluginManager.withPlugin("java") {
        val main = project.extensions
            .getByType(JavaPluginExtension::class.java)
            .sourceSets
            .named("main")
        val check = project.tasks.register("portalHostCallCheck", PortalHostCallCheckTask::class.java) { task ->
            task.group = "verification"
            task.description = "Check main host class output for configured prohibited direct Portal calls"
            task.hostClasses.from(main.map { it.output.classesDirs })
            task.rules.set(extension.rules)
        }
        project.afterEvaluate { evaluated ->
            if (extension.enabled.get()) evaluated.tasks.named("check").configure { task -> task.dependsOn(check) }
        }
    }
}
