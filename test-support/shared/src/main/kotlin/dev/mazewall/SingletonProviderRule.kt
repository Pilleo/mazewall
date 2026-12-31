package dev.mazewall.enforcer.api

import com.tngtech.archunit.core.domain.JavaClass
import com.tngtech.archunit.core.domain.JavaModifier
import com.tngtech.archunit.core.domain.JavaParameterizedType
import com.tngtech.archunit.core.domain.JavaType
import com.tngtech.archunit.lang.ArchCondition
import com.tngtech.archunit.lang.ArchRule
import com.tngtech.archunit.lang.ConditionEvents
import com.tngtech.archunit.lang.SimpleConditionEvent
import com.tngtech.archunit.lang.syntax.ArchRuleDefinition.classes
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*

fun singletonProviderRule(): ArchRule =
    classes().should(object : ArchCondition<JavaClass>("keep singleton provider seams immutable") {
    override fun check(
        item: JavaClass,
        events: ConditionEvents,
    ) {
        val singleton = item.fields.any { field ->
            JavaModifier.STATIC in field.modifiers &&
                JavaModifier.FINAL in field.modifiers &&
                field.rawType == item
        } ||
            item.enclosingClass.orElse(null)?.fields?.any { field ->
            JavaModifier.STATIC in field.modifiers && field.rawType == item
        } == true

        // Existing compatibility APIs; new fields/setters on these facades still fail.
        val compatibleFields = setOf("dev.mazewall.enforcer.api.Platform.provider", "dev.mazewall.platform.engine.LinuxNative.engine")
        val compatibleSetterPrefixes = setOf(
            "dev.mazewall.enforcer.api.Platform.setProvider",
            "dev.mazewall.platform.engine.LinuxNative.setEngine",
        )
        item.fields
            .filter { field ->
            (singleton || JavaModifier.STATIC in field.modifiers) && JavaModifier.FINAL !in field.modifiers && isProvider(field.type) && field.fullName !in compatibleFields
        }.forEach { field ->
            events.add(SimpleConditionEvent.violated(field, "Mutable singleton provider field ${field.fullName}"))
        }
        item.methods
            .filter { method ->
            (singleton || JavaModifier.STATIC in method.modifiers) &&
                method.name.startsWith("set") &&
                method.parameterTypes.any(::isProvider) &&
                compatibleSetterPrefixes.none(method.fullName::startsWith)
        }.forEach { method ->
            events.add(SimpleConditionEvent.violated(method, "Mutable singleton provider setter ${method.fullName}"))
        }
    }

    private fun isProvider(type: JavaType): Boolean {
        val raw = type.toErasure()
        val producesValue = (type as? JavaParameterizedType)
            ?.actualTypeArguments
            ?.lastOrNull()
            ?.toErasure()
            ?.name != "kotlin.Unit"
        return raw.simpleName.endsWith("Provider") ||
            raw.isAssignableTo(NativeEngine::class.java) ||
            (raw.name.startsWith("kotlin.jvm.functions.Function") && producesValue)
    }
})
