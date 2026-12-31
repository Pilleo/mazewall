@file:OptIn(dev.mazewall.platform.lifecycle.MazewallInternal::class)

package dev.mazewall.portal.codegen

import dev.mazewall.portal.spi.schema.PortalWireHandleDescriptor
import dev.mazewall.portal.spi.schema.PortalWireMethodDescriptor
import dev.mazewall.portal.spi.schema.PortalWireParameterDescriptor
import dev.mazewall.portal.spi.schema.PortalWireReplyDescriptor
import dev.mazewall.portal.spi.schema.PortalWireServiceDescriptor
import dev.mazewall.portal.spi.schema.PortalWireSchema as SharedPortalWireSchema

internal object PortalWireSchema {
    fun describe(
        schema: PortalServiceSchema,
        workerEnabled: Boolean,
    ): String = SharedPortalWireSchema.describe(schema.toWireDescriptor(), workerEnabled)

    fun fingerprint(schema: PortalServiceSchema): String = SharedPortalWireSchema.fingerprint(schema.toWireDescriptor())

    private fun PortalServiceSchema.toWireDescriptor(): PortalWireServiceDescriptor =
        PortalWireServiceDescriptor(
            service = service,
            methods = methods.map(::toWireMethodDescriptor),
            handles =
                handles.map { handle ->
                    PortalWireHandleDescriptor(
                        handleClassName = handle.handleClass.name,
                        handleTypeId = handle.handleTypeId,
                        methods = handle.methods.map(::toWireMethodDescriptor),
                    )
                },
        )

    private fun toWireMethodDescriptor(method: PortalMethodSchema): PortalWireMethodDescriptor =
        PortalWireMethodDescriptor(
            id = method.id,
            name = method.method.name,
            parameters =
                method.request.parameters.map { parameter ->
                    PortalWireParameterDescriptor(
                        sourceName = parameter.sourceName,
                        kind = parameter.kind,
                        nullable = parameter.nullable,
                        grantRoot = parameter.grantRoot,
                    )
                },
            reply =
                PortalWireReplyDescriptor(
                    kind = method.reply.kind,
                    nullable = method.reply.nullable,
                ),
            exceptionTypeNames = method.declaredExceptions.map { it.name },
        )
}
