package io.mazewall.portal.codegen

import io.mazewall.portal.spi.schema.PortalWireMethodDescriptor
import io.mazewall.portal.spi.schema.PortalWireParameterDescriptor
import io.mazewall.portal.spi.schema.PortalWireReplyDescriptor
import io.mazewall.portal.spi.schema.PortalWireServiceDescriptor
import io.mazewall.portal.spi.schema.PortalWireSchema as SharedPortalWireSchema

internal object PortalWireSchema {
    fun describe(
        schema: PortalServiceSchema,
        workerEnabled: Boolean,
    ): String = SharedPortalWireSchema.describe(schema.toWireDescriptor(), workerEnabled)

    fun fingerprint(schema: PortalServiceSchema): String = SharedPortalWireSchema.fingerprint(schema.toWireDescriptor())

    private fun PortalServiceSchema.toWireDescriptor(): PortalWireServiceDescriptor =
        PortalWireServiceDescriptor(
            service = service,
            methods =
                methods.map { method ->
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
                        exceptionTypeNames = method.method.exceptionTypes
                            .map { it.name }
                            .sorted(),
                    )
                },
        )
}
