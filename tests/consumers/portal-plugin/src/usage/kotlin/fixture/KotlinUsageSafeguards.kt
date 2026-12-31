package fixture

import dev.mazewall.portal.PortalOperationCall
import dev.mazewall.portal.PortalRuntime
import dev.mazewall.portal.PortalServiceId
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit.SECONDS

fun holdUsageDispatch(runtime: PortalRuntime, entered: CountDownLatch, release: CountDownLatch) =
    runtime.prepare(
        UsageSafeguards::class.java,
        PortalServiceId("usage-safeguards"),
        PortalOperationCall<UsageSafeguards, UsageSafeguards.Context, UsageSafeguards.Observation> { service, context ->
            entered.countDown()
            check(release.await(5, SECONDS)) { "usage dispatcher was not released" }
            service.observe(context)
        },
    ).submit(UsageSafeguards.Context("held", false, byteArrayOf(42)))

fun main() {
    JavaUsageSafeguards.verify { runtime, context ->
        runtime.bind(UsageSafeguardsPortalStub.OBSERVE_OPERATION).submit(context)
    }
    println("KOTLIN_PORTAL_USAGE_SAFEGUARDS_OK")
}
