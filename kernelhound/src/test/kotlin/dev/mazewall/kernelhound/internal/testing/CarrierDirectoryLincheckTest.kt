package dev.mazewall.kernelhound.internal.testing

import org.jetbrains.lincheck.datastructures.IntGen
import org.jetbrains.lincheck.datastructures.ModelCheckingOptions
import org.jetbrains.lincheck.datastructures.Operation
import org.jetbrains.lincheck.datastructures.Param
import org.jetbrains.lincheck.datastructures.StringGen
import org.junit.jupiter.api.Test

/**
 * Lincheck model-checking tests verifying linearizability and deadlock freedom of
 * [ActiveTaskRegistry.CarrierDirectory] under concurrent record/evict/lookup interleavings.
 */
@Param(name = "tid", gen = IntGen::class, conf = "1:2")
@Param(name = "name", gen = StringGen::class, conf = "2:ab")
class CarrierDirectoryLincheckTest {
    private val directory = ActiveTaskRegistry.CarrierDirectory()

    @Operation
    fun record(
        @Param(name = "tid") tid: Int,
        @Param(name = "name") name: String,
    ) {
        directory.record(tid, name)
    }

    @Operation
    fun recordIfUnmapped(
        @Param(name = "tid") tid: Int,
        @Param(name = "name") name: String,
    ): Boolean = directory.recordIfUnmapped(tid, name)

    @Operation
    fun evictTid(
        @Param(name = "tid") tid: Int,
    ) {
        directory.evictTid(tid)
    }

    @Operation
    fun evictIfMatches(
        @Param(name = "tid") tid: Int,
        @Param(name = "name") name: String,
    ) {
        directory.evictIfMatches(tid, name)
    }

    @Operation
    fun nameFor(
        @Param(name = "tid") tid: Int,
    ): String? = directory.nameFor(tid)

    @Operation
    fun tidFor(
        @Param(name = "name") name: String,
    ): Int? = directory.tidFor(name)

    @Operation
    fun validatedNameFor(
        @Param(name = "tid") tid: Int,
        @Param(name = "name") osName: String,
    ): String? = directory.validatedNameFor(tid, osName)

    @Operation
    fun carrierNamesForOtherTids(
        @Param(name = "tid") tid: Int,
    ): Set<String> = directory.carrierNamesForOtherTids(tid)

    @Test
    fun `CarrierDirectory concurrent updates and lookups remain linearizable`() {
        ModelCheckingOptions()
            .threads(2)
            .actorsPerThread(2)
            .actorsBefore(0)
            .actorsAfter(1)
            .iterations(25)
            .invocationsPerIteration(50)
            .check(this::class)
    }
}
