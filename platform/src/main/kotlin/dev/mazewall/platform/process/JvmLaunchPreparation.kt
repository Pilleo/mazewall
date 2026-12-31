package dev.mazewall.platform.process

/** Trusted operator boundary before acquiring the child. The library supplies no environment values. */
public fun interface JvmLaunchPreparation {
    /** Prepare operator-owned launch settings; the command and owned pipe transport must stay intact. */
    public fun prepare(builder: ProcessBuilder)
}
