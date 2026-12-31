package dev.mazewall.sbob.schema

/**
 * Fail-closed exception carrying the deterministic [ExitCode] for CLI, Gradle, and agent surfaces.
 */
public class SbobFailureException(
    public val exitCode: ExitCode,
    message: String,
    public val witnessChain: List<String> = emptyList(),
    cause: Throwable? = null,
) : RuntimeException(formatMessage(exitCode, message, witnessChain), cause) {
    private companion object {
        fun formatMessage(
            exitCode: ExitCode,
            message: String,
            witnessChain: List<String>,
        ): String {
            if (witnessChain.isEmpty()) {
                return "[${exitCode.name} (${exitCode.code})] $message"
            }
            val trace = witnessChain.joinToString(" -> ")
            return "[${exitCode.name} (${exitCode.code})] $message (witness: $trace)"
        }
    }
}
