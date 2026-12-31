package demo.vulnapp.config

import dev.mazewall.enforcer.api.ContainmentViolationEvidence
import dev.mazewall.enforcer.api.ContainmentViolationException
import dev.mazewall.platform.syscall.ErrnoMapping
import org.springframework.http.HttpStatus
import org.springframework.http.ResponseEntity
import org.springframework.web.bind.annotation.ExceptionHandler
import org.springframework.web.bind.annotation.RestControllerAdvice

/** Preserve the library's evidence strength; an unknown origin is a server failure, not denial proof. */
@RestControllerAdvice
internal class ContainmentHttpAdvice {
    @ExceptionHandler(ContainmentViolationException::class)
    fun refused(failure: ContainmentViolationException): ResponseEntity<Map<String, String>> {
        val status = when (failure.evidence) {
            ContainmentViolationEvidence.KERNEL_OBSERVED,
            ContainmentViolationEvidence.JDK_PERMISSION_DENIAL,
            -> HttpStatus.FORBIDDEN
        }
        val detail = when (failure.evidence) {
            ContainmentViolationEvidence.KERNEL_OBSERVED -> "Observed policy denial: ${failure.errno?.let(ErrnoMapping::getSymbolicName).orEmpty()}"
            ContainmentViolationEvidence.JDK_PERMISSION_DENIAL -> failure.cause?.let { "${it.javaClass.simpleName}: ${it.message.orEmpty()}" } ?: "Permission failure was inferred"
        }
        return ResponseEntity.status(status).body(mapOf("error" to "containment-refused", "evidence" to failure.evidence.name, "detail" to detail.take(MAX_DETAIL_LENGTH)))
    }

    private companion object {
        const val MAX_DETAIL_LENGTH = 512
    }
}
