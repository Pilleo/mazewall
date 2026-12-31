package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.SbobFailureException
import java.net.InetAddress
import java.net.URI
import java.net.UnknownHostException
import java.util.Locale

// @ref: docs/architecture/proposal-sbob-dependency-xray.md

/**
 * Validates HTTP/HTTPS Maven redirect targets against scheme downgrades, userinfo smuggling,
 * and SSRF to loopback, link-local, RFC1918/site-local, CGNAT, ULA, unspecified, or multicast IPs.
 */
internal object MavenRedirectValidator {
    private const val BYTE_MASK = 0xFF
    private const val IPV4_BYTE_LEN = 4
    private const val IPV6_BYTE_LEN = 16
    private const val HTTP_DEFAULT_PORT = 80
    private const val HTTPS_DEFAULT_PORT = 443
    private const val CGNAT_FIRST_OCTET = 100
    private const val CGNAT_SECOND_MIN = 64
    private const val CGNAT_SECOND_MAX = 127
    private const val ULA_MASK = 0xFE
    private const val ULA_PREFIX = 0xFC
    private val LOOPBACK_HOSTS = setOf("127.0.0.1", "localhost", "::1")

    fun validate(
        fromUri: URI,
        location: String,
        initialUri: URI = fromUri,
        hostResolver: (String) -> Array<InetAddress> = InetAddress::getAllByName,
    ): URI {
        val nextUri =
            try {
                fromUri.resolve(location)
            } catch (ex: IllegalArgumentException) {
                throwInvalidRedirect("Invalid redirect Location '$location' from $fromUri", ex)
            }
        if (nextUri.rawUserInfo != null) {
            throwInvalidRedirect("Refusing redirect containing userinfo: $nextUri")
        }
        val fromScheme = fromUri.scheme.orEmpty().lowercase(Locale.ROOT)
        val nextScheme = nextUri.scheme.orEmpty().lowercase(Locale.ROOT)
        if (fromScheme == "https" && nextScheme != "https") {
            throwInvalidRedirect("Refusing insecure redirect downgrade from $fromUri to $nextUri")
        }
        when (nextScheme) {
            "https" -> if (nextUri.host.isNullOrBlank()) throwInvalidRedirect("Maven repository URI missing host: '$nextUri'")
            "http" -> if (!isLoopbackHost(nextUri.host)) throwInvalidRedirect("Refusing redirect to non-loopback plaintext HTTP host: $nextUri")
            else -> throwInvalidRedirect("Refusing redirect to disallowed scheme '$nextScheme': $nextUri")
        }
        if (!isSameHttpLoopbackOrigin(initialUri, nextUri)) {
            rejectDisallowedRedirectIps(nextUri, hostResolver)
        }
        return nextUri
    }

    fun isLoopbackHost(host: String?): Boolean {
        val normalized = normalizeHost(host) ?: return false
        return normalized in LOOPBACK_HOSTS
    }

    private fun isSameHttpLoopbackOrigin(
        initialUri: URI,
        nextUri: URI,
    ): Boolean {
        val initialScheme = initialUri.scheme.orEmpty().lowercase(Locale.ROOT)
        val nextScheme = nextUri.scheme.orEmpty().lowercase(Locale.ROOT)
        val initialHost = normalizeHost(initialUri.host)
        val nextHost = normalizeHost(nextUri.host)
        return initialScheme == "http" &&
            nextScheme == "http" &&
            initialHost != null &&
            initialHost in LOOPBACK_HOSTS &&
            initialHost == nextHost &&
            effectivePort(initialUri, initialScheme) == effectivePort(nextUri, nextScheme)
    }

    private fun rejectDisallowedRedirectIps(
        targetUri: URI,
        hostResolver: (String) -> Array<InetAddress>,
    ) {
        val host = normalizeHost(targetUri.host) ?: throwInvalidRedirect("Maven redirect URI missing host: '$targetUri'")
        val addresses =
            try {
                hostResolver(host)
            } catch (ex: UnknownHostException) {
                throwInvalidRedirect("Failed to resolve redirect target host '$host': $targetUri", ex)
            }
        if (addresses.isEmpty()) {
            throwInvalidRedirect("Redirect target host '$host' resolved to no addresses: $targetUri")
        }
        if (addresses.any(::isDisallowedRedirectAddress)) {
            throwInvalidRedirect("Refusing redirect to disallowed private/internal address for $targetUri")
        }
    }

    private fun isDisallowedRedirectAddress(addr: InetAddress): Boolean {
        if (
            addr.isAnyLocalAddress ||
            addr.isLoopbackAddress ||
            addr.isLinkLocalAddress ||
            addr.isSiteLocalAddress ||
            addr.isMulticastAddress
        ) {
            return true
        }
        val bytes = addr.address
        return when (bytes.size) {
            IPV4_BYTE_LEN -> {
                val b0 = bytes[0].toInt() and BYTE_MASK
                val b1 = bytes[1].toInt() and BYTE_MASK
                b0 == 0 || (b0 == CGNAT_FIRST_OCTET && b1 in CGNAT_SECOND_MIN..CGNAT_SECOND_MAX)
            }
            IPV6_BYTE_LEN -> (bytes[0].toInt() and ULA_MASK) == ULA_PREFIX
            else -> true
        }
    }

    private fun effectivePort(
        uri: URI,
        scheme: String,
    ): Int =
        when {
            uri.port >= 0 -> uri.port
            scheme == "https" -> HTTPS_DEFAULT_PORT
            else -> HTTP_DEFAULT_PORT
        }

    private fun normalizeHost(host: String?): String? =
        host
            ?.trim()
            ?.trimStart('[')
            ?.trimEnd(']')
            ?.lowercase(Locale.ROOT)
            ?.takeIf { it.isNotEmpty() }

    private fun throwInvalidRedirect(
        message: String,
        cause: Throwable? = null,
    ): Nothing = throw SbobFailureException(ExitCode.ERR_INVALID_CONFIGURATION, message, cause = cause)
}
