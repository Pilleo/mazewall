package io.mazewall.sbob.core.internal

import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.SbobFailureException
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.ConnectException
import java.net.URI
import java.net.URISyntaxException
import java.net.http.HttpClient
import java.net.http.HttpConnectTimeoutException
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.net.http.HttpTimeoutException
import java.nio.charset.StandardCharsets
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.security.MessageDigest
import java.time.Duration
import java.time.Instant
import java.util.ArrayDeque
import java.util.HexFormat
import java.util.Locale

// @ref: docs/architecture/proposal-sbob-dependency-xray.md

/** Strictly validated Maven artifact coordinate (`group:artifact:version[:classifier]`). */
public data class GavCoordinate(
    public val groupId: String,
    public val artifactId: String,
    public val version: String,
    public val classifier: String? = null,
) {
    init {
        validateToken("groupId", groupId, isGroupId = true)
        validateToken("artifactId", artifactId, isGroupId = false)
        validateToken("version", version, isGroupId = false)
        if (version.endsWith("-SNAPSHOT", ignoreCase = true)) {
            throwInvalidConfig("SNAPSHOT versions are not permitted for deterministic X-Ray resolution: '$displayCoordinates'")
        }
        if (classifier != null) validateToken("classifier", classifier, isGroupId = false)
    }

    /** Canonical colon-separated coordinate string. */
    public val displayCoordinates: String
        get() = if (classifier == null) "$groupId:$artifactId:$version" else "$groupId:$artifactId:$version:$classifier"

    /** Group and artifact pair (`groupId:artifactId`). */
    public val groupArtifactKey: String
        get() = "$groupId:$artifactId"

    /** Returns the Maven2 repository-relative path for [extension] (omitting classifier for `pom`). */
    public fun toRepositoryRelativePath(extension: String): String {
        val ext = extension.removePrefix(".").trim()
        if (!EXTENSION_REGEX.matches(ext) || ext.contains("..")) throwInvalidConfig("Invalid Maven artifact extension: '$extension'")
        val effectiveClassifier = if (ext.equals("pom", ignoreCase = true)) null else classifier
        val classifierSuffix = effectiveClassifier?.let { "-$it" }.orEmpty()
        return "${groupId.replace('.', '/')}/$artifactId/$version/$artifactId-$version$classifierSuffix.$ext"
    }

    public companion object {
        private val TOKEN_REGEX = Regex("^[A-Za-z0-9._+-]+$")
        private val EXTENSION_REGEX = Regex("^[A-Za-z0-9]+(\\.[A-Za-z0-9]+)*$")
        private const val MIN_PARTS = 3
        private const val MAX_PARTS = 4

        /** Parses `group:artifact:version[:classifier]` strictly, failing closed with [ExitCode.ERR_INVALID_CONFIGURATION]. */
        public fun parse(raw: String): GavCoordinate {
            if (raw.isEmpty() || raw.any { ch -> ch.isWhitespace() || ch.isISOControl() }) {
                throwInvalidConfig("Invalid Maven coordinate '$raw': expected group:artifact:version[:classifier]")
            }
            val parts = raw.split(':')
            if (parts.size !in MIN_PARTS..MAX_PARTS) {
                throwInvalidConfig("Invalid Maven coordinate '$raw': expected 3 or 4 colon-separated segments")
            }
            val classifier = if (parts.size == MAX_PARTS) parts[MIN_PARTS] else null
            return GavCoordinate(groupId = parts[0], artifactId = parts[1], version = parts[2], classifier = classifier)
        }

        private fun validateToken(
            label: String,
            value: String,
            isGroupId: Boolean,
        ) {
            val invalid =
                value.isEmpty() || value.startsWith('.') || value.startsWith('-') ||
                    value.contains("..") || value.contains('/') || value.contains('\\') || !TOKEN_REGEX.matches(value)
            if (invalid) throwInvalidConfig("Invalid Maven coordinate $label '$value'")
            if (isGroupId && value.split('.').any { seg -> seg.isEmpty() }) {
                throwInvalidConfig("Invalid Maven coordinate groupId '$value': contains empty dot-segment")
            }
        }
    }
}

/** Configuration for [MavenGavResolver]. */
public data class MavenGavResolutionOptions(
    public val repositories: List<String> = emptyList(),
    public val m2CacheDir: Path? = null,
    public val transitive: Boolean = true,
    public val offline: Boolean = false,
    public val userAgent: String = "sbob-cli/0.1.0",
    public val connectTimeout: Duration = Duration.ofSeconds(DEFAULT_CONNECT_TIMEOUT_SECONDS),
    public val requestTimeout: Duration = Duration.ofSeconds(DEFAULT_REQUEST_TIMEOUT_SECONDS),
    public val totalTimeout: Duration = Duration.ofSeconds(DEFAULT_TOTAL_TIMEOUT_SECONDS),
) {
    public companion object {
        private const val DEFAULT_CONNECT_TIMEOUT_SECONDS = 10L
        private const val DEFAULT_REQUEST_TIMEOUT_SECONDS = 30L
        private const val DEFAULT_TOTAL_TIMEOUT_SECONDS = 120L
    }
}

/** Deterministic result returned by [MavenGavResolver.resolve]. */
public data class ResolvedGavArtifacts(
    public val root: GavCoordinate,
    public val jarPaths: List<Path>,
    public val resolvedCoordinates: List<GavCoordinate>,
    public val skippedOptionalOrProvided: Int,
)

/**
 * Hardened offline/remote Maven2 GAV resolver with XXE-safe effective-POM assembly,
 * nearest-wins BFS mediation, mandatory remote SHA-256/SHA-1 verification, and strict cache confinement.
 */
public object MavenGavResolver {
    private const val MAVEN_CENTRAL_URL = "https://repo.maven.apache.org/maven2/"
    private const val GOOGLE_MIRROR_URL = "https://maven-central.storage-download.googleapis.com/maven2/"
    private const val MAX_TRANSITIVE_DEPTH = 16
    private const val MAX_RESOLVED_ARTIFACTS = 200
    private const val MAX_SINGLE_JAR_BYTES = 128L * 1024L * 1024L

    /** Parses [rawCoordinate] and resolves its JAR (and optional transitive closure). */
    public fun resolve(
        rawCoordinate: String,
        options: MavenGavResolutionOptions = MavenGavResolutionOptions(),
    ): ResolvedGavArtifacts = resolve(GavCoordinate.parse(rawCoordinate), options)

    /** Resolves [root] and optionally its transitive `compile`/`runtime` closure into local cached JAR paths. */
    public fun resolve(
        root: GavCoordinate,
        options: MavenGavResolutionOptions = MavenGavResolutionOptions(),
    ): ResolvedGavArtifacts {
        val normalizedRepos = options.repositories.ifEmpty { defaultRepositories(isCiEnvironment()) }.map(::validateAndNormalizeRepo)
        val cacheRoot = (options.m2CacheDir ?: Path.of(System.getProperty("user.home"), ".m2", "repository")).toAbsolutePath().normalize()
        val deadline = Instant.now() + options.totalTimeout
        val needsHttp = !options.offline && normalizedRepos.any { it is NormalizedRepo.RemoteHttp }
        return if (needsHttp) {
            HttpClient
                .newBuilder()
                .followRedirects(HttpClient.Redirect.NEVER)
                .connectTimeout(options.connectTimeout)
                .build()
                .use { client -> executeResolution(root, ResolutionSession(options, normalizedRepos, cacheRoot, deadline, client)) }
        } else {
            executeResolution(root, ResolutionSession(options, normalizedRepos, cacheRoot, deadline, httpClient = null))
        }
    }

    internal fun defaultRepositories(isCi: Boolean): List<String> = if (isCi) listOf(GOOGLE_MIRROR_URL, MAVEN_CENTRAL_URL) else listOf(MAVEN_CENTRAL_URL, GOOGLE_MIRROR_URL)

    private fun isCiEnvironment(): Boolean = System.getenv("CI").equals("true", ignoreCase = true) || System.getenv("GITHUB_ACTIONS").equals("true", ignoreCase = true)

    private fun executeResolution(
        root: GavCoordinate,
        session: ResolutionSession,
    ): ResolvedGavArtifacts {
        val selected = LinkedHashMap<ModuleKey, GavCoordinate>()
        val jarPaths = mutableListOf<Path>()
        val resolvedCoords = mutableListOf<GavCoordinate>()
        val queue = ArrayDeque<QueueNode>().apply { add(QueueNode(root, depth = 0, exclusions = emptySet())) }
        var skippedOptionalOrProvided = 0

        while (queue.isNotEmpty()) {
            val node = queue.removeFirst()
            val moduleKey = ModuleKey(node.coordinate.groupId, node.coordinate.artifactId, node.coordinate.classifier)
            if (moduleKey in selected) continue
            if (selected.size >= MAX_RESOLVED_ARTIFACTS) {
                throwInvalidInput("Transitive dependency count exceeded limit ($MAX_RESOLVED_ARTIFACTS) at ${node.coordinate.displayCoordinates}")
            }
            selected[moduleKey] = node.coordinate
            val effectivePom = MavenPomParser.parseEffectivePom(node.coordinate, node.exclusions) { pomCoord -> readPomBytes(pomCoord, session) }
            if (effectivePom.isJarPackaging) {
                jarPaths.add(resolveArtifactFile(node.coordinate, "jar", MAX_SINGLE_JAR_BYTES, session))
                resolvedCoords.add(node.coordinate)
            }
            skippedOptionalOrProvided += effectivePom.skippedOptionalOrProvided
            if (session.options.transitive) enqueueDependencies(node, effectivePom.dependencies, selected, queue)
        }
        return ResolvedGavArtifacts(root = root, jarPaths = jarPaths, resolvedCoordinates = resolvedCoords, skippedOptionalOrProvided = skippedOptionalOrProvided)
    }

    private fun enqueueDependencies(
        parent: QueueNode,
        dependencies: List<ResolvedPomDependency>,
        selected: Map<ModuleKey, GavCoordinate>,
        queue: ArrayDeque<QueueNode>,
    ) {
        if (dependencies.isEmpty()) return
        if (parent.depth >= MAX_TRANSITIVE_DEPTH) {
            throwInvalidInput("Transitive dependency depth exceeded limit ($MAX_TRANSITIVE_DEPTH) at ${parent.coordinate.displayCoordinates}")
        }
        for (dep in dependencies) {
            val depKey = ModuleKey(dep.coordinate.groupId, dep.coordinate.artifactId, dep.coordinate.classifier)
            if (depKey !in selected) queue.addLast(QueueNode(dep.coordinate, parent.depth + 1, parent.exclusions + dep.exclusions))
        }
    }

    private fun readPomBytes(
        coordinate: GavCoordinate,
        session: ResolutionSession,
    ): ByteArray {
        val pomPath = resolveArtifactFile(coordinate, "pom", MavenPomParser.MAX_POM_BYTES.toLong(), session)
        val size = Files.size(pomPath)
        if (size > MavenPomParser.MAX_POM_BYTES) {
            throwInvalidInput("POM for ${coordinate.displayCoordinates} exceeds ${MavenPomParser.MAX_POM_BYTES} bytes ($size)")
        }
        return Files.newInputStream(pomPath, LinkOption.NOFOLLOW_LINKS).use { stream -> stream.readAllBytes() }
    }
}

private const val MAX_REDIRECTS = 3
private const val STREAM_BUFFER_BYTES = 8 * 1024
private const val MAX_TOTAL_DOWNLOAD_BYTES = 256L * 1024L * 1024L
private const val SHA256_HEX_LEN = 64
private const val SHA1_HEX_LEN = 40
private const val HTTP_OK = 200
private const val HTTP_NOT_FOUND = 404
private const val HTTP_TOO_MANY_REQUESTS = 429
private const val HTTP_SERVER_ERROR_MIN = 500
private const val HTTP_SERVER_ERROR_MAX = 599
private const val HTTP_TEMP_REDIRECT = 307
private const val HTTP_PERM_REDIRECT = 308

private val REDIRECT_CODES = setOf(301, 302, 303, HTTP_TEMP_REDIRECT, HTTP_PERM_REDIRECT)
private val SCHEME_PREFIX_REGEX = Regex("^[A-Za-z][A-Za-z0-9+.-]*:")
private val WHITESPACE_REGEX = Regex("\\s+")
private val HEX_REGEX = Regex("^[0-9a-fA-F]+$")
private val LOOPBACK_HOSTS = setOf("127.0.0.1", "localhost", "::1")

private data class ModuleKey(
    val groupId: String,
    val artifactId: String,
    val classifier: String?,
)

private data class QueueNode(
    val coordinate: GavCoordinate,
    val depth: Int,
    val exclusions: Set<PomExclusion>,
)

private data class VerifiedDigests(
    val sha256Hex: String,
    val sha1Hex: String,
)

private sealed interface NormalizedRepo {
    data class LocalDir(
        val rootPath: Path,
    ) : NormalizedRepo

    data class RemoteHttp(
        val baseUri: URI,
    ) : NormalizedRepo
}

private sealed interface FetchOutcome {
    data class Found(
        val path: Path,
    ) : FetchOutcome

    data object NotFound : FetchOutcome

    data class RetryableError(
        val detail: String,
    ) : FetchOutcome
}

private sealed interface HttpOutcome {
    data class Ok(
        val response: HttpResponse<InputStream>,
    ) : HttpOutcome

    data object NotFound : HttpOutcome

    data class Retryable(
        val detail: String,
    ) : HttpOutcome
}

private class ResolutionSession(
    val options: MavenGavResolutionOptions,
    val repos: List<NormalizedRepo>,
    val cacheRoot: Path,
    val deadline: Instant,
    val httpClient: HttpClient?,
) {
    var totalDownloadedBytes: Long = 0L

    fun remainingTimeout(): Duration {
        val remaining = Duration.between(Instant.now(), deadline)
        if (remaining.isZero || remaining.isNegative) throwInvalidInput("Maven resolution timed out after ${options.totalTimeout}")
        return if (remaining < options.requestTimeout) remaining else options.requestTimeout
    }
}

private fun resolveArtifactFile(
    coordinate: GavCoordinate,
    extension: String,
    maxBytes: Long,
    session: ResolutionSession,
): Path {
    val relPath = coordinate.toRepositoryRelativePath(extension)
    val cachedPath = confinedPath(session.cacheRoot, relPath)
    verifyNoSymlinksBelowRoot(session.cacheRoot, cachedPath)
    if (Files.isRegularFile(cachedPath, LinkOption.NOFOLLOW_LINKS)) {
        val _ = verifyExistingLocalDigests(cachedPath, maxBytes, session, requireDigestResult = false)
        return cachedPath
    }
    val errors = mutableListOf<String>()
    for (repo in session.repos) {
        when (val outcome = fetchFromRepo(repo, relPath, cachedPath, maxBytes, session)) {
            is FetchOutcome.Found -> return outcome.path
            FetchOutcome.NotFound -> errors.add("${describeRepo(repo)}: not found")
            is FetchOutcome.RetryableError -> errors.add("${describeRepo(repo)}: ${outcome.detail}")
        }
    }
    val prefix = if (session.options.offline) "Offline mode: artifact not found in cache or local file repositories" else "Artifact not found in configured repositories"
    throwInvalidInput("$prefix for $relPath (${errors.joinToString("; ")})")
}

private fun fetchFromRepo(
    repo: NormalizedRepo,
    relPath: String,
    cachedPath: Path,
    maxBytes: Long,
    session: ResolutionSession,
): FetchOutcome =
    when (repo) {
        is NormalizedRepo.LocalDir -> fetchFromLocalRepo(repo, relPath, cachedPath, maxBytes, session)
        is NormalizedRepo.RemoteHttp ->
            if (session.options.offline) FetchOutcome.RetryableError("skipped (offline)") else fetchFromRemoteRepo(repo, relPath, cachedPath, maxBytes, session)
    }

private fun fetchFromLocalRepo(
    repo: NormalizedRepo.LocalDir,
    relPath: String,
    cachedPath: Path,
    maxBytes: Long,
    session: ResolutionSession,
): FetchOutcome {
    val source = confinedPath(repo.rootPath, relPath)
    verifyNoSymlinksBelowRoot(repo.rootPath, source)
    if (!Files.isRegularFile(source, LinkOption.NOFOLLOW_LINKS)) return FetchOutcome.NotFound
    val digests = requireNotNull(verifyExistingLocalDigests(source, maxBytes, session, requireDigestResult = true))
    if (source.normalize() != cachedPath.normalize()) {
        ensureParentDirsNoSymlinks(session.cacheRoot, cachedPath)
        writeFileAtomically(cachedPath, ".sbob-") { temp -> Files.copy(source, temp, StandardCopyOption.REPLACE_EXISTING) }
        writeSha256Sidecar(cachedPath, digests.sha256Hex)
    }
    return FetchOutcome.Found(cachedPath)
}

private fun fetchFromRemoteRepo(
    repo: NormalizedRepo.RemoteHttp,
    relPath: String,
    cachedPath: Path,
    maxBytes: Long,
    session: ResolutionSession,
): FetchOutcome {
    val client = checkNotNull(session.httpClient) { "HTTP client unavailable for remote fetch" }
    val targetUri = repo.baseUri.resolve(relPath)
    return when (val httpOutcome = sendWithRedirects(client, targetUri, session)) {
        HttpOutcome.NotFound -> FetchOutcome.NotFound
        is HttpOutcome.Retryable -> FetchOutcome.RetryableError(httpOutcome.detail)
        is HttpOutcome.Ok -> downloadAndVerifyRemote(client, targetUri, httpOutcome.response, cachedPath, maxBytes, session)
    }
}

private fun downloadAndVerifyRemote(
    client: HttpClient,
    originUri: URI,
    response: HttpResponse<InputStream>,
    cachedPath: Path,
    maxBytes: Long,
    session: ResolutionSession,
): FetchOutcome {
    val contentLength = response.headers().firstValueAsLong("content-length").orElse(-1L)
    if (contentLength > maxBytes) {
        response.body().close()
        throwInvalidInput("Remote artifact '$originUri' declares Content-Length $contentLength exceeding $maxBytes bytes")
    }
    ensureParentDirsNoSymlinks(session.cacheRoot, cachedPath)
    var sha256Hex = ""
    writeFileAtomically(cachedPath, ".sbob-") { tempFile ->
        val digests =
            response.body().use { input ->
                Files.newOutputStream(tempFile).use { out -> digestStream(input, out, maxBytes, session, originUri.toString()) }
            }
        verifyRemoteChecksum(client, originUri, digests, session)
        sha256Hex = digests.sha256Hex
    }
    writeSha256Sidecar(cachedPath, sha256Hex)
    return FetchOutcome.Found(cachedPath)
}

private fun verifyRemoteChecksum(
    client: HttpClient,
    originUri: URI,
    digests: VerifiedDigests,
    session: ResolutionSession,
) {
    val sha256Uri = URI("$originUri.sha256")
    val sha256Text = fetchOptionalText(client, sha256Uri, session)
    if (sha256Text != null) {
        checkDigestMatch(sha256Text, SHA256_HEX_LEN, digests.sha256Hex, "SHA-256", originUri.toString(), sha256Uri.toString())
        return
    }
    val sha1Uri = URI("$originUri.sha1")
    val sha1Text = fetchOptionalText(client, sha1Uri, session)
    if (sha1Text != null) {
        checkDigestMatch(sha1Text, SHA1_HEX_LEN, digests.sha1Hex, "SHA-1", originUri.toString(), sha1Uri.toString())
        return
    }
    throwIntegrityError("Missing mandatory remote checksum (.sha256/.sha1) for $originUri")
}

private fun fetchOptionalText(
    client: HttpClient,
    uri: URI,
    session: ResolutionSession,
): String? {
    val outcome = sendWithRedirects(client, uri, session)
    if (outcome !is HttpOutcome.Ok) return null
    val bytes = outcome.response.body().use { stream -> stream.readNBytes(STREAM_BUFFER_BYTES + 1) }
    if (bytes.size > STREAM_BUFFER_BYTES) throwInvalidInput("Checksum response '$uri' exceeds $STREAM_BUFFER_BYTES bytes")
    return String(bytes, StandardCharsets.UTF_8)
}

private fun sendWithRedirects(
    client: HttpClient,
    initialUri: URI,
    session: ResolutionSession,
): HttpOutcome {
    var currentUri = initialUri
    var result: HttpOutcome? = null
    var hop = 0
    while (result == null && hop <= MAX_REDIRECTS) {
        val request =
            HttpRequest
                .newBuilder(currentUri)
                .GET()
                .header("User-Agent", session.options.userAgent)
                .timeout(session.remainingTimeout())
                .build()
        val response = executeHttpRequest(client, request)
        if (response == null) {
            result = HttpOutcome.Retryable("transient connect failure")
        } else {
            val code = response.statusCode()
            if (code in REDIRECT_CODES) {
                response.body().close()
                currentUri = resolveNextRedirectUri(currentUri, initialUri, response, code, hop)
                hop += 1
            } else {
                result = classifyTerminalHttpResponse(response, code)
            }
        }
    }
    return result ?: HttpOutcome.Retryable("redirect loop exhausted")
}

private fun classifyTerminalHttpResponse(
    response: HttpResponse<InputStream>,
    code: Int,
): HttpOutcome =
    when {
        code == HTTP_OK -> HttpOutcome.Ok(response)
        code == HTTP_NOT_FOUND -> {
            response.body().close()
            HttpOutcome.NotFound
        }
        code == HTTP_TOO_MANY_REQUESTS || code in HTTP_SERVER_ERROR_MIN..HTTP_SERVER_ERROR_MAX -> {
            response.body().close()
            HttpOutcome.Retryable("HTTP $code")
        }
        else -> {
            response.body().close()
            HttpOutcome.Retryable("unexpected HTTP $code")
        }
    }

private fun resolveNextRedirectUri(
    currentUri: URI,
    initialUri: URI,
    response: HttpResponse<InputStream>,
    code: Int,
    hop: Int,
): URI {
    if (hop == MAX_REDIRECTS) throwInvalidInput("Exceeded max redirect limit ($MAX_REDIRECTS) for $initialUri")
    val location = response.headers().firstValue("location").orElse(null) ?: throwInvalidInput("Redirect HTTP $code missing Location header for $currentUri")
    return validateRedirectTarget(currentUri, location)
}

private fun executeHttpRequest(
    client: HttpClient,
    request: HttpRequest,
): HttpResponse<InputStream>? =
    try {
        client.send(request, HttpResponse.BodyHandlers.ofInputStream())
    } catch (_: HttpConnectTimeoutException) {
        null
    } catch (_: ConnectException) {
        null
    } catch (ex: HttpTimeoutException) {
        throwInvalidInput("HTTP request timed out for ${request.uri()}: ${ex.message.orEmpty()}", ex)
    } catch (ex: InterruptedException) {
        Thread.currentThread().interrupt()
        throwInvalidInput("HTTP request interrupted for ${request.uri()}", ex)
    } catch (ex: IOException) {
        throwInvalidInput("HTTP transport failure for ${request.uri()}: ${ex.message.orEmpty()}", ex)
    }

internal fun validateRedirectTarget(
    fromUri: URI,
    location: String,
): URI {
    val nextUri =
        try {
            fromUri.resolve(location)
        } catch (ex: IllegalArgumentException) {
            throwInvalidConfig("Invalid redirect Location '$location' from $fromUri", ex)
        }
    val fromScheme = fromUri.scheme.orEmpty().lowercase(Locale.ROOT)
    val nextScheme = nextUri.scheme.orEmpty().lowercase(Locale.ROOT)
    if (fromScheme == "https" && nextScheme != "https") throwInvalidConfig("Refusing insecure redirect downgrade from $fromUri to $nextUri")
    when (nextScheme) {
        "https" -> if (nextUri.host.isNullOrBlank()) throwInvalidConfig("Maven repository URI missing host: '$nextUri'")
        "http" -> if (!isLoopbackHost(nextUri.host)) throwInvalidConfig("Refusing redirect to non-loopback plaintext HTTP host: $nextUri")
        else -> throwInvalidConfig("Refusing redirect to disallowed scheme '$nextScheme': $nextUri")
    }
    return nextUri
}

private fun digestStream(
    input: InputStream,
    output: OutputStream?,
    maxBytes: Long,
    session: ResolutionSession,
    sourceLabel: String,
): VerifiedDigests {
    val sha256 = MessageDigest.getInstance("SHA-256")
    val sha1 = MessageDigest.getInstance("SHA-1")
    val buffer = ByteArray(STREAM_BUFFER_BYTES)
    var fileBytes = 0L
    while (true) {
        val read = input.read(buffer)
        if (read < 0) break
        fileBytes += read
        session.totalDownloadedBytes += read
        if (fileBytes > maxBytes) throwInvalidInput("Artifact '$sourceLabel' exceeds single-file cap of $maxBytes bytes")
        if (session.totalDownloadedBytes > MAX_TOTAL_DOWNLOAD_BYTES) throwInvalidInput("Cumulative Maven bytes exceeded cap of $MAX_TOTAL_DOWNLOAD_BYTES bytes")
        sha256.update(buffer, 0, read)
        sha1.update(buffer, 0, read)
        output?.write(buffer, 0, read)
    }
    val hex = HexFormat.of()
    return VerifiedDigests(hex.formatHex(sha256.digest()), hex.formatHex(sha1.digest()))
}

private fun verifyExistingLocalDigests(
    file: Path,
    maxBytes: Long,
    session: ResolutionSession,
    requireDigestResult: Boolean,
): VerifiedDigests? {
    val sha256Sidecar = file.resolveSibling("${file.fileName}.sha256")
    val sha1Sidecar = file.resolveSibling("${file.fileName}.sha1")
    val has256 = Files.isRegularFile(sha256Sidecar, LinkOption.NOFOLLOW_LINKS)
    val has1 = Files.isRegularFile(sha1Sidecar, LinkOption.NOFOLLOW_LINKS)
    if (!requireDigestResult && !has256 && !has1) return null
    val size = Files.size(file)
    if (size > maxBytes) throwInvalidInput("Local artifact '$file' exceeds single-file cap of $maxBytes bytes ($size)")
    val digests = Files.newInputStream(file, LinkOption.NOFOLLOW_LINKS).use { input -> digestStream(input, null, maxBytes, session, file.toString()) }
    if (has256) checkDigestMatch(Files.readString(sha256Sidecar, StandardCharsets.UTF_8), SHA256_HEX_LEN, digests.sha256Hex, "SHA-256", file.toString(), sha256Sidecar.toString())
    if (has1) checkDigestMatch(Files.readString(sha1Sidecar, StandardCharsets.UTF_8), SHA1_HEX_LEN, digests.sha1Hex, "SHA-1", file.toString(), sha1Sidecar.toString())
    return digests
}

private fun checkDigestMatch(
    rawDigestText: String,
    expectedLength: Int,
    actualHex: String,
    algorithm: String,
    targetLabel: String,
    checksumLabel: String,
) {
    val firstToken = rawDigestText
        .trim()
        .split(WHITESPACE_REGEX, limit = 2)
        .firstOrNull()
        .orEmpty()
    if (firstToken.length != expectedLength || !HEX_REGEX.matches(firstToken)) {
        throwIntegrityError("Malformed checksum digest in $checksumLabel (expected $expectedLength hex chars)")
    }
    if (!firstToken.equals(actualHex, ignoreCase = true)) {
        throwIntegrityError("$algorithm mismatch for $targetLabel: expected ${firstToken.lowercase(Locale.ROOT)}, got $actualHex")
    }
}

private fun writeSha256Sidecar(
    target: Path,
    sha256Hex: String,
) {
    val sidecar = target.resolveSibling("${target.fileName}.sha256")
    writeFileAtomically(sidecar, ".sbob-sha-") { temp -> Files.writeString(temp, "$sha256Hex\n", StandardCharsets.UTF_8) }
}

private fun writeFileAtomically(
    target: Path,
    tempPrefix: String,
    writer: (Path) -> Unit,
) {
    val tempFile = Files.createTempFile(target.parent, tempPrefix, ".tmp")
    var moved = false
    try {
        writer(tempFile)
        try {
            Files.move(tempFile, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE)
        } catch (_: AtomicMoveNotSupportedException) {
            Files.move(tempFile, target, StandardCopyOption.REPLACE_EXISTING)
        }
        moved = true
    } finally {
        if (!moved) Files.deleteIfExists(tempFile)
    }
}

private fun validateAndNormalizeRepo(raw: String): NormalizedRepo {
    val trimmed = raw.trim()
    if (trimmed.isEmpty()) throwInvalidConfig("Maven repository URL/path must not be blank")
    if (!SCHEME_PREFIX_REGEX.containsMatchIn(trimmed)) {
        val localPath = Path.of(trimmed).toAbsolutePath().normalize()
        if (Files.isDirectory(localPath)) return NormalizedRepo.LocalDir(localPath)
        throwInvalidConfig("Maven repository path '$raw' is not an existing directory or valid URL")
    }
    val uri =
        try {
            URI(trimmed)
        } catch (ex: URISyntaxException) {
            throwInvalidConfig("Invalid Maven repository URI '$raw': ${ex.message.orEmpty()}", ex)
        }
    if (uri.rawQuery != null || uri.rawFragment != null) throwInvalidConfig("Maven repository URL must not contain query or fragment: '$raw'")
    return when (uri.scheme.orEmpty().lowercase(Locale.ROOT)) {
        "file" -> NormalizedRepo.LocalDir(Path.of(uri).toAbsolutePath().normalize())
        "https" -> {
            if (uri.host.isNullOrBlank()) throwInvalidConfig("Maven repository URI missing host: '$uri'")
            NormalizedRepo.RemoteHttp(ensureTrailingSlash(uri))
        }
        "http" -> {
            if (!isLoopbackHost(uri.host)) throwInvalidConfig("Insecure non-loopback plaintext HTTP Maven repository rejected: '$raw'")
            NormalizedRepo.RemoteHttp(ensureTrailingSlash(uri))
        }
        else -> throwInvalidConfig("Unsupported Maven repository scheme '${uri.scheme}': '$raw'")
    }
}

private fun ensureTrailingSlash(uri: URI): URI = if (uri.toString().endsWith('/')) uri else URI("$uri/")

private fun isLoopbackHost(host: String?): Boolean {
    val normalized = host
        ?.trim()
        ?.trimStart('[')
        ?.trimEnd(']')
        ?.lowercase(Locale.ROOT) ?: return false
    return normalized in LOOPBACK_HOSTS
}

private fun confinedPath(
    root: Path,
    relativePath: String,
): Path {
    val normalizedRoot = root.toAbsolutePath().normalize()
    val target = normalizedRoot.resolve(relativePath).normalize()
    if (!target.startsWith(normalizedRoot) || target == normalizedRoot) {
        throwInvalidConfig("Maven path escapes root directory '$normalizedRoot': '$relativePath'")
    }
    return target
}

private fun verifyNoSymlinksBelowRoot(
    root: Path,
    target: Path,
) {
    val normalizedRoot = root.toAbsolutePath().normalize()
    var cursor = normalizedRoot
    for (segment in normalizedRoot.relativize(target.toAbsolutePath().normalize())) {
        cursor = cursor.resolve(segment)
        if (Files.isSymbolicLink(cursor)) throwInvalidConfig("Refusing symlink inside Maven repository/cache path: '$cursor'")
    }
}

private fun ensureParentDirsNoSymlinks(
    cacheRoot: Path,
    target: Path,
) {
    val normalizedRoot = cacheRoot.toAbsolutePath().normalize()
    val parent = target.parent ?: throwInvalidConfig("Target cache path has no parent: '$target'")
    var cursor = normalizedRoot
    if (!Files.exists(cursor, LinkOption.NOFOLLOW_LINKS)) Files.createDirectories(cursor)
    for (segment in normalizedRoot.relativize(parent.toAbsolutePath().normalize())) {
        cursor = cursor.resolve(segment)
        if (Files.isSymbolicLink(cursor)) throwInvalidConfig("Refusing symlink directory inside Maven cache: '$cursor'")
        if (!Files.exists(cursor, LinkOption.NOFOLLOW_LINKS)) Files.createDirectory(cursor)
    }
}

private fun describeRepo(repo: NormalizedRepo): String =
    when (repo) {
        is NormalizedRepo.LocalDir -> repo.rootPath.toUri().toString()
        is NormalizedRepo.RemoteHttp -> repo.baseUri.toString()
    }

private fun throwInvalidConfig(
    message: String,
    cause: Throwable? = null,
): Nothing = throw SbobFailureException(ExitCode.ERR_INVALID_CONFIGURATION, message, cause = cause)

private fun throwInvalidInput(
    message: String,
    cause: Throwable? = null,
): Nothing = throw SbobFailureException(ExitCode.ERR_INVALID_INPUT, message, cause = cause)

private fun throwIntegrityError(message: String): Nothing = throw SbobFailureException(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED, message)
