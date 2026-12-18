package de.eudiwallet.backend.shared.crl

import de.eudiwallet.backend.shared.crypto.BOUNCY_CASTLE_PROVIDER
import de.eudiwallet.backend.shared.crypto.commonName
import de.eudiwallet.backend.shared.crypto.x509CertificateFactory
import de.eudiwallet.backend.shared.telemetry.TelemetryService
import de.eudiwallet.backend.shared.telemetry.walletGaugeBuilder
import io.github.oshai.kotlinlogging.KotlinLogging
import io.netty.channel.ChannelOption
import io.opentelemetry.api.common.AttributeKey
import io.opentelemetry.api.common.Attributes
import io.opentelemetry.api.metrics.Meter
import io.opentelemetry.api.trace.Span
import io.opentelemetry.api.trace.StatusCode
import org.bouncycastle.asn1.x509.CRLDistPoint
import org.bouncycastle.asn1.x509.DistributionPointName
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils
import org.springframework.beans.factory.annotation.Value
import org.springframework.http.client.reactive.ReactorClientHttpConnector
import org.springframework.scheduling.annotation.Scheduled
import org.springframework.stereotype.Component
import org.springframework.web.reactive.function.client.WebClient
import org.springframework.web.reactive.function.client.bodyToMono
import reactor.netty.http.client.HttpClient
import java.net.URI
import java.security.cert.CertPathValidator
import java.security.cert.CertStore
import java.security.cert.CollectionCertStoreParameters
import java.security.cert.PKIXParameters
import java.security.cert.TrustAnchor
import java.security.cert.X509CRL
import java.security.cert.X509Certificate
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit.MILLISECONDS
import java.util.concurrent.locks.ReentrantLock

private val FETCH_TIMEOUT = Duration.ofSeconds(5)

private val MISS_BACKOFF = Duration.ofMinutes(10)

internal const val MAX_CRL_BYTES = 10 * 1024 * 1024

internal val CRL_DISTRIBUTION_POINT: AttributeKey<String> = AttributeKey.stringKey("crl.distribution_point")

@Component
class CrlCache(
    private val telemetryService: TelemetryService,
    meter: Meter,
    webClientBuilder: WebClient.Builder,
    private val clock: Clock = Clock.systemUTC(),
    private val fetchTimeout: Duration = FETCH_TIMEOUT,
    @Value($$"${crl.expiry-warning-interval:P1D}") private val expiryWarningInterval: Duration = Duration.ofDays(1),
) {
    private val log = KotlinLogging.logger {}

    private class Entry(
        val crl: X509CRL,
        val issuer: X509Certificate,
    )

    private val entries = ConcurrentHashMap<URI, Entry>()
    private val failedUntil = ConcurrentHashMap<URI, Instant>()
    private val missLock = ReentrantLock()
    private val webClient =
        webClientBuilder
            .clientConnector(
                ReactorClientHttpConnector(
                    HttpClient.create()
                        .option(ChannelOption.CONNECT_TIMEOUT_MILLIS, fetchTimeout.toMillis().toInt())
                        .followRedirect(true),
                ),
            ).codecs { it.defaultCodecs().maxInMemorySize(MAX_CRL_BYTES) }
            .build()

    init {
        meter.walletGaugeBuilder("crl_time_to_next_update", "Seconds until each cached CRL passes its nextUpdate")
            .ofLongs()
            .setUnit("s")
            .buildWithCallback { measurement ->
                entries.forEach { (uri, entry) ->
                    val nextUpdate = entry.crl.nextUpdate ?: return@forEach
                    measurement.record(
                        Duration.between(Instant.now(clock), nextUpdate.toInstant()).seconds,
                        Attributes
                            .builder()
                            .put("distribution_point", uri.toString())
                            .put("issuer", entry.crl.issuerX500Principal.commonName())
                            .build(),
                    )
                }
            }
    }

    fun validate(
        path: List<X509Certificate>,
        anchor: X509Certificate,
    ) {
        val certPath = x509CertificateFactory.generateCertPath(path)
        val validator = CertPathValidator.getInstance("PKIX", BOUNCY_CASTLE_PROVIDER)
        val trustAnchors = setOf(TrustAnchor(anchor, null))
        validator.validate(certPath, PKIXParameters(trustAnchors).apply { isRevocationEnabled = false })

        val crls =
            path.flatMapIndexed { index, certificate ->
                val issuer = path.getOrElse(index + 1) { anchor }
                distributionPoints(certificate).mapNotNull { uris -> crlFor(uris, issuer) }
            }

        val parameters =
            PKIXParameters(trustAnchors).apply {
                addCertStore(
                    CertStore.getInstance("Collection", CollectionCertStoreParameters(crls), BOUNCY_CASTLE_PROVIDER),
                )
            }
        validator.validate(certPath, parameters)
    }

    @Scheduled(
        scheduler = "crlRefreshScheduler",
        fixedDelayString = $$"${crl.refresh-interval:PT1H}",
        initialDelayString = $$"${crl.refresh-interval:PT1H}",
    )
    fun refresh() =
        telemetryService.withSpanSync("CRL refresh") {
            val failed = entries.count { (uri, entry) -> !refresh(uri, entry) }
            if (failed > 0) Span.current().setStatus(StatusCode.ERROR, "$failed CRL(s) failed to refresh")
        }

    private fun refresh(
        uri: URI,
        entry: Entry,
    ): Boolean =
        telemetryService.withSpanSync("CRL fetch") {
            val span = Span.current().setAttribute(CRL_DISTRIBUTION_POINT, uri.toString())
            val fetched =
                runCatching { fetch(uri, entry.issuer) }
                    .onSuccess { crl ->
                        if (!crl.thisUpdate.before(entry.crl.thisUpdate)) entries[uri] = Entry(crl, entry.issuer)
                    }.onFailure { e ->
                        span.recordException(e)
                        span.setStatus(StatusCode.ERROR, "CRL fetch failed")
                        if (entry.crl.isUsableUntil()) {
                            log.warn(e) {
                                "CRL refresh from $uri failed; keeping the copy valid until ${entry.crl.nextUpdate}"
                            }
                        } else {
                            log.error(e) {
                                "CRL refresh from $uri failed and the cached copy expired at " +
                                    "${entry.crl.nextUpdate}: certificates it covers fail validation"
                            }
                        }
                    }
            val crl = entries.getValue(uri).crl
            val outlastsNextRefresh = crl.isUsableUntil(expiryWarningInterval)
            if (!outlastsNextRefresh) {
                span.setStatus(StatusCode.ERROR, "CRL expires before the next refresh")
                log.error {
                    "CRL from $uri expires at ${crl.nextUpdate}, before the next refresh, and no newer one was fetched"
                }
            }
            fetched.isSuccess && outlastsNextRefresh
        }

    private fun crlFor(
        uris: List<URI>,
        issuer: X509Certificate,
    ): X509CRL? = cachedFor(uris) ?: fetchUnderLock(uris, issuer)

    private fun fetchUnderLock(
        uris: List<URI>,
        issuer: X509Certificate,
    ): X509CRL? {
        if (!missLock.tryLock(fetchTimeout.toMillis(), MILLISECONDS)) {
            log.warn { "Gave up waiting for another CRL fetch to finish before fetching from $uris" }
            return null
        }
        try {
            return cachedFor(uris) ?: uris.firstNotNullOfOrNull { uri -> fetchOnMiss(uri, issuer) }
        } finally {
            missLock.unlock()
        }
    }

    private fun cachedFor(uris: List<URI>): X509CRL? =
        uris.firstNotNullOfOrNull {
            entries[it]?.crl?.takeIf { crl -> crl.isUsableUntil() }
        }

    @Suppress("TooGenericExceptionCaught")
    private fun fetchOnMiss(
        uri: URI,
        issuer: X509Certificate,
    ): X509CRL? {
        val now = Instant.now(clock)
        if (failedUntil[uri]?.isAfter(now) == true) return null
        return try {
            fetch(uri, issuer).also {
                entries[uri] = Entry(it, issuer)
                check(it.isUsableUntil()) { "CRL from $uri expired at ${it.nextUpdate}" }
                failedUntil.remove(uri)
                log.info { "Cached CRL from $uri, next update ${it.nextUpdate}" }
            }
        } catch (e: Exception) {
            failedUntil[uri] = now.plus(MISS_BACKOFF)
            log.error(e) {
                "CRL fetch from $uri failed; not retried on the request path before ${now.plus(MISS_BACKOFF)}"
            }
            null
        }
    }

    private fun fetch(
        uri: URI,
        issuer: X509Certificate,
    ): X509CRL {
        val bytes =
            when (uri.scheme?.lowercase()) {
                "http", "https" -> download(uri)
                "file" -> uri.toURL().openStream().use { it.readNBytes(MAX_CRL_BYTES + 1) }
                else -> throw IllegalArgumentException("CRL distribution point scheme not fetched: $uri")
            }
        require(bytes.size <= MAX_CRL_BYTES) { "CRL from $uri exceeds $MAX_CRL_BYTES bytes" }
        val crl = x509CertificateFactory.generateCRL(bytes.inputStream()) as X509CRL
        require(crl.issuerX500Principal == issuer.subjectX500Principal) {
            "CRL from $uri is issued by '${crl.issuerX500Principal.name}', not '${issuer.subjectX500Principal.name}'"
        }
        crl.verify(issuer.publicKey, BOUNCY_CASTLE_PROVIDER)
        return crl
    }

    private fun download(uri: URI): ByteArray =
        webClient
            .get()
            .uri(uri)
            .retrieve()
            .bodyToMono<ByteArray>()
            .timeout(fetchTimeout)
            .block() ?: error("CRL from $uri has an empty body")

    private fun X509CRL.isUsableUntil(interval: Duration = Duration.ZERO) =
        nextUpdate?.toInstant()?.isAfter(Instant.now(clock).plus(interval)) ?: true
}

private fun distributionPoints(certificate: X509Certificate): List<List<URI>> {
    val extension = certificate.getExtensionValue(Extension.cRLDistributionPoints.id) ?: return emptyList()
    return CRLDistPoint.getInstance(JcaX509ExtensionUtils.parseExtensionValue(extension)).distributionPoints
        .mapNotNull { it.distributionPoint }
        .filter { it.type == DistributionPointName.FULL_NAME }
        .map { name ->
            GeneralNames.getInstance(name.name).names
                .filter { it.tagNo == GeneralName.uniformResourceIdentifier }
                .map { URI(it.name.toString()) }
        }.filter { it.isNotEmpty() }
}
