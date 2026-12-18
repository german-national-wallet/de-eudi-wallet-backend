package de.eudiwallet.backend.mdvm

import de.eudiwallet.backend.shared.json.toPostgresJson
import de.eudiwallet.backend.shared.mdvmtoken.MdvmAccountId
import de.eudiwallet.backend.shared.messaging.MessagingUnavailableException
import de.eudiwallet.backend.shared.messaging.Module
import de.eudiwallet.backend.shared.messaging.RevocationReason
import de.eudiwallet.backend.shared.messaging.WalletInstanceRevocationEvent
import de.eudiwallet.backend.shared.messaging.WalletInstanceRevocationPublisher
import de.eudiwallet.backend.shared.telemetry.TelemetryService
import io.github.oshai.kotlinlogging.KotlinLogging
import io.opentelemetry.api.trace.Span
import io.opentelemetry.api.trace.SpanContext
import io.opentelemetry.api.trace.StatusCode
import io.opentelemetry.extension.kotlin.asContextElement
import jakarta.annotation.PreDestroy
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.job
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty
import org.springframework.stereotype.Component
import java.time.Duration
import java.time.Instant
import java.util.UUID

private const val ABANDONED_ERROR = "Abandoned: no heartbeat from its pod"
private const val INTERRUPTED_ERROR = "Interrupted by shutdown"
private const val JOB_ID_ATTR = "mdvm.revocation_job_id"
private val FIRST_ACCOUNT_ID = MdvmAccountId(UUID(0, 0))
private val SHUTDOWN_GRACE = Duration.ofSeconds(5)

@Component
@ConditionalOnProperty(prefix = "mdvm", name = ["enabled"], havingValue = "true")
class DeviceClassRevocationRunner(
    private val mdvmService: MdvmService,
    private val mdvmAccountService: MdvmAccountService,
    private val jobRepository: DeviceClassRevocationJobRepository,
    private val telemetryService: TelemetryService,
    config: MdvmConfiguration,
    ioDispatcher: CoroutineDispatcher,
) {
    private val log = KotlinLogging.logger {}
    private val staleAfter = config.deviceClassRevocation.staleAfter
    private val pageSize = config.deviceClassRevocation.pageSize

    private val scope = CoroutineScope(SupervisorJob() + ioDispatcher)

    suspend fun start(
        dryRun: Boolean,
        startedBy: String,
        publisher: WalletInstanceRevocationPublisher?,
    ): DeviceClassRevocationJobEntity {
        jobRepository.abandonStale(staleAfter.seconds, ABANDONED_ERROR)
        val job =
            jobRepository.insertRunning(UUID.randomUUID(), dryRun, startedBy, Statistics().toJson())
                ?: throw RevocationJobInProgressException(
                    jobRepository.findFirstByStatus(RevocationJobStatus.RUNNING)?.id,
                )
        val requestSpan = Span.current().spanContext
        scope.launch { execute(job, publisher, requestSpan) }
        return job
    }

    suspend fun find(jobId: UUID): DeviceClassRevocationJobEntity =
        jobRepository.findById(jobId) ?: throw RevocationJobNotFoundException(jobId)

    suspend fun findLatest(): DeviceClassRevocationJobEntity =
        jobRepository.findLatest() ?: throw RevocationJobNotFoundException(null)

    fun isStale(job: DeviceClassRevocationJobEntity): Boolean =
        job.status == RevocationJobStatus.RUNNING && job.heartbeatAt.isBefore(Instant.now().minus(staleAfter))

    @PreDestroy
    fun stop() {
        runBlocking {
            withTimeoutOrNull(SHUTDOWN_GRACE.toMillis()) { scope.coroutineContext.job.cancelAndJoin() }
        }
    }

    private suspend fun execute(
        job: DeviceClassRevocationJobEntity,
        publisher: WalletInstanceRevocationPublisher?,
        requestSpan: SpanContext,
    ) {
        val span =
            telemetryService.tracer
                .spanBuilder("DeviceClassRevocationRunner.job")
                .setNoParent()
                .addLink(requestSpan)
                .setAttribute(JOB_ID_ATTR, job.id.toString())
                .startSpan()
        try {
            withContext(span.asContextElement()) { run(job, publisher, span) }
        } finally {
            span.end()
        }
    }

    @Suppress("TooGenericExceptionCaught")
    private suspend fun run(
        job: DeviceClassRevocationJobEntity,
        publisher: WalletInstanceRevocationPublisher?,
        span: Span,
    ) {
        val statistics = Statistics()
        try {
            scan(job.id, publisher, statistics)
            val unpublished = statistics.toResponse().revocationsFailed
            if (unpublished > 0) {
                log.error { "Device class revocation job ${job.id} left $unpublished revocations unpublished" }
                span.setStatus(StatusCode.ERROR, "$unpublished revocation events failed to publish")
                finish(
                    job.id,
                    RevocationJobStatus.FAILED,
                    statistics,
                    "$unpublished revocation events failed to publish",
                )
            } else {
                finish(job.id, RevocationJobStatus.SUCCEEDED, statistics, null)
                log.info { "Device class revocation job ${job.id} succeeded: ${statistics.toResponse()}" }
            }
        } catch (ex: CancellationException) {
            withContext(NonCancellable) { finish(job.id, RevocationJobStatus.FAILED, statistics, INTERRUPTED_ERROR) }
            throw ex
        } catch (ex: RevocationJobLostException) {
            log.warn(ex) {}
        } catch (ex: Exception) {
            span.recordException(ex)
            span.setStatus(StatusCode.ERROR)
            log.error(ex) { "Device class revocation job ${job.id} failed" }
            finish(job.id, RevocationJobStatus.FAILED, statistics, ex.message ?: ex::class.simpleName)
        }
    }

    private suspend fun scan(
        jobId: UUID,
        publisher: WalletInstanceRevocationPublisher?,
        statistics: Statistics,
    ) {
        var after = FIRST_ACCOUNT_ID
        do {
            val page = mdvmAccountService.findNonRevokedAccountsPaged(after, pageSize)
            val outcomes = page.map { (_, account) -> scanDeviceClass(account) }
            outcomes.forEach(statistics::add)
            if (publisher != null) {
                val toRevoke = page.zip(outcomes).filter { (_, outcome) -> outcome.needRevocation() }
                publishRevocations(
                    jobId,
                    publisher,
                    toRevoke.map { (row, _) -> row.first },
                    statistics,
                )
            }
            if (jobRepository.heartbeat(jobId, statistics.toJson()) == 0L) throw RevocationJobLostException(jobId)
            after = page.lastOrNull()?.first ?: after
        } while (page.size == pageSize)
    }

    private suspend fun publishRevocations(
        jobId: UUID,
        publisher: WalletInstanceRevocationPublisher,
        accountIds: List<MdvmAccountId>,
        statistics: Statistics,
    ) {
        val failures =
            coroutineScope {
                accountIds
                    .map { accountId ->
                        async {
                            try {
                                publisher.publish(accountId.toRevocationEvent())
                                null
                            } catch (ex: MessagingUnavailableException) {
                                ex
                            }
                        }
                    }.awaitAll()
                    .filterNotNull()
            }
        statistics.addPublished(accountIds.size - failures.size, failures.size)
        if (failures.isNotEmpty()) {
            log.error(failures.first()) {
                "${failures.size} of ${accountIds.size} revocation events failed to publish in job $jobId"
            }
        }
    }

    @Suppress("TooGenericExceptionCaught")
    private suspend fun finish(
        jobId: UUID,
        status: RevocationJobStatus,
        statistics: Statistics,
        error: String?,
    ) {
        try {
            if (jobRepository.finish(jobId, status.name, statistics.toJson(), error) == 0L) {
                log.warn { "Device class revocation job $jobId was abandoned before it finished as $status" }
            }
        } catch (ex: Exception) {
            log.error(ex) { "Unable to record device class revocation job $jobId as $status" }
        }
    }

    private fun scanDeviceClass(row: Result<MdvmAccount>): DeviceClassScanOutcome {
        val account = row.getOrNull() ?: return DeviceClassScanOutcome.Skipped
        return try {
            when (account.deviceType) {
                DeviceType.ANDROID -> {
                    if (account.androidDeviceAttestation == null) {
                        DeviceClassScanOutcome.Skipped
                    } else {
                        mdvmService.findAndroidVulnerableDeviceClass(account.androidDeviceAttestation)?.first?.let {
                            DeviceClassScanOutcome.Affected(
                                VulnerabilityRef(
                                    account.deviceType,
                                    it.id,
                                    it.classification,
                                ),
                            )
                        } ?: DeviceClassScanOutcome.NotAffected
                    }
                }

                DeviceType.IOS -> {
                    mdvmService.findIosVulnerableDeviceClass(account.iosDeviceClass())?.first?.let {
                        DeviceClassScanOutcome.Affected(VulnerabilityRef(account.deviceType, it.id, it.classification))
                    } ?: DeviceClassScanOutcome.NotAffected
                }
            }
        } catch (ex: MdvmException) {
            log.warn(ex) { "Unable to evaluate the device class of account ${account.mdvmAccountId}" }
            DeviceClassScanOutcome.Skipped
        }
    }
}

private class RevocationJobLostException(
    jobId: UUID,
) : RuntimeException("Device class revocation job $jobId was abandoned while still running; stopping it")

private fun MdvmAccountId.toRevocationEvent() =
    WalletInstanceRevocationEvent(
        eventId = UUID.randomUUID().toString(),
        mdvmWiId = id,
        occurredAt = Instant.now().toString(),
        source = Module.MDVM.name,
        reason = RevocationReason.MDVM_REVOKE.name,
    )

private data class VulnerabilityRef(
    val deviceType: DeviceType,
    val vulnerabilityId: String,
    val classification: VulnerabilityClassification,
)

private sealed interface DeviceClassScanOutcome {
    fun needRevocation(): Boolean

    data object Skipped : DeviceClassScanOutcome {
        override fun needRevocation(): Boolean = false
    }

    data object NotAffected : DeviceClassScanOutcome {
        override fun needRevocation(): Boolean = false
    }

    data class Affected(
        val vulnerability: VulnerabilityRef,
    ) : DeviceClassScanOutcome {
        override fun needRevocation(): Boolean = vulnerability.classification == VulnerabilityClassification.UNFIXABLE
    }
}

private class Statistics {
    private var accountsChecked = 0
    private var accountsSkipped = 0
    private var revocationsPublished = 0
    private var revocationsFailed = 0
    private val affectedAccounts = linkedMapOf<VulnerabilityRef, Int>()

    fun add(outcome: DeviceClassScanOutcome) {
        accountsChecked++
        when (outcome) {
            DeviceClassScanOutcome.Skipped -> {
                accountsSkipped++
            }

            DeviceClassScanOutcome.NotAffected -> {
            }

            is DeviceClassScanOutcome.Affected -> {
                affectedAccounts.merge(outcome.vulnerability, 1, Int::plus)
            }
        }
    }

    fun addPublished(
        published: Int,
        failed: Int,
    ) {
        revocationsPublished += published
        revocationsFailed += failed
    }

    fun toJson() = toResponse().toPostgresJson()

    fun toResponse() =
        VulnerableDeviceClassRevocationResponse(
            accountsChecked = accountsChecked,
            accountsSkipped = accountsSkipped,
            accountsAffectedFixable = accountsAffected(VulnerabilityClassification.FIXABLE),
            accountsAffectedUnfixable = accountsAffected(VulnerabilityClassification.UNFIXABLE),
            revocationsPublished = revocationsPublished,
            revocationsFailed = revocationsFailed,
            affectedDeviceClasses =
                affectedAccounts.map { (vulnerability, count) ->
                    VulnerableDeviceClassStatistic(
                        vulnerability.deviceType,
                        vulnerability.vulnerabilityId,
                        vulnerability.classification,
                        count,
                    )
                },
        )

    private fun accountsAffected(classification: VulnerabilityClassification) =
        affectedAccounts.filterKeys { it.classification == classification }.values.sum()
}
