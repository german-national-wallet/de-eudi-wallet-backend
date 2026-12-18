package de.eudiwallet.backend.mdvm

import at.asitplus.attestation.android.AndroidRevocationList
import de.eudiwallet.backend.shared.json.fromPostgresJson
import de.eudiwallet.backend.shared.messaging.MessagingUnavailableException
import de.eudiwallet.backend.shared.messaging.WalletInstanceRevocationPublisher
import de.eudiwallet.backend.shared.telemetry.TelemetryService
import io.github.oshai.kotlinlogging.KotlinLogging
import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.Parameter
import io.swagger.v3.oas.annotations.media.Schema
import io.swagger.v3.oas.annotations.tags.Tag
import jakarta.validation.Valid
import jakarta.validation.constraints.Pattern
import jakarta.validation.constraints.Size
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import org.springframework.beans.factory.ObjectProvider
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty
import org.springframework.http.HttpStatus
import org.springframework.http.ResponseEntity
import org.springframework.web.bind.annotation.DeleteMapping
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PathVariable
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.ResponseBody
import org.springframework.web.bind.annotation.ResponseStatus
import org.springframework.web.bind.annotation.RestController
import org.springframework.web.server.ServerWebInputException
import java.net.URI
import java.security.Principal
import java.util.UUID

const val DRY_RUN_PARAM = "dryRun"
const val JOB_ID_FIELD = "job_id"
const val DRY_RUN_FIELD = "dry_run"
const val STARTED_BY_FIELD = "started_by"
const val STARTED_AT_FIELD = "started_at"
const val HEARTBEAT_AT_FIELD = "heartbeat_at"
const val FINISHED_AT_FIELD = "finished_at"
const val ERROR_FIELD = "error"
const val STATISTICS_FIELD = "statistics"
const val STALE_FIELD = "stale"
const val REVOCATIONS_FAILED_FIELD = "revocations_failed"
const val ACCOUNTS_CHECKED_FIELD = "accounts_checked"
const val ACCOUNTS_SKIPPED_FIELD = "accounts_skipped"
const val ACCOUNTS_AFFECTED_FIELD = "accounts_affected"
const val ACCOUNTS_AFFECTED_FIXABLE_FIELD = "accounts_affected_fixable"
const val ACCOUNTS_AFFECTED_UNFIXABLE_FIELD = "accounts_affected_unfixable"
const val REVOCATIONS_PUBLISHED_FIELD = "revocations_published"
const val AFFECTED_DEVICE_CLASSES_FIELD = "affected_device_classes"
const val DEVICE_TYPE_FIELD = "device_type"
const val VULNERABILITY_ID_FIELD = "vulnerability_id"
const val CLASSIFICATION_FIELD = "classification"
const val ENTRIES_FIELD = "entries"
const val SERIAL_FIELD = "serial"
const val STATUS_FIELD = "status"
const val REASON_FIELD = "reason"
const val COMMENT_FIELD = "comment"
const val ADDED_BY_FIELD = "added_by"
const val CREATED_AT_FIELD = "created_at"

const val MAX_LEAKED_KEYS_PER_REQUEST = 100
private const val MAX_LEAKED_KEY_COMMENT_LENGTH = 1000

private const val SERIAL_PATTERN = "^[0-9a-fA-F]{1,64}$"
private val SERIAL_REGEX = Regex(SERIAL_PATTERN)

@Serializable
data class VulnerableDeviceClassStatistic(
    @SerialName(DEVICE_TYPE_FIELD)
    @Schema(description = "Platform of device class")
    val deviceType: DeviceType,
    @SerialName(VULNERABILITY_ID_FIELD)
    @Schema(description = "Identifier of the vulnerable device class entry", example = "DCVDB-2026-015")
    val vulnerabilityId: String,
    @SerialName(CLASSIFICATION_FIELD)
    @Schema(description = "Whether a system update resolves the vulnerability")
    val classification: VulnerabilityClassification,
    @SerialName(ACCOUNTS_AFFECTED_FIELD)
    @Schema(description = "Number of non-revoked accounts the entry affects")
    val accountsAffected: Int,
)

@Serializable
data class VulnerableDeviceClassRevocationResponse(
    @SerialName(ACCOUNTS_CHECKED_FIELD)
    @Schema(description = "Number of non-revoked accounts scanned")
    val accountsChecked: Int,
    @SerialName(ACCOUNTS_SKIPPED_FIELD)
    @Schema(description = "Accounts without evaluable device data")
    val accountsSkipped: Int,
    @SerialName(ACCOUNTS_AFFECTED_FIXABLE_FIELD)
    @Schema(description = "Accounts affected by fixable vulnerable device class")
    val accountsAffectedFixable: Int,
    @SerialName(ACCOUNTS_AFFECTED_UNFIXABLE_FIELD)
    @Schema(description = "Accounts affected by unfixable vulnerable device class")
    val accountsAffectedUnfixable: Int,
    @SerialName(REVOCATIONS_PUBLISHED_FIELD)
    @Schema(description = "Revocation events published for affected accounts; always 0 for a dry run")
    val revocationsPublished: Int,
    @SerialName(REVOCATIONS_FAILED_FIELD)
    @Schema(description = "Revocation events that failed to publish; always 0 for a dry run")
    val revocationsFailed: Int = 0,
    @SerialName(AFFECTED_DEVICE_CLASSES_FIELD)
    @Schema(description = "Affected accounts per vulnerable device class entry")
    val affectedDeviceClasses: List<VulnerableDeviceClassStatistic>,
)

@Serializable
data class RevocationJobResponse(
    @SerialName(JOB_ID_FIELD)
    @Schema(description = "Identifier of the job")
    val jobId: String,
    @SerialName(STATUS_FIELD)
    @Schema(
        description =
            "RUNNING until the scan ends; FAILED also when abandoned, interrupted, or revocations failed to publish",
    )
    val status: RevocationJobStatus,
    @SerialName(DRY_RUN_FIELD)
    @Schema(description = "True - only report; false - revoke")
    val dryRun: Boolean,
    @SerialName(STARTED_BY_FIELD)
    @Schema(description = "Who started the job")
    val startedBy: String,
    @SerialName(STARTED_AT_FIELD)
    @Schema(description = "When the job started", format = "date-time", example = EXAMPLE_INSTANT)
    val startedAt: String,
    @SerialName(HEARTBEAT_AT_FIELD)
    @Schema(description = "Last progress of the job", format = "date-time", example = EXAMPLE_INSTANT)
    val heartbeatAt: String,
    @SerialName(FINISHED_AT_FIELD)
    @Schema(description = "When the job ended; empty if still running", format = "date-time", example = EXAMPLE_INSTANT)
    val finishedAt: String? = null,
    @SerialName(ERROR_FIELD)
    @Schema(description = "Why a FAILED job failed")
    val error: String? = null,
    @SerialName(STATISTICS_FIELD)
    @Schema(description = "Statistics")
    val statistics: VulnerableDeviceClassRevocationResponse,
    @SerialName(STALE_FIELD)
    @Schema(description = "RUNNING without a heartbeat for a long time")
    val stale: Boolean = false,
)

@Serializable
data class AndroidLeakedKeyAddRequest(
    @SerialName(ENTRIES_FIELD)
    @Schema(description = "Keys to revoke, stored all or none")
    @field:Size(
        min = 1,
        max = MAX_LEAKED_KEYS_PER_REQUEST,
        message = "$ENTRIES_FIELD must hold 1 to $MAX_LEAKED_KEYS_PER_REQUEST items",
    )
    @field:Valid
    val entries: List<AndroidLeakedKeyEntry>,
)

@Serializable
data class AndroidLeakedKeyListResponse(
    @SerialName(ENTRIES_FIELD)
    @Schema(description = "Leaked keys, oldest first")
    val entries: List<AndroidLeakedKeyEntry>,
)

@Serializable
data class AndroidLeakedKeyEntry(
    @SerialName(SERIAL_FIELD)
    @Schema(description = "Hexadecimal certificate serial", example = EXAMPLE_SERIAL, pattern = SERIAL_PATTERN)
    @field:Pattern(regexp = SERIAL_PATTERN, message = "$SERIAL_FIELD must be hexadecimal, at most 64 digits")
    val serial: String,
    @SerialName(STATUS_FIELD)
    @Schema(description = "Revocation status", defaultValue = "REVOKED")
    val status: AndroidRevocationList.RevocationStatus = AndroidRevocationList.RevocationStatus.REVOKED,
    @SerialName(REASON_FIELD)
    @Schema(description = "Revocation reason", defaultValue = "UNSPECIFIED")
    val reason: AndroidRevocationList.RevocationReason = AndroidRevocationList.RevocationReason.UNSPECIFIED,
    @SerialName(COMMENT_FIELD)
    @Schema(description = "Free text: source, ticket", maxLength = MAX_LEAKED_KEY_COMMENT_LENGTH)
    @field:Size(
        max = MAX_LEAKED_KEY_COMMENT_LENGTH,
        message = "$COMMENT_FIELD must be at most $MAX_LEAKED_KEY_COMMENT_LENGTH characters",
    )
    val comment: String? = null,
    @SerialName(ADDED_BY_FIELD)
    @Schema(description = "Admin who added the key, from the gateway's ID token; ignored on input")
    val addedBy: String? = null,
    @SerialName(CREATED_AT_FIELD)
    @Schema(description = "When the key was added", format = "date-time", example = EXAMPLE_INSTANT)
    val createdAt: String? = null,
)

@RestController
@RequestMapping("/v1/mdvm/admin")
@Tag(name = "mdvm-admin", description = "MDVM administrative operations")
@ConditionalOnProperty(prefix = "mdvm", name = ["enabled"], havingValue = "true")
class MdvmAdminApi(
    private val revocationRunner: DeviceClassRevocationRunner,
    private val telemetryService: TelemetryService,
    private val revocationPublisherProvider: ObjectProvider<WalletInstanceRevocationPublisher>,
    private val androidLeakedKeyService: AndroidLeakedKeyService,
) {
    private val log = KotlinLogging.logger {}

    @Operation(
        summary = "Start a revocation job over vulnerable device classes",
        description = REVOKE_VULNERABLE_DEVICE_CLASSES_DOCS,
    )
    @PostMapping("/revokeDeviceClasses")
    @ResponseStatus(HttpStatus.ACCEPTED)
    suspend fun revokeVulnerableDeviceClasses(
        admin: Principal,
        @Parameter(description = "True (default) - only report; false - revoke")
        @RequestParam(DRY_RUN_PARAM, defaultValue = "true") dryRun: Boolean,
    ): ResponseEntity<RevocationJobResponse> =
        telemetryService.withSpan("MdvmAdminApi.revokeVulnerableDeviceClasses") {
            val startedBy = admin.name
            val publisher =
                if (dryRun) {
                    null
                } else {
                    revocationPublisherProvider.getIfAvailable() ?: throw MessagingUnavailableException()
                }
            val job = revocationRunner.start(dryRun, startedBy, publisher)
            if (!dryRun) log.info { "Device class revocation job ${job.id} started by $startedBy" }
            ResponseEntity.accepted().location(revocationJobLocation(job.id)).body(job.toResponse(stale = false))
        }

    @Operation(summary = "Get a device class revocation job", description = GET_REVOCATION_JOB_DOCS)
    @GetMapping("/revokeDeviceClasses/jobs/{$JOB_ID_FIELD}")
    @ResponseBody
    suspend fun getRevocationJob(
        @PathVariable(JOB_ID_FIELD) jobId: UUID,
    ): RevocationJobResponse =
        telemetryService.withSpan("MdvmAdminApi.getRevocationJob") {
            revocationRunner.find(jobId).let { it.toResponse(revocationRunner.isStale(it)) }
        }

    @Operation(summary = "Get the latest device class revocation job", description = GET_LATEST_REVOCATION_JOB_DOCS)
    @GetMapping("/revokeDeviceClasses/jobs/latest")
    @ResponseBody
    suspend fun getLatestRevocationJob(): RevocationJobResponse =
        telemetryService.withSpan("MdvmAdminApi.getLatestRevocationJob") {
            revocationRunner.findLatest().let { it.toResponse(revocationRunner.isStale(it)) }
        }

    @Operation(summary = "List leaked Android keys", description = LIST_ANDROID_LEAKED_KEYS_DOCS)
    @GetMapping("/androidLeakedKeys")
    @ResponseBody
    suspend fun listAndroidLeakedKeys(): AndroidLeakedKeyListResponse =
        telemetryService.withSpan("MdvmAdminApi.listAndroidLeakedKeys") {
            AndroidLeakedKeyListResponse(androidLeakedKeyService.findAll().map { it.toResponse() })
        }

    @Operation(summary = "Add leaked Android keys", description = ADD_ANDROID_LEAKED_KEYS_DOCS)
    @PostMapping("/androidLeakedKeys")
    @ResponseStatus(HttpStatus.CREATED)
    @ResponseBody
    suspend fun addAndroidLeakedKeys(
        admin: Principal,
        @Valid @RequestBody request: AndroidLeakedKeyAddRequest,
    ): AndroidLeakedKeyListResponse =
        telemetryService.withSpan("MdvmAdminApi.addAndroidLeakedKeys") {
            val addedBy = admin.name
            val keys = request.entries.map { AndroidLeakedKey(it.serial, it.status, it.reason, it.comment, addedBy) }
            AndroidLeakedKeyListResponse(androidLeakedKeyService.add(keys).map { it.toResponse() })
        }

    @Operation(summary = "Remove a leaked Android key", description = REMOVE_ANDROID_LEAKED_KEY_DOCS)
    @DeleteMapping("/androidLeakedKeys/{$SERIAL_FIELD}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    suspend fun removeAndroidLeakedKey(
        admin: Principal,
        @Parameter(description = "Hexadecimal certificate serial, normalized before lookup", example = EXAMPLE_SERIAL)
        @PathVariable(SERIAL_FIELD) serial: String,
    ) = telemetryService.withSpan("MdvmAdminApi.removeAndroidLeakedKey") {
        val removedBy = admin.name
        if (!SERIAL_REGEX.matches(serial)) throw ServerWebInputException("$SERIAL_FIELD must be hexadecimal")
        androidLeakedKeyService.remove(serial)
        log.info { "Leaked Android key ${serial.normalizeSerial()} removed by $removedBy" }
    }
}

private fun AndroidLeakedKey.toResponse() =
    AndroidLeakedKeyEntry(
        serial,
        status,
        reason,
        comment,
        addedBy,
        checkNotNull(createdAt) {
            "Unsaved key $serial"
        }.toString(),
    )

internal fun revocationJobLocation(jobId: UUID) = URI.create("revokeDeviceClasses/jobs/$jobId")

private fun DeviceClassRevocationJobEntity.toResponse(stale: Boolean) =
    RevocationJobResponse(
        jobId = id.toString(),
        status = status,
        dryRun = dryRun,
        startedBy = startedBy,
        startedAt = startedAt.toString(),
        heartbeatAt = heartbeatAt.toString(),
        finishedAt = finishedAt?.toString(),
        error = error,
        statistics = statistics.fromPostgresJson(),
        stale = stale,
    )
