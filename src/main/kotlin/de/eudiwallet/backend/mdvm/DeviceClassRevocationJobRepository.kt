package de.eudiwallet.backend.mdvm

import io.r2dbc.postgresql.codec.Json
import org.springframework.data.annotation.Id
import org.springframework.data.r2dbc.repository.Modifying
import org.springframework.data.r2dbc.repository.Query
import org.springframework.data.relational.core.mapping.Column
import org.springframework.data.relational.core.mapping.Table
import org.springframework.data.repository.kotlin.CoroutineCrudRepository
import org.springframework.data.repository.query.Param
import org.springframework.stereotype.Repository
import java.time.Instant
import java.util.UUID

private const val JOB_TABLE = "mdvm_device_class_revocation_job"
private const val ID_COLUMN = "id"
private const val DRY_RUN_COLUMN = "dry_run"
private const val STARTED_BY_COLUMN = "started_by"
private const val STARTED_AT_COLUMN = "started_at"
private const val HEARTBEAT_AT_COLUMN = "heartbeat_at"
private const val FINISHED_AT_COLUMN = "finished_at"
private const val STATUS_COLUMN = "status"
private const val STATISTICS_COLUMN = "statistics"
private const val ERROR_COLUMN = "error"

private const val ID_PARAM = "id"
private const val DRY_RUN_PARAM_NAME = "dryRun"
private const val STARTED_BY_PARAM = "startedBy"
private const val STATUS_PARAM = "status"
private const val STATISTICS_PARAM = "statistics"
private const val ERROR_PARAM = "error"
private const val STALE_SECONDS_PARAM = "staleSeconds"

enum class RevocationJobStatus {
    RUNNING,
    SUCCEEDED,
    FAILED,
}

@Table(JOB_TABLE)
data class DeviceClassRevocationJobEntity(
    @Id
    @Column(ID_COLUMN)
    val id: UUID,
    @Column(DRY_RUN_COLUMN)
    val dryRun: Boolean,
    @Column(STARTED_BY_COLUMN)
    val startedBy: String,
    @Column(STARTED_AT_COLUMN)
    val startedAt: Instant,
    @Column(HEARTBEAT_AT_COLUMN)
    val heartbeatAt: Instant,
    @Column(FINISHED_AT_COLUMN)
    val finishedAt: Instant?,
    @Column(STATUS_COLUMN)
    val status: RevocationJobStatus,
    @Column(STATISTICS_COLUMN)
    val statistics: Json,
    @Column(ERROR_COLUMN)
    val error: String?,
)

@Repository
interface DeviceClassRevocationJobRepository : CoroutineCrudRepository<DeviceClassRevocationJobEntity, UUID> {
    @Modifying
    @Query(
        """
        UPDATE $JOB_TABLE
        SET $STATUS_COLUMN = 'FAILED', $FINISHED_AT_COLUMN = now(), $ERROR_COLUMN = :$ERROR_PARAM
        WHERE $STATUS_COLUMN = 'RUNNING'
          AND $HEARTBEAT_AT_COLUMN < now() - make_interval(secs => :$STALE_SECONDS_PARAM)
    """,
    )
    suspend fun abandonStale(
        @Param(STALE_SECONDS_PARAM) staleSeconds: Long,
        @Param(ERROR_PARAM) error: String,
    ): Long

    @Query(
        """
        INSERT INTO $JOB_TABLE ($ID_COLUMN, $DRY_RUN_COLUMN, $STARTED_BY_COLUMN, $STATUS_COLUMN, $STATISTICS_COLUMN)
        VALUES (:$ID_PARAM, :$DRY_RUN_PARAM_NAME, :$STARTED_BY_PARAM, 'RUNNING', :$STATISTICS_PARAM)
        ON CONFLICT ((TRUE)) WHERE $STATUS_COLUMN = 'RUNNING' DO NOTHING
        RETURNING *
    """,
    )
    suspend fun insertRunning(
        @Param(ID_PARAM) id: UUID,
        @Param(DRY_RUN_PARAM_NAME) dryRun: Boolean,
        @Param(STARTED_BY_PARAM) startedBy: String,
        @Param(STATISTICS_PARAM) statistics: Json,
    ): DeviceClassRevocationJobEntity?

    suspend fun findFirstByStatus(status: RevocationJobStatus): DeviceClassRevocationJobEntity?

    @Modifying
    @Query(
        """
        UPDATE $JOB_TABLE
        SET $HEARTBEAT_AT_COLUMN = now(), $STATISTICS_COLUMN = :$STATISTICS_PARAM
        WHERE $ID_COLUMN = :$ID_PARAM AND $STATUS_COLUMN = 'RUNNING'
    """,
    )
    suspend fun heartbeat(
        @Param(ID_PARAM) id: UUID,
        @Param(STATISTICS_PARAM) statistics: Json,
    ): Long

    @Modifying
    @Query(
        """
        UPDATE $JOB_TABLE
        SET $STATUS_COLUMN = :$STATUS_PARAM, $FINISHED_AT_COLUMN = now(), $HEARTBEAT_AT_COLUMN = now(),
            $STATISTICS_COLUMN = :$STATISTICS_PARAM, $ERROR_COLUMN = :$ERROR_PARAM
        WHERE $ID_COLUMN = :$ID_PARAM AND $STATUS_COLUMN = 'RUNNING'
    """,
    )
    suspend fun finish(
        @Param(ID_PARAM) id: UUID,
        @Param(STATUS_PARAM) status: String,
        @Param(STATISTICS_PARAM) statistics: Json,
        @Param(ERROR_PARAM) error: String?,
    ): Long

    @Query("SELECT * FROM $JOB_TABLE ORDER BY $STARTED_AT_COLUMN DESC, $ID_COLUMN LIMIT 1")
    suspend fun findLatest(): DeviceClassRevocationJobEntity?
}
