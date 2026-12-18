package de.eudiwallet.backend.statuslist

import de.eudiwallet.backend.shared.error.ErrorMetrics
import de.eudiwallet.backend.shared.error.ErrorResponseCode
import de.eudiwallet.backend.shared.error.TRACE_ID
import de.eudiwallet.backend.shared.error.errorResponseEntity
import de.eudiwallet.backend.shared.error.httpOperation
import de.eudiwallet.backend.shared.telemetry.TelemetryService
import io.github.oshai.kotlinlogging.KotlinLogging
import io.swagger.v3.oas.annotations.media.Schema
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty
import org.springframework.dao.DataAccessResourceFailureException
import org.springframework.http.HttpStatus
import org.springframework.http.ResponseEntity
import org.springframework.web.bind.annotation.ControllerAdvice
import org.springframework.web.bind.annotation.ExceptionHandler
import org.springframework.web.server.ServerWebExchange
import java.time.Instant

@ControllerAdvice(basePackages = ["de.eudiwallet.backend.statuslist"])
@ConditionalOnProperty(prefix = "statuslist", name = ["enabled"], havingValue = "true")
class StatusListErrorHandler(
    private val telemetryService: TelemetryService,
    private val errorMetrics: ErrorMetrics,
) {
    private val log = KotlinLogging.logger {}

    @ExceptionHandler(NoSuchListException::class)
    fun handleNoSuchList(
        e: NoSuchListException,
        exchange: ServerWebExchange,
    ) = createErrorResponseEntity(StatusListErrorResponseCode.NO_SUCH_LIST, e, exchange)

    @ExceptionHandler(NotAcceptableStatusListMediaTypeException::class)
    fun handleNotAcceptable(
        e: NotAcceptableStatusListMediaTypeException,
        exchange: ServerWebExchange,
    ) = createErrorResponseEntity(StatusListErrorResponseCode.NOT_ACCEPTABLE, e, exchange)

    @ExceptionHandler(MalformedAcceptHeaderException::class)
    fun handleMalformedAcceptHeader(
        e: MalformedAcceptHeaderException,
        exchange: ServerWebExchange,
    ) = createErrorResponseEntity(StatusListErrorResponseCode.MALFORMED_ACCEPT_HEADER, e, exchange)

    @ExceptionHandler(DataAccessResourceFailureException::class)
    fun handleServiceUnavailable(
        e: DataAccessResourceFailureException,
        exchange: ServerWebExchange,
    ): ResponseEntity<StatusListErrorResponse> {
        log.error(e) { "DB unavailable serving status list" }
        return createErrorResponseEntity(StatusListErrorResponseCode.DB_UNAVAILABLE, e, exchange)
    }

    @ExceptionHandler(Exception::class)
    fun handleInternalServerError(
        e: Exception,
        exchange: ServerWebExchange,
    ): ResponseEntity<StatusListErrorResponse> {
        log.error(e) { "Status-list internal error" }
        return createErrorResponseEntity(StatusListErrorResponseCode.INTERNAL_SERVER_ERROR, e, exchange)
    }

    private fun createErrorResponseEntity(
        code: StatusListErrorResponseCode,
        cause: Throwable,
        exchange: ServerWebExchange,
    ): ResponseEntity<StatusListErrorResponse> {
        errorMetrics.countError("statuslist", code, exchange.httpOperation())
        return telemetryService.errorResponseEntity(code, cause) { traceId ->
            StatusListErrorResponse(code = code, traceId = traceId)
        }
    }
}

enum class StatusListErrorResponseCode(
    override val httpStatus: HttpStatus,
) : ErrorResponseCode {
    NO_SUCH_LIST(HttpStatus.NOT_FOUND),
    MALFORMED_ACCEPT_HEADER(HttpStatus.BAD_REQUEST),
    NOT_ACCEPTABLE(HttpStatus.NOT_ACCEPTABLE),
    DB_UNAVAILABLE(HttpStatus.SERVICE_UNAVAILABLE),
    INTERNAL_SERVER_ERROR(HttpStatus.INTERNAL_SERVER_ERROR),
}

@Serializable
data class StatusListErrorResponse(
    @Schema(description = "Error code indicating the type of error")
    val code: StatusListErrorResponseCode,
    @Schema(description = "Timestamp of the error occurrence", format = "date-time")
    val timestamp: String = Instant.now().toString(),
    @SerialName(TRACE_ID)
    @Schema(description = "Trace ID for correlating logs and debugging")
    val traceId: String? = null,
)
