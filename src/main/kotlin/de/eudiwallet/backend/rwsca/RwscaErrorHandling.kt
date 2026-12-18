package de.eudiwallet.backend.rwsca

import de.eudiwallet.backend.shared.error.ErrorMetrics
import de.eudiwallet.backend.shared.error.ErrorResponseCode
import de.eudiwallet.backend.shared.error.ServiceErrorHandler
import de.eudiwallet.backend.shared.error.TRACE_ID
import de.eudiwallet.backend.shared.hsm.HsmException
import de.eudiwallet.backend.shared.hsm.HsmKeyId
import de.eudiwallet.backend.shared.telemetry.TelemetryService
import io.github.oshai.kotlinlogging.KMarkerFactory
import io.github.oshai.kotlinlogging.KotlinLogging
import io.swagger.v3.oas.annotations.media.Schema
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty
import org.springframework.http.HttpStatus
import org.springframework.http.ResponseEntity
import org.springframework.web.bind.annotation.ControllerAdvice
import org.springframework.web.bind.annotation.ExceptionHandler
import org.springframework.web.server.ServerWebExchange
import java.time.Instant

class MalformedPinPubKeyException(
    cause: Throwable,
) : RuntimeException("Malformed $WI_RWSCA_PIN_PUBK_FIELD", cause)

class MalformedEncPubKeyException(
    cause: Throwable,
) : RuntimeException("Malformed $WI_RWSCA_ENC_PUBK_FIELD", cause)

class AccountNotFoundException : RuntimeException("RwscaAccount not found")

class AccountRevokedException : RuntimeException("RwscaAccount revoked")

class KeyAlreadyRegisteredException(
    cause: Throwable? = null,
) : RuntimeException("An account is already registered for this MDVM account", cause)

class PinAlreadyInitializedException : RuntimeException("Pin already initialized")

class AccountLockedException : RuntimeException("Account locked")

class AccountIntegrityException(
    rwscaAccountId: RwscaAccountId,
    keyId: HsmKeyId,
    cause: Throwable? = null,
) : RuntimeException(
        "PIN public key of account $rwscaAccountId under key ${keyId.value} failed its integrity check",
        cause,
    )

class AccountExpiredException(
    rwscaAccountId: RwscaAccountId,
    keyId: HsmKeyId,
) : RuntimeException("PIN public key of account $rwscaAccountId is under key ${keyId.value}, no longer valid")

class PinNotInitializedException : RuntimeException("Pin not initialized")

class PinVerificationFailedException(
    val tryCounter: Int,
    val tryAllowedAfter: Instant,
) : RuntimeException("Pin verification failed")

class PinRetryBlockedException(
    val tryCounter: Int,
    val tryAllowedAfter: Instant,
) : RuntimeException("PIN retry blocked due to backoff delay")

class PinSessionTokenVerificationException(
    cause: Throwable,
) : RuntimeException("Malformed PIN session token", cause)

class UnknownEncryptionKidException(
    jweType: String,
) : RuntimeException("Unknown kid of $RWSCA_WI_ENC_PUBK_FIELD in $jweType")

class UnknownMasterKeyException(
    masterKeyId: HsmKeyId,
) : RuntimeException("Wrapped key under master key ${masterKeyId.value}, which is not in the master key lineage")

class WrappedPrvkVerificationException(
    cause: Throwable,
) : RuntimeException("Invalid $RWSCA_WI_WRAPPED_PRVK_FIELD", cause)

class MalformedDataHashException(
    cause: Throwable,
) : RuntimeException("Malformed $WI_KEY_BINDING_DATA_HASH_FIELD", cause)

private val SECURITY_MARKER = KMarkerFactory.getMarker("SECURITY")
private val OPERATIONS_MARKER = KMarkerFactory.getMarker("OPERATIONS")

@Suppress("TooManyFunctions")
@ControllerAdvice(basePackages = ["de.eudiwallet.backend.rwsca"])
@ConditionalOnProperty(prefix = "rwsca", name = ["enabled"], havingValue = "true")
class RwscaErrorHandler(
    telemetryService: TelemetryService,
    errorMetrics: ErrorMetrics,
) : ServiceErrorHandler<RwscaErrorResponseCode, RwscaErrorResponse>(
        telemetryService,
        errorMetrics,
        "rwsca",
        RwscaErrorResponseCode.entries,
        RwscaErrorResponse.serializer(),
    ) {
    private val log = KotlinLogging.logger {}

    @ExceptionHandler(HsmException::class)
    fun handleHsmException(
        e: HsmException,
        exchange: ServerWebExchange,
    ) = errorResponse(RwscaErrorResponseCode.HSM_UNAVAILABLE, e, exchange)

    @ExceptionHandler(AccountNotFoundException::class)
    fun handleAccountNotFound(
        e: AccountNotFoundException,
        exchange: ServerWebExchange,
    ) = errorResponse(RwscaErrorResponseCode.ACCOUNT_NOT_FOUND, e, exchange)

    @ExceptionHandler(AccountRevokedException::class)
    fun handleAccountRevoked(
        e: AccountRevokedException,
        exchange: ServerWebExchange,
    ) = errorResponse(RwscaErrorResponseCode.ACCOUNT_REVOKED, e, exchange)

    @ExceptionHandler(KeyAlreadyRegisteredException::class)
    fun handleKeyAlreadyRegistered(
        e: KeyAlreadyRegisteredException,
        exchange: ServerWebExchange,
    ): ResponseEntity<String> {
        log.warn(e) {}
        return errorResponse(RwscaErrorResponseCode.KEY_ALREADY_REGISTERED, e, exchange)
    }

    @ExceptionHandler(PinSessionTokenVerificationException::class)
    fun handlePinSessionTokenVerification(
        e: PinSessionTokenVerificationException,
        exchange: ServerWebExchange,
    ) = errorResponse(RwscaErrorResponseCode.PIN_SESSION_TOKEN_VERIFICATION_FAILURE, e, exchange)

    @ExceptionHandler(UnknownEncryptionKidException::class)
    fun handleUnknownEncryptionKid(
        e: UnknownEncryptionKidException,
        exchange: ServerWebExchange,
    ) = errorResponse(RwscaErrorResponseCode.UNKNOWN_ENCRYPTION_KID, e, exchange)

    @ExceptionHandler(WrappedPrvkVerificationException::class)
    fun handleWrappedPrvkVerification(
        e: WrappedPrvkVerificationException,
        exchange: ServerWebExchange,
    ): ResponseEntity<String> {
        val cause = e.cause
        if (cause is UnknownMasterKeyException) log.atWarn { message = cause.message }
        return errorResponse(RwscaErrorResponseCode.WRAPPED_PRVK_VERIFICATION_FAILURE, e, exchange)
    }

    @ExceptionHandler(PinAlreadyInitializedException::class)
    fun handlePinAlreadyInitialized(
        e: PinAlreadyInitializedException,
        exchange: ServerWebExchange,
    ) = errorResponse(RwscaErrorResponseCode.PIN_ALREADY_INITIALIZED, e, exchange)

    @ExceptionHandler(AccountLockedException::class)
    fun handleAccountLocked(
        e: AccountLockedException,
        exchange: ServerWebExchange,
    ) = errorResponse(RwscaErrorResponseCode.ACCOUNT_LOCKED, e, exchange)

    @ExceptionHandler(AccountIntegrityException::class)
    fun handleAccountIntegrity(
        e: AccountIntegrityException,
        exchange: ServerWebExchange,
    ): ResponseEntity<String> {
        log.atError(SECURITY_MARKER) {
            message = e.message
            cause = e.cause
        }
        return errorResponse(RwscaErrorResponseCode.ACCOUNT_INTEGRITY_FAILURE, e, exchange)
    }

    @ExceptionHandler(AccountExpiredException::class)
    fun handleAccountExpired(
        e: AccountExpiredException,
        exchange: ServerWebExchange,
    ): ResponseEntity<String> {
        log.atError(OPERATIONS_MARKER) { message = e.message }
        return errorResponse(RwscaErrorResponseCode.ACCOUNT_EXPIRED, e, exchange)
    }

    @ExceptionHandler(MalformedPinPubKeyException::class)
    fun handleMalformedKey(
        e: MalformedPinPubKeyException,
        exchange: ServerWebExchange,
    ) = errorResponse(RwscaErrorResponseCode.MALFORMED_PIN_PUB_KEY, e, exchange)

    @ExceptionHandler(MalformedEncPubKeyException::class)
    fun handleMalformedEncPubKey(
        e: MalformedEncPubKeyException,
        exchange: ServerWebExchange,
    ) = errorResponse(RwscaErrorResponseCode.MALFORMED_ENC_PUB_KEY, e, exchange)

    @ExceptionHandler(MalformedDataHashException::class)
    fun handleMalformedDataHash(
        e: MalformedDataHashException,
        exchange: ServerWebExchange,
    ) = errorResponse(RwscaErrorResponseCode.MALFORMED_DATA_HASH, e, exchange)

    @ExceptionHandler(PinNotInitializedException::class)
    fun handlePinNotInitialized(
        e: PinNotInitializedException,
        exchange: ServerWebExchange,
    ) = errorResponse(RwscaErrorResponseCode.PIN_NOT_INITIALIZED, e, exchange)

    @ExceptionHandler(PinVerificationFailedException::class)
    fun handlePinVerificationFailed(
        e: PinVerificationFailedException,
        exchange: ServerWebExchange,
    ) = pinTryErrorResponse(
        RwscaErrorResponseCode.PIN_VERIFICATION_FAILED,
        e,
        exchange,
        e.tryCounter,
        e.tryAllowedAfter,
    )

    @ExceptionHandler(PinRetryBlockedException::class)
    fun handlePinRetryBlocked(
        e: PinRetryBlockedException,
        exchange: ServerWebExchange,
    ) = pinTryErrorResponse(RwscaErrorResponseCode.PIN_RETRY_BLOCKED, e, exchange, e.tryCounter, e.tryAllowedAfter)

    override fun errorBody(
        code: RwscaErrorResponseCode,
        description: String?,
        traceId: String?,
    ) = RwscaErrorResponse(code = code, description = description ?: code.description, traceId = traceId)

    private fun pinTryErrorResponse(
        code: RwscaErrorResponseCode,
        cause: Throwable,
        exchange: ServerWebExchange,
        tryCounter: Int,
        tryAllowedAfter: Instant,
    ) = errorResponse(code, cause, exchange) { traceId ->
        errorBody(code, null, traceId).copy(tryCounter = tryCounter, tryAllowedAfter = tryAllowedAfter.toString())
    }
}

enum class RwscaErrorResponseCode(
    override val httpStatus: HttpStatus,
    val description: String,
) : ErrorResponseCode {
    DB_UNAVAILABLE(HttpStatus.SERVICE_UNAVAILABLE, "DB temporarily unavailable, please retry later"),
    HSM_UNAVAILABLE(HttpStatus.SERVICE_UNAVAILABLE, "HSM is temporarily unavailable, please retry later"),
    BAD_REQUEST(HttpStatus.BAD_REQUEST, "The request is malformed"),
    CHALLENGE_VERIFICATION_FAILURE(HttpStatus.BAD_REQUEST, "Challenge verification failed"),
    CHALLENGE_EXPIRED(HttpStatus.BAD_REQUEST, "Challenge expired"),
    MDVM_TOKEN_VERIFICATION_FAILURE(HttpStatus.UNAUTHORIZED, "MDVM token verification failed"),
    MDVM_TOKEN_EXPIRED(HttpStatus.UNAUTHORIZED, "MDVM token expired"),
    SIGNATURE_VERIFICATION_FAILURE(HttpStatus.UNAUTHORIZED, "Signature verification failed"),
    INTERNAL_SERVER_ERROR(HttpStatus.INTERNAL_SERVER_ERROR, "Internal server error"),
    ACCOUNT_NOT_FOUND(HttpStatus.NOT_FOUND, "RwscaAccount not found"),
    ACCOUNT_REVOKED(HttpStatus.FORBIDDEN, "RwscaAccount revoked"),
    KEY_ALREADY_REGISTERED(HttpStatus.CONFLICT, "An account is already registered for this MDVM account"),
    PIN_ALREADY_INITIALIZED(HttpStatus.CONFLICT, "Pin already initialized"),
    ACCOUNT_LOCKED(HttpStatus.FORBIDDEN, "Account locked"),
    ACCOUNT_INTEGRITY_FAILURE(HttpStatus.FORBIDDEN, "Account record failed its integrity check"),
    ACCOUNT_EXPIRED(HttpStatus.FORBIDDEN, "Account record is under a key that is no longer valid"),
    MALFORMED_PIN_PUB_KEY(HttpStatus.BAD_REQUEST, "Malformed $WI_RWSCA_PIN_PUBK_FIELD"),
    MALFORMED_ENC_PUB_KEY(HttpStatus.BAD_REQUEST, "Malformed $WI_RWSCA_ENC_PUBK_FIELD"),
    MALFORMED_DATA_HASH(HttpStatus.BAD_REQUEST, "Malformed $WI_KEY_BINDING_DATA_HASH_FIELD"),
    PIN_NOT_INITIALIZED(HttpStatus.CONFLICT, "Pin not initialized"),
    PIN_VERIFICATION_FAILED(HttpStatus.UNAUTHORIZED, "Pin verification failed"),
    PIN_RETRY_BLOCKED(HttpStatus.TOO_MANY_REQUESTS, "PIN retry blocked due to backoff delay"),
    PIN_SESSION_TOKEN_VERIFICATION_FAILURE(HttpStatus.UNAUTHORIZED, "Malformed PIN session token"),
    UNKNOWN_ENCRYPTION_KID(HttpStatus.BAD_REQUEST, "Unknown kid of $RWSCA_WI_ENC_PUBK_FIELD"),
    WRAPPED_PRVK_VERIFICATION_FAILURE(
        HttpStatus.UNAUTHORIZED,
        "$RWSCA_WI_WRAPPED_PRVK_FIELD is invalid or expired; create new keys",
    ),
}

const val TRY_COUNTER = "try_counter"
const val TRY_ALLOWED_AFTER = "try_allowed_after"

@Serializable
data class RwscaErrorResponse(
    @Schema(description = "Error code indicating the type of error")
    val code: RwscaErrorResponseCode,
    @Schema(description = "Human-readable error description")
    val description: String? = null,
    @Schema(description = "Timestamp of the error occurrence", format = "date-time")
    val timestamp: String = Instant.now().toString(),
    @SerialName(TRACE_ID)
    @Schema(description = "Trace ID for correlating logs and debugging")
    val traceId: String? = null,
    @SerialName(TRY_COUNTER)
    @Schema(description = "Remaining PIN verification attempts")
    val tryCounter: Int? = null,
    @SerialName(TRY_ALLOWED_AFTER)
    @Schema(description = "Earliest time when the next PIN attempt is allowed", format = "date-time")
    val tryAllowedAfter: String? = null,
)
