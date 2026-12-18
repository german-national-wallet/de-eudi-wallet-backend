package de.eudiwallet.backend.shared.mdvmtoken

import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jwt.SignedJWT
import de.eudiwallet.backend.shared.crl.CrlCache
import de.eudiwallet.backend.shared.jwt.JwtException
import de.eudiwallet.backend.shared.jwt.getConfirmationKey
import de.eudiwallet.backend.shared.jwt.getUUIDClaim
import de.eudiwallet.backend.shared.jwt.validateAlgorithm
import de.eudiwallet.backend.shared.jwt.validateCertificateChain
import de.eudiwallet.backend.shared.jwt.validateCertificatePolicy
import de.eudiwallet.backend.shared.jwt.validateEcdsaSignature
import de.eudiwallet.backend.shared.jwt.validateExpirationTime
import de.eudiwallet.backend.shared.jwt.validateIssuer
import de.eudiwallet.backend.shared.jwt.validateType
import de.eudiwallet.backend.shared.mdvmtoken.MdvmToken.Companion.MDVM_WI_ID_CLAIM
import de.eudiwallet.backend.shared.telemetry.TelemetryService
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.withContext
import kotlinx.serialization.KSerializer
import kotlinx.serialization.Serializable
import kotlinx.serialization.descriptors.PrimitiveKind
import kotlinx.serialization.descriptors.PrimitiveSerialDescriptor
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder
import org.springframework.stereotype.Component
import java.security.interfaces.ECPublicKey
import java.text.ParseException
import java.time.Instant
import java.util.UUID

@JvmInline
@Serializable(with = MdvmAccountIdSerializer::class)
value class MdvmAccountId(
    val id: UUID,
) {
    override fun toString() = id.toString()
}

object MdvmAccountIdSerializer : KSerializer<MdvmAccountId> {
    override val descriptor: SerialDescriptor =
        PrimitiveSerialDescriptor("MdvmAccountId", PrimitiveKind.STRING)

    override fun serialize(
        encoder: Encoder,
        value: MdvmAccountId,
    ) {
        encoder.encodeString(value.toString())
    }

    override fun deserialize(decoder: Decoder): MdvmAccountId = MdvmAccountId(UUID.fromString(decoder.decodeString()))
}

data class MdvmToken(
    val authKey: ECPublicKey,
    val mdvmAccountId: MdvmAccountId,
    val expirationTime: Instant,
) {
    companion object {
        const val JWT_TYPE = "mdvm-token+jwt"
        const val MDVM_WI_ID_CLAIM = "mdvm_wi_id"

        const val SIGNER_POLICY_OID = "1.3.6.1.4.1.66404.2.2.0.1.1.1.1"
    }
}

@Component
class MdvmTokenParser(
    private val mdvmConfiguration: MdvmTokenConfiguration,
    private val crlCache: CrlCache,
    private val ioDispatcher: CoroutineDispatcher,
    private val telemetryService: TelemetryService,
) {
    suspend fun parseAndValidate(jwtString: String): MdvmToken =
        withContext(ioDispatcher) { parse(jwtString) }
            .also { telemetryService.traceMdvmWiId(it.mdvmAccountId) }

    private fun parse(jwtString: String): MdvmToken {
        val jwt =
            try {
                SignedJWT.parse(jwtString)
            } catch (cause: ParseException) {
                throw MdvmTokenVerificationException(cause)
            }
        try {
            jwt.validateType(MdvmToken.JWT_TYPE)
            jwt.validateAlgorithm(JWSAlgorithm.ES256)
            jwt.validateIssuer(mdvmConfiguration.issuer)
            val certificate = jwt.validateCertificateChain(mdvmConfiguration.mdvmRootCert, crlCache)
            jwt.validateCertificatePolicy(certificate, MdvmToken.SIGNER_POLICY_OID)
            jwt.validateEcdsaSignature(certificate.publicKey as ECPublicKey)
            jwt.validateExpirationTime()
            return MdvmToken(
                authKey = jwt.getConfirmationKey(),
                mdvmAccountId = MdvmAccountId(jwt.getUUIDClaim(MDVM_WI_ID_CLAIM)),
                expirationTime = jwt.jwtClaimsSet.expirationTime.toInstant(),
            )
        } catch (e: JwtException.Expired) {
            throw MdvmTokenExpiredException(e)
        } catch (e: JwtException) {
            throw MdvmTokenVerificationException(e)
        } catch (e: ClassCastException) {
            throw MdvmTokenVerificationException(e)
        }
    }
}
