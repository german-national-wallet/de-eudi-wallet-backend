package de.eudiwallet.backend.rwsca

import com.nimbusds.jose.EncryptionMethod
import com.nimbusds.jose.JOSEObjectType
import com.nimbusds.jose.JWEAlgorithm
import com.nimbusds.jose.JWEHeader
import com.nimbusds.jwt.EncryptedJWT
import com.nimbusds.jwt.JWTClaimsSet
import de.eudiwallet.backend.shared.crypto.toBase64
import de.eudiwallet.backend.shared.hsm.HsmKeyId
import de.eudiwallet.backend.shared.hsm.HsmWrappedPrvk
import de.eudiwallet.backend.shared.jwt.HsmJweCrypter
import de.eudiwallet.backend.shared.jwt.JwtException
import de.eudiwallet.backend.shared.jwt.getBase64DecodedClaim
import de.eudiwallet.backend.shared.jwt.getStringClaim
import de.eudiwallet.backend.shared.jwt.getUUIDClaim
import de.eudiwallet.backend.shared.jwt.validateIssuer
import de.eudiwallet.backend.shared.jwt.validateType
import de.eudiwallet.backend.shared.jwt.validatedKeyId
import de.eudiwallet.backend.shared.keyrollover.KeySource
import de.eudiwallet.backend.shared.keyrollover.SymmetricKeySet
import org.springframework.beans.factory.annotation.Qualifier
import org.springframework.stereotype.Component
import java.text.ParseException
import java.time.Instant
import java.util.Date

data class RwscaBoundWrappedPrvk(
    val rwscaAccountId: RwscaAccountId,
    val hsmWrappedPrvk: HsmWrappedPrvk,
    val masterKeyId: HsmKeyId,
    val algorithm: RwscaKeyAlgorithm,
)

@Component
class RwscaBoundWrappedPrvkBuilder(
    @Qualifier("rwscdWrappedKeyAeadSymLineage")
    private val rwscdWrappedKeyAeadSymLineage: KeySource<SymmetricKeySet>,
    @Qualifier("rwscdMasterLineage")
    private val rwscdMasterLineage: KeySource<SymmetricKeySet>,
    private val rwscaConfiguration: RwscaConfiguration,
    private val jweCrypter: HsmJweCrypter,
) {
    companion object {
        const val JWT_TYPE = "rwsca-bound-wrapped-key+jwe"
        const val RWSCA_ACCOUNT_ID_CLAIM = "rwsca_account_id"
        const val RWSCD_MASTER_KEY_ID_CLAIM = "master_key_id"
        const val RWSCD_WRAPPED_KEY_CLAIM = "rwscd_wrapped_key"
        const val ALGORITHM_CLAIM = "algorithm"
    }

    fun create(
        rwscaAccountId: RwscaAccountId,
        hsmWrappedPrvk: HsmWrappedPrvk,
        masterKeyId: HsmKeyId,
        algorithm: RwscaKeyAlgorithm,
    ): RwscaBoundWrappedPrvk = RwscaBoundWrappedPrvk(rwscaAccountId, hsmWrappedPrvk, masterKeyId, algorithm)

    suspend fun RwscaBoundWrappedPrvk.serializeToJwe(): String {
        val aeadPrimaryId = rwscdWrappedKeyAeadSymLineage.current().primaryId

        val header =
            JWEHeader.Builder(JWEAlgorithm.DIR, EncryptionMethod.A256GCM)
                .type(JOSEObjectType(JWT_TYPE))
                .keyID(aeadPrimaryId.value)
                .issuer(rwscaConfiguration.issuer)

        val claimsSet =
            JWTClaimsSet.Builder()
                .issueTime(Date.from(Instant.now()))
                .claim(RWSCA_ACCOUNT_ID_CLAIM, rwscaAccountId.toString())
                .claim(RWSCD_MASTER_KEY_ID_CLAIM, masterKeyId.value)
                .claim(RWSCD_WRAPPED_KEY_CLAIM, hsmWrappedPrvk.bytes.toBase64())
                .claim(ALGORITHM_CLAIM, algorithm.name)

        val jwt = EncryptedJWT(header.build(), claimsSet.build())

        jweCrypter.encrypt(jwt)
        return jwt.serialize()
    }

    suspend fun parseAndDecrypt(jweString: String): RwscaBoundWrappedPrvk {
        val jwt =
            try {
                EncryptedJWT.parse(jweString)
            } catch (parseException: ParseException) {
                throw WrappedPrvkVerificationException(cause = parseException)
            }
        try {
            jwt.validateType(JWT_TYPE)
            jwt.validatedKeyId(rwscdWrappedKeyAeadSymLineage.current().validKeys.map { it.keyId.value })
            jweCrypter.decrypt(jwt)
            jwt.validateIssuer(rwscaConfiguration.issuer)
            val masterKeyId = HsmKeyId(jwt.getStringClaim(RWSCD_MASTER_KEY_ID_CLAIM))
            if (rwscdMasterLineage.current().validKeys.none { it.keyId == masterKeyId }) {
                throw WrappedPrvkVerificationException(cause = UnknownMasterKeyException(masterKeyId))
            }
            val rwscaAccountId = RwscaAccountId(jwt.getUUIDClaim(RWSCA_ACCOUNT_ID_CLAIM))
            val hsmWrappedPrvk = HsmWrappedPrvk(jwt.getBase64DecodedClaim(RWSCD_WRAPPED_KEY_CLAIM))
            return RwscaBoundWrappedPrvk(rwscaAccountId, hsmWrappedPrvk, masterKeyId, jwt.algorithm())
        } catch (jwtException: JwtException) {
            throw WrappedPrvkVerificationException(cause = jwtException)
        }
    }

    private fun EncryptedJWT.algorithm(): RwscaKeyAlgorithm {
        val name = jwtClaimsSet.getClaim(ALGORITHM_CLAIM) ?: return RwscaKeyAlgorithm.ES256
        return RwscaKeyAlgorithm.entries.find { it.name == name }
            ?: throw JwtException.InvalidClaim(JWT_TYPE, ALGORITHM_CLAIM, IllegalArgumentException("unknown algorithm"))
    }
}
