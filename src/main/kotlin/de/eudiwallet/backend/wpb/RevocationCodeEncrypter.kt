package de.eudiwallet.backend.wpb

import com.nimbusds.jose.EncryptionMethod
import com.nimbusds.jose.JOSEException
import com.nimbusds.jose.JOSEObjectType
import com.nimbusds.jose.JWEAlgorithm
import com.nimbusds.jose.JWEHeader
import com.nimbusds.jose.JWEObject
import com.nimbusds.jose.Payload
import com.nimbusds.jose.crypto.ECDHEncrypter
import de.eudiwallet.backend.shared.crypto.BOUNCY_CASTLE_PROVIDER
import org.springframework.stereotype.Component
import java.security.interfaces.ECPublicKey

const val REVOCATION_CODE_JWE_TYPE = "wpb-wi-revocation-code+jwe"

@Component
class RevocationCodeEncrypter {
    fun encrypt(
        code: String,
        wiWpbEncPubk: ECPublicKey,
    ): String {
        val header =
            JWEHeader.Builder(JWEAlgorithm.ECDH_ES, EncryptionMethod.A256GCM)
                .type(JOSEObjectType(REVOCATION_CODE_JWE_TYPE))
                .build()
        return try {
            JWEObject(header, Payload(code))
                .apply {
                    encrypt(ECDHEncrypter(wiWpbEncPubk).also { it.jcaContext.provider = BOUNCY_CASTLE_PROVIDER })
                }.serialize()
        } catch (ex: JOSEException) {
            throw RevocationCodeEncryptionException(ex)
        }
    }
}
