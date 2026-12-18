package de.eudiwallet.backend.rwsca

import com.nimbusds.jose.EncryptionMethod
import com.nimbusds.jose.JOSEObjectType
import com.nimbusds.jose.JWEAlgorithm
import com.nimbusds.jose.JWEHeader
import com.nimbusds.jose.JWEObject
import com.nimbusds.jose.Payload
import com.nimbusds.jose.crypto.ECDHEncrypter
import de.eudiwallet.backend.shared.crypto.BOUNCY_CASTLE_PROVIDER
import de.eudiwallet.backend.shared.crypto.fromBase64
import de.eudiwallet.backend.shared.crypto.p256PublicKeyFromX509
import java.security.interfaces.ECPublicKey
import java.security.spec.InvalidKeySpecException

const val WI_RWSCA_ENC_PUBK_FIELD = "wi_rwsca_enc_pubk"
const val PIN_SESSION_TOKEN_RESPONSE_JWE_TYPE = "rwsca-pin-session-token-response+jwe"

fun parseEncPubk(base64Der: String): ECPublicKey =
    try {
        base64Der.fromBase64().p256PublicKeyFromX509()
    } catch (ex: IllegalArgumentException) {
        throw MalformedEncPubKeyException(ex)
    } catch (ex: InvalidKeySpecException) {
        throw MalformedEncPubKeyException(ex)
    }

fun encryptPinSessionToken(
    jws: String,
    recipient: ECPublicKey,
): String {
    val header =
        JWEHeader.Builder(JWEAlgorithm.ECDH_ES, EncryptionMethod.A256GCM)
            .type(JOSEObjectType(PIN_SESSION_TOKEN_RESPONSE_JWE_TYPE))
            .build()
    val encrypter = ECDHEncrypter(recipient).also { it.jcaContext.provider = BOUNCY_CASTLE_PROVIDER }
    return JWEObject(header, Payload(jws)).apply { encrypt(encrypter) }.serialize()
}
