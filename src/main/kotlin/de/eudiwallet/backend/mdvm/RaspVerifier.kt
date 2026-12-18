package de.eudiwallet.backend.mdvm

import de.eudiwallet.backend.shared.crypto.toBase64
import org.springframework.stereotype.Component
import java.security.SecureRandom

private const val CHALLENGE_LENGTH = 32

@Component
@Suppress("UnusedParameter")
class RaspVerifier(
    private val config: MdvmConfiguration,
    private val mdvmMetrics: MdvmMetrics,
) {
    private val keyIds = config.raspKeys.map { it.id }.toSet()
    private val random = SecureRandom()

    fun createChallenge(
        keyId: String,
        authChallenge: String,
    ): String {
        requireKnown(keyId)
        return ByteArray(CHALLENGE_LENGTH).also { random.nextBytes(it) }.toBase64()
    }

    fun verifyResponse(
        rawKeyId: String?,
        authChallenge: String,
        rawResponse: String?,
        deviceType: DeviceType,
    ) {
        val keyId = rawKeyId?.ifEmpty { null }
        val response = rawResponse?.ifEmpty { null }
        mdvmMetrics.countRaspKeyUsed(keyId, deviceType)
        if (keyId == null && response == null && !config.requireRaspVerification) return
        if (keyId == null) throw RaspException.MissingKey()
        if (response == null) throw RaspException.InvalidResponse()
        requireKnown(keyId)
    }

    private fun requireKnown(keyId: String) {
        if (keyId !in keyIds) throw RaspException.UnknownKey(keyId)
    }
}
