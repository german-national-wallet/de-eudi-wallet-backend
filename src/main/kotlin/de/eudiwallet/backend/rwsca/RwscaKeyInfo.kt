package de.eudiwallet.backend.rwsca

import de.eudiwallet.backend.shared.hsm.HsmEcCurve
import kotlinx.serialization.Serializable
import java.security.interfaces.ECPublicKey

@Serializable
enum class RwscaKeyAlgorithm(
    val curve: HsmEcCurve,
    val digestSize: Int,
) {
    ES256(HsmEcCurve.P256, digestSize = 32),
    ES384(HsmEcCurve.P384, digestSize = 48),
    ES512(HsmEcCurve.P521, digestSize = 64),
}

data class RwscaKeyInfo(
    val publicKey: ECPublicKey,
    val wrappedPrivateKey: RwscaBoundWrappedPrvk,
)
