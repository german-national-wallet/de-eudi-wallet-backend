package de.eudiwallet.backend.shared.httpsignature

import de.eudiwallet.backend.shared.keyrollover.CertifiedKey
import de.eudiwallet.backend.shared.keyrollover.KeySource
import kotlin.reflect.KClass

@Target(AnnotationTarget.FUNCTION, AnnotationTarget.ANNOTATION_CLASS)
@Retention(AnnotationRetention.RUNTIME)
annotation class SignedResponse(
    val profile: KClass<out ResponseSignatureProfile>,
    val useAuthChallenge: Boolean = true,
)

interface ResponseSignatureProfile {
    val label: String
    val keySource: KeySource<CertifiedKey>
}
