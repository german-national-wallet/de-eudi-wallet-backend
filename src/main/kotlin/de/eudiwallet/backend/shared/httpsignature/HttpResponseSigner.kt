package de.eudiwallet.backend.shared.httpsignature

import com.authlete.hms.ComponentIdentifier
import com.authlete.hms.ComponentIdentifierParameters
import com.authlete.hms.ComponentValueProvider
import com.authlete.hms.SignatureBaseBuilder
import com.authlete.hms.SignatureInputField
import com.authlete.hms.SignatureMetadata
import de.eudiwallet.backend.shared.crypto.toBase64
import de.eudiwallet.backend.shared.crypto.toSha256
import de.eudiwallet.backend.shared.hsm.HsmKeyClass
import de.eudiwallet.backend.shared.hsm.HsmProvider
import org.springframework.http.HttpHeaders
import org.springframework.http.server.reactive.ServerHttpRequest
import org.springframework.stereotype.Component
import java.time.Clock

const val SIGNATURE_CERT_CHAIN_HEADER = "Signature-Cert-Chain"
const val STATUS_COMPONENT = "@status"
const val AUTH_CHALLENGE_COMPONENT = "auth-challenge"
const val RESPONSE_SIGNATURE_ALGORITHM = "ecdsa-p256-sha256"

@Component
class HttpResponseSigner(
    private val hsmProvider: HsmProvider,
    private val clock: Clock = Clock.systemUTC(),
) {
    suspend fun sign(
        profile: ResponseSignatureProfile,
        request: ServerHttpRequest,
        status: Int,
        body: ByteArray,
        useAuthChallenge: Boolean,
    ): HttpHeaders {
        val key = profile.keySource.current()
        val contentDigest =
            body.takeIf { it.isNotEmpty() }
                ?.let { CONTENT_DIGEST_PREFIX + it.toSha256().toBase64() + CONTENT_DIGEST_SUFFIX }
        val responseHeaders = contentDigest?.let { mapOf(CONTENT_DIGEST_HEADER.lowercase() to listOf(it)) }

        val metadata =
            SignatureMetadata(
                listOfNotNull(
                    ComponentIdentifier(STATUS_COMPONENT),
                    contentDigest?.let { ComponentIdentifier(CONTENT_DIGEST_HEADER.lowercase()) },
                    ofRequest(METHOD_COMPONENT),
                    ofRequest(PATH_COMPONENT),
                    ofRequest(AUTH_CHALLENGE_COMPONENT).takeIf { useAuthChallenge },
                ),
            )
        metadata.parameters.setCreated(clock.instant())
        metadata.parameters.setAlg(RESPONSE_SIGNATURE_ALGORITHM)

        val values =
            ComponentValueProvider()
                .setStatus(status)
                .setMethod(request.method.name())
                .setTargetUri(request.uri)
                .setHeaders(responseHeaders ?: emptyMap())
                .setHeadersInRequest(
                    request.headers.headerNames().associate { it.lowercase() to request.headers.getOrEmpty(it) },
                )
        val base = SignatureBaseBuilder(values).build(metadata).serialize().encodeToByteArray()

        val signature =
            hsmProvider.use("Sign ${profile.label} response") { hsm ->
                hsm.signEcdsaSha256(hsm.getKey(key.keyId, HsmKeyClass.EcPrivate), base).bytes
            }

        return HttpHeaders().apply {
            contentDigest?.let { set(CONTENT_DIGEST_HEADER, it) }
            set(SIGNATURE_INPUT_HEADER, SignatureInputField(mapOf(profile.label to metadata)).serialize())
            set(SIGNATURE_HEADER, "${profile.label}=:${signature.toBase64()}:")
            set(SIGNATURE_CERT_CHAIN_HEADER, key.chain.joinToString(", ") { ":${it.encoded.toBase64()}:" })
        }
    }

    private fun ofRequest(component: String) =
        ComponentIdentifier(component, ComponentIdentifierParameters().setReq(true))
}
