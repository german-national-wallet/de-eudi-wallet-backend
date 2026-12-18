package de.eudiwallet.backend.shared.httpsignature

import io.opentelemetry.context.Context
import io.opentelemetry.extension.kotlin.asContextElement
import kotlinx.coroutines.reactor.mono
import org.reactivestreams.Publisher
import org.springframework.beans.factory.annotation.Qualifier
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication
import org.springframework.core.annotation.AnnotatedElementUtils
import org.springframework.core.annotation.Order
import org.springframework.core.io.buffer.DataBuffer
import org.springframework.core.io.buffer.DataBufferUtils
import org.springframework.http.HttpStatus
import org.springframework.http.server.reactive.ServerHttpRequest
import org.springframework.http.server.reactive.ServerHttpResponse
import org.springframework.http.server.reactive.ServerHttpResponseDecorator
import org.springframework.stereotype.Component
import org.springframework.web.method.HandlerMethod
import org.springframework.web.reactive.result.method.annotation.RequestMappingHandlerMapping
import org.springframework.web.server.ServerWebExchange
import org.springframework.web.server.WebFilter
import org.springframework.web.server.WebFilterChain
import reactor.core.publisher.Flux
import reactor.core.publisher.Mono
import java.util.concurrent.atomic.AtomicBoolean

@Component
@Order(0)
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.REACTIVE)
class ResponseSignatureFilter(
    @Qualifier("requestMappingHandlerMapping")
    private val handlerMapping: RequestMappingHandlerMapping,
    private val signer: HttpResponseSigner,
    profiles: List<ResponseSignatureProfile>,
) : WebFilter {
    private val profiles = profiles.associateBy { it::class }

    private val hasSignedEndpoints: Boolean

    init {
        val annotations = handlerMapping.handlerMethods.values.mapNotNull(::signedResponse)
        annotations.forEach { profileOf(it) }
        hasSignedEndpoints = annotations.isNotEmpty()
    }

    override fun filter(
        exchange: ServerWebExchange,
        chain: WebFilterChain,
    ): Mono<Void> = if (hasSignedEndpoints) signing(exchange).flatMap(chain::filter) else chain.filter(exchange)

    private fun signing(exchange: ServerWebExchange): Mono<ServerWebExchange> =
        handlerMapping.getHandler(exchange)
            .onErrorResume { Mono.empty() }
            .mapNotNull { (it as? HandlerMethod)?.let(::signedResponse) }
            .filter { signable(exchange.request, it) }
            .map { exchange.mutate().response(SigningResponse(exchange, it)).build() }
            .defaultIfEmpty(exchange)

    private fun signedResponse(handler: HandlerMethod): SignedResponse? =
        AnnotatedElementUtils.findMergedAnnotation(handler.method, SignedResponse::class.java)

    private fun profileOf(annotation: SignedResponse): ResponseSignatureProfile =
        checkNotNull(profiles[annotation.profile]) { "No ${annotation.profile.simpleName} bean for @SignedResponse" }

    private fun signable(
        request: ServerHttpRequest,
        annotation: SignedResponse,
    ) = !annotation.useAuthChallenge || !request.headers.getFirst(AUTH_CHALLENGE_COMPONENT).isNullOrBlank()

    private inner class SigningResponse(
        private val exchange: ServerWebExchange,
        private val annotation: SignedResponse,
    ) : ServerHttpResponseDecorator(exchange.response) {
        private val signed = AtomicBoolean(false)

        override fun writeWith(body: Publisher<out DataBuffer>): Mono<Void> =
            DataBufferUtils.join(body)
                .map { buffer ->
                    ByteArray(buffer.readableByteCount()).also {
                        buffer.read(it)
                        DataBufferUtils.release(buffer)
                    }
                }
                .defaultIfEmpty(ByteArray(0))
                .flatMap { bytes ->
                    sign(bytes).then(Mono.defer { super.writeWith(Mono.just(bufferFactory().wrap(bytes))) })
                }

        override fun writeAndFlushWith(body: Publisher<out Publisher<out DataBuffer>>): Mono<Void> =
            writeWith(Flux.from(body).concatMap { it })

        override fun setComplete(): Mono<Void> = sign(ByteArray(0)).then(Mono.defer { super.setComplete() })

        private fun sign(body: ByteArray): Mono<Void> {
            if (isCommitted || !signed.compareAndSet(false, true)) return Mono.empty()
            val response: ServerHttpResponse = delegate
            return Mono.defer {
                mono(Context.current().asContextElement()) {
                    signer.sign(
                        profileOf(annotation),
                        exchange.request,
                        (response.statusCode ?: HttpStatus.OK).value(),
                        body,
                        annotation.useAuthChallenge,
                    )
                }
            }
                .doOnNext(response.headers::addAll)
                .then()
        }
    }
}
