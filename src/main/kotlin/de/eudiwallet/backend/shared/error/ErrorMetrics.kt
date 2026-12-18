package de.eudiwallet.backend.shared.error

import de.eudiwallet.backend.shared.telemetry.walletCounterBuilder
import io.opentelemetry.api.common.AttributeKey.stringKey
import io.opentelemetry.api.common.Attributes
import io.opentelemetry.api.metrics.Meter
import io.opentelemetry.semconv.HttpAttributes
import org.springframework.http.HttpStatusCode
import org.springframework.stereotype.Component
import org.springframework.web.reactive.HandlerMapping
import org.springframework.web.server.ServerWebExchange
import org.springframework.web.util.pattern.PathPattern

data class HttpOperation(
    val method: String,
    val route: String,
)

fun ServerWebExchange.httpOperation(): HttpOperation? =
    getAttribute<PathPattern>(HandlerMapping.BEST_MATCHING_PATTERN_ATTRIBUTE)
        ?.let { HttpOperation(request.method.name(), it.patternString) }

@Component
class ErrorMetrics(
    meter: Meter,
) {
    private val errorCounter =
        meter
            .walletCounterBuilder("errors", "Error responses, by module, operation, error code and HTTP status")
            .build()

    fun countError(
        module: String,
        code: ErrorResponseCode,
        operation: HttpOperation?,
        status: HttpStatusCode = code.httpStatus,
    ) = errorCounter.add(
        1,
        Attributes
            .builder()
            .put(stringKey("module"), module)
            .put(stringKey("code"), code.name)
            .put(stringKey("status"), status.value().toString())
            .apply {
                operation?.let {
                    put(HttpAttributes.HTTP_REQUEST_METHOD, it.method)
                    put(HttpAttributes.HTTP_ROUTE, it.route)
                }
            }.build(),
    )
}
