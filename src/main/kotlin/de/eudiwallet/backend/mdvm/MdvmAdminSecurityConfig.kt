package de.eudiwallet.backend.mdvm

import com.nimbusds.jose.crypto.factories.DefaultJWSVerifierFactory
import de.eudiwallet.backend.shared.crypto.BOUNCY_CASTLE_PROVIDER
import io.github.oshai.kotlinlogging.KotlinLogging
import io.netty.channel.ChannelOption
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.core.Ordered
import org.springframework.core.annotation.Order
import org.springframework.http.client.reactive.ReactorClientHttpConnector
import org.springframework.security.config.web.server.ServerHttpSecurity
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator
import org.springframework.security.oauth2.jwt.BadJwtException
import org.springframework.security.oauth2.jwt.JwtClaimNames
import org.springframework.security.oauth2.jwt.JwtClaimValidator
import org.springframework.security.oauth2.jwt.JwtValidators
import org.springframework.security.oauth2.jwt.NimbusReactiveJwtDecoder
import org.springframework.security.oauth2.jwt.ReactiveJwtDecoder
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter
import org.springframework.security.oauth2.server.resource.authentication.JwtGrantedAuthoritiesConverter
import org.springframework.security.oauth2.server.resource.authentication.ReactiveJwtAuthenticationConverterAdapter
import org.springframework.security.web.server.SecurityWebFilterChain
import org.springframework.security.web.server.util.matcher.PathPatternParserServerWebExchangeMatcher
import org.springframework.web.reactive.function.client.WebClient
import reactor.core.publisher.Mono
import reactor.netty.http.client.HttpClient
import java.time.Duration

internal const val ADMIN_USERNAME_CLAIM = "preferred_username"
private const val ADMIN_PATHS = "/v1/mdvm/admin/**"
private const val GROUPS_CLAIM = "groups"
private val JWKS_TIMEOUT = Duration.ofSeconds(5)

@Configuration
@ConditionalOnProperty(prefix = "mdvm", name = ["enabled"], havingValue = "true")
class MdvmAdminSecurityConfig(
    private val config: MdvmConfiguration,
    private val webClientBuilder: WebClient.Builder,
) {
    @Bean
    @Order(Ordered.HIGHEST_PRECEDENCE)
    fun mdvmAdminSecurityFilterChain(http: ServerHttpSecurity): SecurityWebFilterChain {
        val authorities =
            JwtGrantedAuthoritiesConverter().apply {
                setAuthoritiesClaimName(GROUPS_CLAIM)
                setAuthorityPrefix("")
            }
        val authentication =
            JwtAuthenticationConverter().apply {
                setJwtGrantedAuthoritiesConverter(authorities)
                setPrincipalClaimName(ADMIN_USERNAME_CLAIM)
            }
        return http
            .securityMatcher(PathPatternParserServerWebExchangeMatcher(ADMIN_PATHS))
            .httpBasic { it.disable() }
            .formLogin { it.disable() }
            .logout { it.disable() }
            .authorizeExchange { exchanges ->
                val rule = exchanges.anyExchange()
                val admin = config.admin
                if (admin == null) rule.denyAll() else rule.hasAuthority(admin.group)
            }.oauth2ResourceServer { server ->
                server.jwt {
                    it.jwtDecoder(adminJwtDecoder(config.admin, webClientBuilder))
                    it.jwtAuthenticationConverter(ReactiveJwtAuthenticationConverterAdapter(authentication))
                }
            }.build()
    }
}

internal fun adminJwtDecoder(
    admin: MdvmConfiguration.AdminAuthentication?,
    webClientBuilder: WebClient.Builder,
    jwksTimeout: Duration = JWKS_TIMEOUT,
): ReactiveJwtDecoder {
    if (admin == null) {
        KotlinLogging.logger {}.warn { "mdvm.admin is not configured: every admin request is rejected" }
        return ReactiveJwtDecoder { Mono.error(BadJwtException("MDVM admin authentication is not configured")) }
    }
    val verifiers = DefaultJWSVerifierFactory().apply { jcaContext.provider = BOUNCY_CASTLE_PROVIDER }
    val decoder =
        NimbusReactiveJwtDecoder
            .withJwkSetUri(admin.jwksUri)
            .webClient(jwksClient(webClientBuilder, jwksTimeout))
            .jwtProcessorCustomizer { it.jwsVerifierFactory = verifiers }
            .build()
    return decoder.apply {
        setJwtValidator(
            DelegatingOAuth2TokenValidator(
                JwtValidators.createDefaultWithIssuer(admin.issuer),
                JwtClaimValidator<List<String>>(JwtClaimNames.AUD) { admin.audience in it.orEmpty() },
                JwtClaimValidator<String>(ADMIN_USERNAME_CLAIM) { !it.isNullOrBlank() },
            ),
        )
    }
}

private fun jwksClient(
    builder: WebClient.Builder,
    timeout: Duration,
): WebClient =
    builder
        .clone()
        .clientConnector(
            ReactorClientHttpConnector(
                HttpClient
                    .create()
                    .option(ChannelOption.CONNECT_TIMEOUT_MILLIS, timeout.toMillis().toInt())
                    .responseTimeout(timeout),
            ),
        ).build()
