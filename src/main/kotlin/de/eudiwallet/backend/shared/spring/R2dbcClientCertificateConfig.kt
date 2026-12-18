package de.eudiwallet.backend.shared.spring

import de.eudiwallet.backend.shared.crypto.ecPrivateKeyFromPkcs8
import de.eudiwallet.backend.shared.crypto.x509CertificateFactory
import io.netty.handler.ssl.SslContextBuilder
import io.r2dbc.postgresql.PostgresqlConnectionFactoryProvider.SSL_CERT
import io.r2dbc.postgresql.PostgresqlConnectionFactoryProvider.SSL_CONTEXT_BUILDER_CUSTOMIZER
import io.r2dbc.postgresql.PostgresqlConnectionFactoryProvider.SSL_KEY
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo
import org.bouncycastle.openssl.PEMParser
import org.springframework.boot.r2dbc.autoconfigure.ConnectionFactoryOptionsBuilderCustomizer
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import java.nio.file.Files
import java.nio.file.Path
import java.security.cert.X509Certificate
import java.security.interfaces.ECPrivateKey
import java.util.function.Function

@Configuration
class R2dbcClientCertificateConfig {
    @Bean
    fun r2dbcClientCertificateCustomizer() =
        ConnectionFactoryOptionsBuilderCustomizer { builder ->
            val options = builder.build()
            val key = options.getValue(SSL_KEY) as String?
            val cert = options.getValue(SSL_CERT) as String?
            if (!key.isNullOrEmpty() && !cert.isNullOrEmpty()) {
                val privateKey = readPkcs8EcPrivateKey(Path.of(key))
                val chain = readCertificateChain(Path.of(cert))
                builder.option(
                    SSL_CONTEXT_BUILDER_CUSTOMIZER,
                    Function<SslContextBuilder, SslContextBuilder> { it.keyManager(privateKey, chain) },
                )
            }
        }
}

private fun readPkcs8EcPrivateKey(pem: Path): ECPrivateKey =
    PEMParser(Files.newBufferedReader(pem)).use { parser ->
        val keyInfo =
            parser.readObject() as? PrivateKeyInfo
                ?: throw IllegalArgumentException("$pem is not an unencrypted PKCS#8 private key")
        keyInfo.encoded.ecPrivateKeyFromPkcs8()
    }

private fun readCertificateChain(pem: Path): List<X509Certificate> =
    Files.newInputStream(pem).use { input ->
        x509CertificateFactory.generateCertificates(input).map { it as X509Certificate }
    }
